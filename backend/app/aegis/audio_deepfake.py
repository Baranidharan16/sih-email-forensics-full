"""
Audio Deepfake Detection Service & FastAPI Router.

Refactored from the standalone `Audio Deepfake detection.py` FastAPI app into a
reusable singleton service + APIRouter mounted inside MailShield's single FastAPI app:
  - Uses `waaaaaaheeeeeeeeeeeed/deepfake_audio_detection` at 16,000 Hz, 5-second windows.
  - Loads the Hugging Face model once and reuses it across inference calls.
  - Validates audio MIME type / extension and file size before decoding.
  - Writes to an isolated temporary file and guarantees cleanup in `finally`.
  - Runs decoding & inference with a strict timeout.
  - Supports multi-chunk 5-second window analysis (up to AUDIO_DEEPFAKE_MAX_CHUNKS)
    and explicitly states both the 5-second model window and that confidence scores
    are probabilistic indicators, not definitive proof of audio authenticity.
  - Optionally proxies to AUDIO_DEEPFAKE_SERVICE_URL if configured, or reports
    UNAVAILABLE cleanly when dependencies (librosa/transformers/torch) are absent
    (e.g., on 512 MB cloud deployments) without fabricating scores.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import APIRouter, File, HTTPException, UploadFile

from app.core.config import get_settings

logger = logging.getLogger("mailshield.aegis.audio_deepfake")

SAMPLE_RATE = 16000
MAX_SECONDS = 5
ALLOWED_AUDIO_EXTENSIONS = {".wav", ".mp3", ".ogg", ".flac", ".m4a", ".aac", ".webm", ".opus"}
ALLOWED_AUDIO_MIMES = {
    "audio/wav",
    "audio/x-wav",
    "audio/wave",
    "audio/mpeg",
    "audio/mp3",
    "audio/ogg",
    "audio/flac",
    "audio/mp4",
    "audio/m4a",
    "audio/x-m4a",
    "audio/aac",
    "audio/webm",
    "audio/opus",
}

_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="audio-deepfake")

router = APIRouter(prefix="/audio-deepfake", tags=["audio-deepfake"])


def is_audio_attachment(filename: Optional[str], content_type: Optional[str]) -> bool:
    ext = Path(filename or "").suffix.lower()
    ct = (content_type or "").split(";")[0].strip().lower()
    return (ext in ALLOWED_AUDIO_EXTENSIONS) or ct.startswith("audio/") or (ct in ALLOWED_AUDIO_MIMES)


class AudioDeepfakeService:
    """Singleton audio deepfake detection service."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded = False
        self._load_attempted = False
        self._load_error: Optional[str] = None
        self._feature_extractor = None
        self._model = None
        self._id2label: Dict[int, str] = {}
        self._device = "cpu"
        self._model_name = get_settings().AUDIO_DEEPFAKE_MODEL

    def dependencies_available(self) -> Dict[str, bool]:
        out = {}
        for mod in ("torch", "librosa", "transformers"):
            try:
                __import__(mod)
                out[mod] = True
            except Exception:
                out[mod] = False
        return out

    def load_once(self) -> bool:
        settings = get_settings()
        self._model_name = settings.AUDIO_DEEPFAKE_MODEL
        if self._loaded:
            return True
        with self._lock:
            if self._loaded:
                return True
            self._load_attempted = True
            if not settings.AUDIO_DEEPFAKE_ENABLED:
                self._load_error = (
                    "Audio deepfake model loading is disabled (AUDIO_DEEPFAKE_ENABLED=false). "
                    "Enable locally when torch, librosa, and transformers are installed."
                )
                return False

            deps = self.dependencies_available()
            missing = [k for k, ok in deps.items() if not ok]
            if missing:
                self._load_error = f"Missing audio deepfake dependencies: {', '.join(missing)}"
                logger.info("Audio deepfake service unavailable: %s", self._load_error)
                return False

            try:
                import torch
                from transformers import AutoFeatureExtractor, AutoModelForAudioClassification

                self._device = "cuda" if torch.cuda.is_available() else "cpu"
                logger.info("Loading audio deepfake model '%s' on %s...", self._model_name, self._device)
                self._feature_extractor = AutoFeatureExtractor.from_pretrained(self._model_name)
                self._model = AutoModelForAudioClassification.from_pretrained(
                    self._model_name,
                    low_cpu_mem_usage=True,
                    torch_dtype=torch.float32,
                )
                self._model.to(self._device).eval()
                self._id2label = dict(self._model.config.id2label)
                self._loaded = True
                self._load_error = None
                logger.info("Audio deepfake model loaded once and ready on %s.", self._device)
                return True
            except Exception as exc:  # noqa: BLE001
                self._load_error = f"{type(exc).__name__}: {exc}"
                logger.warning("Audio deepfake model load failed: %s", self._load_error)
                return False

    def health(self) -> Dict[str, Any]:
        settings = get_settings()
        deps = self.dependencies_available()
        remote_url = (settings.AUDIO_DEEPFAKE_SERVICE_URL or "").strip()
        if self._loaded:
            status_val = "ok"
        elif remote_url:
            status_val = "remote_configured"
        elif not settings.AUDIO_DEEPFAKE_ENABLED:
            status_val = "disabled"
        else:
            status_val = "unavailable"

        return {
            "status": status_val,
            "model": self._model_name,
            "sample_rate_hz": SAMPLE_RATE,
            "window_seconds": MAX_SECONDS,
            "max_chunks": settings.AUDIO_DEEPFAKE_MAX_CHUNKS,
            "device": self._device,
            "loaded": self._loaded,
            "enabled": settings.AUDIO_DEEPFAKE_ENABLED,
            "remote_service_configured": bool(remote_url),
            "dependencies": deps,
            "error": self._load_error,
        }

    def _run_local_inference(self, audio_path: str, max_chunks: int) -> Dict[str, Any]:
        import librosa
        import torch

        waveform, _ = librosa.load(audio_path, sr=SAMPLE_RATE, mono=True)
        total_samples = len(waveform)
        total_duration = round(total_samples / float(SAMPLE_RATE), 2) if total_samples else 0.0
        chunk_samples = SAMPLE_RATE * MAX_SECONDS

        if total_samples == 0:
            raise ValueError("Decoded audio waveform is empty.")

        chunks: List[Dict[str, Any]] = []
        num_windows = max(1, min(max_chunks, (total_samples + chunk_samples - 1) // chunk_samples))
        for idx in range(num_windows):
            start = idx * chunk_samples
            end = min(total_samples, start + chunk_samples)
            segment = waveform[start:end]
            if len(segment) < int(SAMPLE_RATE * 0.25) and idx > 0:
                break

            inputs = self._feature_extractor(
                segment,
                sampling_rate=SAMPLE_RATE,
                max_length=chunk_samples,
                truncation=True,
                padding="max_length",
                return_tensors="pt",
            )
            inputs = {k: v.to(self._device) for k, v in inputs.items()}

            with torch.no_grad():
                outputs = self._model(**inputs)
                probs = torch.nn.functional.softmax(outputs.logits, dim=-1)[0]

            scores = sorted(
                [{"label": str(self._id2label[i]), "score": round(float(probs[i]), 4)} for i in range(len(probs))],
                key=lambda x: x["score"],
                reverse=True,
            )
            chunks.append({
                "chunk_index": idx,
                "start_seconds": round(start / float(SAMPLE_RATE), 2),
                "end_seconds": round(end / float(SAMPLE_RATE), 2),
                "prediction": scores[0]["label"],
                "confidence": scores[0]["score"],
                "all_scores": scores,
            })

        # Aggregate across analyzed 5-second windows using peak fake probability if identifiable,
        # otherwise highest-confidence chunk.
        def _fake_score(chunk: Dict[str, Any]) -> float:
            for item in chunk["all_scores"]:
                lbl = item["label"].lower()
                if any(tok in lbl for tok in ("fake", "spoof", "synthetic", "deepfake", "ai")):
                    return float(item["score"])
            return float(chunk["confidence"]) if any(
                tok in chunk["prediction"].lower() for tok in ("fake", "spoof", "synthetic", "deepfake", "ai")
            ) else 0.0

        peak_chunk = max(chunks, key=_fake_score)
        analyzed_duration = round(sum(c["end_seconds"] - c["start_seconds"] for c in chunks), 2)
        truncated = total_duration > analyzed_duration

        return {
            "status": "COMPLETED",
            "model": self._model_name,
            "device": self._device,
            "sample_rate_hz": SAMPLE_RATE,
            "window_seconds": MAX_SECONDS,
            "total_duration_seconds": total_duration,
            "analyzed_duration_seconds": analyzed_duration,
            "chunks_analyzed": len(chunks),
            "truncated": truncated,
            "prediction": peak_chunk["prediction"],
            "confidence": round(float(peak_chunk["confidence"]), 4),
            "all_scores": peak_chunk["all_scores"],
            "chunk_results": chunks,
            "disclaimer": (
                f"Analyzed {len(chunks)} five-second window(s) ({analyzed_duration}s of {total_duration}s total) "
                "at 16 kHz. Model confidence is a probabilistic signal, not definitive proof of audio authenticity."
            ),
        }

    def analyze_bytes_sync(
        self,
        raw_bytes: bytes,
        filename: str,
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        settings = get_settings()
        if not filename:
            return {"status": "INVALID_INPUT", "filename": "", "error": "No filename provided."}
        if not is_audio_attachment(filename, content_type):
            return {"status": "SKIPPED", "filename": filename, "error": "Not a supported audio attachment."}
        if not raw_bytes:
            return {"status": "INVALID_INPUT", "filename": filename, "error": "Empty audio attachment."}
        if len(raw_bytes) > settings.AUDIO_DEEPFAKE_MAX_BYTES:
            return {
                "status": "SKIPPED_TOO_LARGE",
                "filename": filename,
                "size_bytes": len(raw_bytes),
                "error": f"Audio attachment exceeds max limit ({settings.AUDIO_DEEPFAKE_MAX_BYTES} bytes).",
            }

        # Check local model first; if not loaded, check remote microservice URL if configured
        if self.load_once():
            suffix = Path(filename).suffix.lower() or ".wav"
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
                    tmp.write(raw_bytes)
                    tmp_path = tmp.name

                fut = _EXECUTOR.submit(self._run_local_inference, tmp_path, settings.AUDIO_DEEPFAKE_MAX_CHUNKS)
                res = fut.result(timeout=settings.AUDIO_DEEPFAKE_TIMEOUT_SECONDS)
                res["filename"] = filename
                res["size_bytes"] = len(raw_bytes)
                return res
            except concurrent.futures.TimeoutError:
                return {
                    "status": "TIMEOUT",
                    "filename": filename,
                    "size_bytes": len(raw_bytes),
                    "error": f"Audio deepfake inference timed out after {settings.AUDIO_DEEPFAKE_TIMEOUT_SECONDS}s.",
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "status": "ERROR",
                    "filename": filename,
                    "size_bytes": len(raw_bytes),
                    "error": f"Audio decoding/inference failed: {type(exc).__name__}: {exc}",
                }
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.remove(tmp_path)
                    except OSError:
                        pass

        remote_url = (settings.AUDIO_DEEPFAKE_SERVICE_URL or "").strip().rstrip("/")
        if remote_url:
            try:
                with httpx.Client(timeout=float(settings.AUDIO_DEEPFAKE_TIMEOUT_SECONDS)) as client:
                    resp = client.post(
                        f"{remote_url}/predict",
                        files={"file": (filename, raw_bytes, content_type or "audio/wav")},
                    )
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "status": "COMPLETED",
                        "source": "remote_service",
                        "filename": filename,
                        "size_bytes": len(raw_bytes),
                        "sample_rate_hz": SAMPLE_RATE,
                        "window_seconds": MAX_SECONDS,
                        "prediction": data.get("prediction"),
                        "confidence": data.get("confidence"),
                        "all_scores": data.get("all_scores", []),
                        "disclaimer": (
                            "Remote deepfake audio detector truncates input to a 5-second 16 kHz window. "
                            "Model confidence is not definitive proof of audio authenticity."
                        ),
                    }
                return {
                    "status": "UNAVAILABLE",
                    "filename": filename,
                    "size_bytes": len(raw_bytes),
                    "error": f"Remote audio service returned HTTP {resp.status_code}.",
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "status": "UNAVAILABLE",
                    "filename": filename,
                    "size_bytes": len(raw_bytes),
                    "error": f"Remote audio service unreachable: {type(exc).__name__}",
                }

        return {
            "status": "UNAVAILABLE",
            "filename": filename,
            "size_bytes": len(raw_bytes),
            "model": self._model_name,
            "error": self._load_error or "Audio deepfake service is disabled or dependencies are not installed.",
            "disclaimer": "Audio attachment was detected and quarantined for review, but deepfake model inference was unavailable in this runtime.",
        }

    async def analyze_bytes(
        self,
        raw_bytes: bytes,
        filename: str,
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(self.analyze_bytes_sync, raw_bytes, filename, content_type)


_audio_service: Optional[AudioDeepfakeService] = None


def get_audio_deepfake_service() -> AudioDeepfakeService:
    global _audio_service
    if _audio_service is None:
        _audio_service = AudioDeepfakeService()
    return _audio_service


@router.get("/health")
def audio_deepfake_health():
    return get_audio_deepfake_service().health()


@router.post("/predict")
async def audio_deepfake_predict(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")
    if not is_audio_attachment(file.filename, file.content_type):
        raise HTTPException(status_code=415, detail="Unsupported audio format.")

    settings = get_settings()
    contents = await file.read()
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded audio file is empty.")
    if len(contents) > settings.AUDIO_DEEPFAKE_MAX_BYTES:
        raise HTTPException(status_code=413, detail="Audio file exceeds size limit.")

    result = await get_audio_deepfake_service().analyze_bytes(
        contents, file.filename, file.content_type
    )
    if result.get("status") == "UNAVAILABLE":
        raise HTTPException(status_code=503, detail=result.get("error", "Audio deepfake service unavailable"))
    if result.get("status") in ("ERROR", "TIMEOUT"):
        raise HTTPException(status_code=500, detail=result.get("error", "Audio inference failed"))
    return result
