from __future__ import annotations

import base64
import hashlib
import io
import math
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import ExifTags, Image, UnidentifiedImageError

from .models import (
    FindingStatus,
    ForensicFinding,
    ImageMetadata,
    JobStatus,
    RiskAssessment,
    RiskLevel,
    StageStatus,
    VisualArtifacts,
)
from .storage import AnalysisStore, get_analysis_store, sanitize_filename

MAX_IMAGE_BYTES = int(os.getenv("IMAGE_FORENSICS_MAX_BYTES", str(20 * 1024 * 1024)))

MAGIC_SIGNATURES: List[Tuple[str, bytes]] = [
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF", b"GIF87a"),
    ("GIF", b"GIF89a"),
    ("BMP", b"BM"),
    ("TIFF", b"II*\x00"),
    ("TIFF", b"MM\x00*"),
    ("WEBP", b"RIFF"),
]

EMBEDDED_SIGNATURES: List[Tuple[str, bytes]] = [
    ("ZIP/Office Archive", b"PK\x03\x04"),
    ("PDF Document", b"%PDF-"),
    ("Embedded PNG", b"\x89PNG\r\n\x1a\n"),
    ("Embedded JPEG", b"\xff\xd8\xff\xe0"),
    ("7-Zip Archive", b"7z\xbc\xaf\x27\x1c"),
    ("RAR Archive", b"Rar!\x1a\x07"),
    ("Windows PE Executable", b"MZ\x90\x00"),
    ("HTML/Script Tag", b"<script"),
]

MORSE_TABLE: Dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
}


def _detect_magic_format(data: bytes) -> Optional[str]:
    for fmt, sig in MAGIC_SIGNATURES:
        if data.startswith(sig):
            if fmt == "WEBP" and data[8:12] != b"WEBP":
                continue
            return fmt
    return None


def _encode_png_data_url(img: Image.Image, max_size: int = 256) -> str:
    thumb = img.copy()
    thumb.thumbnail((max_size, max_size), Image.Resampling.NEAREST)
    buf = io.BytesIO()
    thumb.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _shannon_entropy(arr: np.ndarray) -> float:
    if arr.size == 0:
        return 0.0
    _, counts = np.unique(arr, return_counts=True)
    probs = counts / arr.size
    return float(-np.sum(probs * np.log2(probs + 1e-12)))


def _decode_morse_tokens(text: str) -> Optional[str]:
    candidates = re.findall(r"(?:[.\-]{1,6}(?:\s+|/|$)){3,}", text)
    if not candidates:
        return None
    best = max(candidates, key=len).strip()
    words = []
    for word_raw in re.split(r"\s*/\s*|\s{2,}", best):
        letters = []
        for token in word_raw.strip().split():
            if token in MORSE_TABLE:
                letters.append(MORSE_TABLE[token])
        if letters:
            words.append("".join(letters))
    decoded = " ".join(words).strip()
    return decoded if len(decoded) >= 3 else None


class ImageForensicsEngine:
    """
    Standalone local Image Forensics Engine.
    Performs real pixel, bit-plane, statistical, metadata, embedded-file, and Morse analysis.
    """

    def __init__(self, store: Optional[AnalysisStore] = None) -> None:
        self.store = store or get_analysis_store()

    def analyze_bytes(self, data: bytes, filename: str, analysis_id: Optional[str] = None) -> str:
        if analysis_id is None:
            rec = self.store.create_job(filename)
            analysis_id = rec.analysis_id
        else:
            rec = self.store.get(analysis_id)
            if rec is None:
                rec = self.store.create_job(filename)
                analysis_id = rec.analysis_id

        safe_name = sanitize_filename(filename)
        self.store.set_status(analysis_id, JobStatus.PROCESSING)

        findings: List[ForensicFinding] = []
        visuals = VisualArtifacts()
        metadata: Optional[ImageMetadata] = None

        # ── Stage 1: Image Ingestion ─────────────────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "image_ingestion", StageStatus.RUNNING, "Validating image signature and size")
        try:
            if not data:
                raise ValueError("Uploaded file is empty.")
            if len(data) > MAX_IMAGE_BYTES:
                raise ValueError(f"File exceeds maximum allowed size ({MAX_IMAGE_BYTES} bytes).")

            magic_fmt = _detect_magic_format(data)
            if not magic_fmt:
                raise ValueError("Unsupported or unrecognized image file signature.")

            sha256 = hashlib.sha256(data).hexdigest()
            img = Image.open(io.BytesIO(data))
            img.load()

            metadata = ImageMetadata(
                filename=safe_name,
                format=img.format or magic_fmt,
                mode=img.mode,
                width=img.width,
                height=img.height,
                size_bytes=len(data),
                sha256=sha256,
            )
            self.store.add_event(
                analysis_id,
                "image_ingestion",
                StageStatus.COMPLETED,
                f"Ingested {metadata.format} ({metadata.width}x{metadata.height}, {metadata.size_bytes} bytes)",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                details={"format": metadata.format, "width": metadata.width, "height": metadata.height, "sha256": sha256},
            )
        except (ValueError, UnidentifiedImageError, OSError) as exc:
            self.store.add_event(
                analysis_id,
                "image_ingestion",
                StageStatus.FAILED,
                f"Image ingestion failed: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
            self.store.set_status(analysis_id, JobStatus.FAILED, error=str(exc))
            return analysis_id

        rgb_img = img.convert("RGB")
        rgb_arr = np.array(rgb_img, dtype=np.uint8)

        # ── Stage 2: Pixel-Grid Inspection ───────────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "pixel_grid_inspection", StageStatus.RUNNING, "Inspecting pixel grid and spatial gradients")
        try:
            grid_img = rgb_img.resize((16, 16), Image.Resampling.BILINEAR)
            grid_arr = np.array(grid_img, dtype=np.uint8)
            gx = np.abs(np.diff(rgb_arr.astype(np.int16), axis=1)).mean()
            gy = np.abs(np.diff(rgb_arr.astype(np.int16), axis=0)).mean()
            visuals.pixel_grid_sample = {
                "width": 16,
                "height": 16,
                "colors": [[f"rgb({int(r)},{int(g)},{int(b)})" for r, g, b in row] for row in grid_arr],
                "mean_gradient_x": round(float(gx), 3),
                "mean_gradient_y": round(float(gy), 3),
            }
            self.store.add_event(
                analysis_id,
                "pixel_grid_inspection",
                StageStatus.COMPLETED,
                "Pixel grid sampled and spatial gradients computed",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                details={"mean_gradient_x": round(float(gx), 3), "mean_gradient_y": round(float(gy), 3)},
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "pixel_grid_inspection", StageStatus.FAILED, f"Pixel grid inspection failed: {exc}")

        # ── Stage 3: RGB Decomposition ───────────────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "rgb_decomposition", StageStatus.RUNNING, "Decomposing Red, Green, and Blue channels")
        try:
            channel_stats: Dict[str, Dict[str, float]] = {}
            for idx, (cname, color_mask) in enumerate([("red", (1, 0, 0)), ("green", (0, 1, 0)), ("blue", (0, 0, 1))]):
                ch = rgb_arr[:, :, idx]
                channel_stats[cname] = {
                    "mean": round(float(ch.mean()), 2),
                    "std": round(float(ch.std()), 2),
                    "entropy": round(_shannon_entropy(ch), 3),
                }
                tinted = np.zeros_like(rgb_arr)
                tinted[:, :, idx] = ch
                visuals.rgb_channels[cname] = _encode_png_data_url(Image.fromarray(tinted, mode="RGB"))

            self.store.add_event(
                analysis_id,
                "rgb_decomposition",
                StageStatus.COMPLETED,
                "RGB channels separated and rendered",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                details=channel_stats,
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "rgb_decomposition", StageStatus.FAILED, f"RGB decomposition failed: {exc}")

        # ── Stage 4: Bit-Plane Extraction ────────────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "bit_plane_extraction", StageStatus.RUNNING, "Extracting bit-planes (0-7) from luminance")
        try:
            gray = np.array(rgb_img.convert("L"), dtype=np.uint8)
            entropies: List[float] = []
            for bit in range(8):
                plane = ((gray >> bit) & 1) * 255
                entropies.append(round(_shannon_entropy(plane), 4))
                if bit in (0, 1, 7):
                    visuals.bit_planes[f"bit_{bit}"] = _encode_png_data_url(Image.fromarray(plane.astype(np.uint8), mode="L"))
            visuals.bit_plane_entropy = entropies

            lsb_entropy = entropies[0]
            self.store.add_event(
                analysis_id,
                "bit_plane_extraction",
                StageStatus.COMPLETED,
                f"Extracted 8 bit-planes (LSB entropy: {lsb_entropy:.4f})",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                details={"bit_plane_entropy": entropies},
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "bit_plane_extraction", StageStatus.FAILED, f"Bit-plane extraction failed: {exc}")

        # ── Stage 5: Statistical & LSB Steganography Analysis ────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "statistical_analysis", StageStatus.RUNNING, "Running LSB balance and statistical anomaly checks")
        try:
            lsb_bits = rgb_arr & 1
            ones_ratio = float(lsb_bits.mean())
            balance_deviation = abs(ones_ratio - 0.5)
            lsb_entropy_val = visuals.bit_plane_entropy[0] if visuals.bit_plane_entropy else _shannon_entropy(lsb_bits)

            # High LSB randomness + near-0.5 balance can indicate LSB embedding OR natural camera sensor noise.
            if lsb_entropy_val > 0.995 and balance_deviation < 0.015:
                lsb_status = FindingStatus.INCONCLUSIVE
                lsb_conf = 0.55
                lsb_summary = (
                    f"LSB bit-plane exhibits near-uniform randomness (entropy={lsb_entropy_val:.4f}, "
                    f"ones_ratio={ones_ratio:.4f}). This can occur in LSB steganography or natural high-ISO sensor noise."
                )
            elif balance_deviation > 0.12 and lsb_entropy_val > 0.85:
                lsb_status = FindingStatus.DETECTED
                lsb_conf = 0.72
                lsb_summary = (
                    f"Significant LSB bit-plane skew detected (ones_ratio={ones_ratio:.4f}, entropy={lsb_entropy_val:.4f}), "
                    "suggesting non-uniform bit manipulation."
                )
            else:
                lsb_status = FindingStatus.NOT_DETECTED
                lsb_conf = 0.85
                lsb_summary = f"LSB distribution appears consistent with normal image data (ones_ratio={ones_ratio:.4f})."

            findings.append(
                ForensicFinding(
                    id="lsb_steganography",
                    category="steganography",
                    title="LSB Steganography & Bit-Plane Anomaly",
                    status=lsb_status,
                    confidence=lsb_conf,
                    summary=lsb_summary,
                    evidence={
                        "lsb_ones_ratio": round(ones_ratio, 4),
                        "lsb_entropy": round(lsb_entropy_val, 4),
                        "balance_deviation": round(balance_deviation, 4),
                    },
                    visual_hint="Inspect Bit-Plane 0 (LSB) for structured noise or artificial blocks.",
                )
            )
            self.store.add_event(
                analysis_id,
                "statistical_analysis",
                StageStatus.COMPLETED,
                f"Statistical analysis complete (LSB status: {lsb_status.value})",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "statistical_analysis", StageStatus.FAILED, f"Statistical analysis failed: {exc}")
            findings.append(
                ForensicFinding(
                    id="lsb_steganography",
                    category="steganography",
                    title="LSB Steganography & Bit-Plane Anomaly",
                    status=FindingStatus.FAILED,
                    confidence=0.0,
                    summary=f"Statistical analysis failed: {exc}",
                )
            )

        # ── Stage 6: Metadata (EXIF) Inspection ──────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "metadata_inspection", StageStatus.RUNNING, "Inspecting EXIF and container metadata")
        try:
            exif_dict: Dict[str, Any] = {}
            raw_exif = img.getexif()
            if raw_exif:
                for tag_id, val in raw_exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    exif_dict[str(tag_name)] = str(val)[:200]
            if metadata:
                metadata.exif = exif_dict

            if not exif_dict:
                meta_status = FindingStatus.INCONCLUSIVE
                meta_summary = "No EXIF metadata present (common for PNGs, screenshots, or stripped web images)."
                meta_conf = 0.6
            else:
                software = exif_dict.get("Software", "")
                meta_status = FindingStatus.DETECTED if software else FindingStatus.NOT_DETECTED
                meta_conf = 0.8
                meta_summary = (
                    f"Extracted {len(exif_dict)} EXIF tag(s)."
                    + (f" Software tag present: {software}." if software else " No editing software tag found.")
                )

            findings.append(
                ForensicFinding(
                    id="metadata_exif",
                    category="metadata",
                    title="EXIF & Container Metadata",
                    status=meta_status,
                    confidence=meta_conf,
                    summary=meta_summary,
                    evidence={"tag_count": len(exif_dict), "keys": list(exif_dict.keys())[:20]},
                )
            )
            self.store.add_event(
                analysis_id,
                "metadata_inspection",
                StageStatus.COMPLETED,
                f"Inspected {len(exif_dict)} EXIF metadata tags",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "metadata_inspection", StageStatus.FAILED, f"Metadata inspection failed: {exc}")

        # ── Stage 7: Embedded Content Scanning ───────────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "embedded_content_scanning", StageStatus.RUNNING, "Scanning for appended or embedded file signatures")
        try:
            detected_sigs: List[Dict[str, Any]] = []
            # Skip offset 0..16 to avoid matching the outer container header itself
            search_slice = data[16:]
            for label, sig in EMBEDDED_SIGNATURES:
                idx = search_slice.find(sig)
                if idx != -1:
                    detected_sigs.append({"signature": label, "offset": idx + 16})

            trailing_bytes = 0
            if metadata and metadata.format == "JPEG":
                eoi = data.rfind(b"\xff\xd9")
                if eoi != -1 and eoi + 2 < len(data):
                    trailing_bytes = len(data) - (eoi + 2)
            elif metadata and metadata.format == "PNG":
                iend = data.rfind(b"IEND")
                if iend != -1 and iend + 8 < len(data):
                    trailing_bytes = len(data) - (iend + 8)

            if detected_sigs or trailing_bytes > 64:
                emb_status = FindingStatus.DETECTED
                emb_conf = 0.9 if detected_sigs else 0.75
                emb_summary = (
                    f"Found {len(detected_sigs)} embedded signature(s) and {trailing_bytes} trailing byte(s) after image EOF."
                )
            else:
                emb_status = FindingStatus.NOT_DETECTED
                emb_conf = 0.9
                emb_summary = "No embedded file signatures or suspicious trailing data detected."

            findings.append(
                ForensicFinding(
                    id="embedded_content",
                    category="embedded_files",
                    title="Embedded / Appended Content Scan",
                    status=emb_status,
                    confidence=emb_conf,
                    summary=emb_summary,
                    evidence={"signatures": detected_sigs, "trailing_bytes": trailing_bytes},
                )
            )
            self.store.add_event(
                analysis_id,
                "embedded_content_scanning",
                StageStatus.COMPLETED,
                emb_summary,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "embedded_content_scanning", StageStatus.FAILED, f"Embedded scan failed: {exc}")

        # ── Stage 8: Morse Code Detection & Decoding ─────────────────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "morse_analysis", StageStatus.RUNNING, "Scanning LSBs and raw text chunks for Morse code")
        try:
            # Extract printable ASCII from LSBs of the first 4096 pixels (if any)
            flat_lsb = (rgb_arr.reshape(-1)[:4096] & 1)
            byte_len = (len(flat_lsb) // 8) * 8
            lsb_bytes = np.packbits(flat_lsb[:byte_len]).tobytes()
            lsb_text = "".join(chr(b) if 32 <= b <= 126 else " " for b in lsb_bytes)
            raw_ascii = "".join(chr(b) if 32 <= b <= 126 else " " for b in data[:16384])

            decoded_morse = _decode_morse_tokens(lsb_text) or _decode_morse_tokens(raw_ascii)
            if decoded_morse:
                morse_status = FindingStatus.DETECTED
                morse_conf = 0.78
                morse_summary = f"Identifiable Morse code pattern decoded: '{decoded_morse[:80]}'"
            else:
                morse_status = FindingStatus.NOT_DETECTED
                morse_conf = 0.85
                morse_summary = "No identifiable Morse code sequences detected in image payload or LSBs."

            findings.append(
                ForensicFinding(
                    id="morse_code",
                    category="encoding",
                    title="Morse Code Detection & Decoding",
                    status=morse_status,
                    confidence=morse_conf,
                    summary=morse_summary,
                    evidence={"decoded_preview": decoded_morse} if decoded_morse else {},
                )
            )
            self.store.add_event(
                analysis_id,
                "morse_analysis",
                StageStatus.COMPLETED,
                morse_summary,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        except Exception as exc:
            self.store.add_event(analysis_id, "morse_analysis", StageStatus.FAILED, f"Morse analysis failed: {exc}")

        # ── Stage 9: Forensic Classification & Risk Assessment ───────────────
        t0 = time.perf_counter()
        self.store.add_event(analysis_id, "forensic_classification", StageStatus.RUNNING, "Computing explainable forensic risk assessment")
        score = 10
        factors: List[str] = []
        recommendations: List[str] = []

        for f in findings:
            if f.id == "embedded_content" and f.status == FindingStatus.DETECTED:
                score += 45
                factors.append("Embedded file signature or trailing payload detected after image EOF.")
                recommendations.append("Quarantine and inspect appended bytes in an isolated environment; never execute.")
            elif f.id == "lsb_steganography" and f.status == FindingStatus.DETECTED:
                score += 30
                factors.append("Significant LSB bit-plane skew detected.")
                recommendations.append("Inspect Bit-Plane 0 (LSB) and compare against original source if available.")
            elif f.id == "lsb_steganography" and f.status == FindingStatus.INCONCLUSIVE:
                score += 10
                factors.append("High LSB entropy observed (inconclusive; may be natural camera noise).")
            elif f.id == "morse_code" and f.status == FindingStatus.DETECTED:
                score += 20
                factors.append("Identifiable Morse code sequence decoded.")
                recommendations.append("Review decoded Morse payload for hidden instructions or indicators.")

        score = min(score, 100)
        if score >= 75:
            level = RiskLevel.CRITICAL
        elif score >= 50:
            level = RiskLevel.HIGH
        elif score >= 25:
            level = RiskLevel.MEDIUM
        else:
            level = RiskLevel.LOW

        if not factors:
            factors.append("No high-risk forensic anomalies detected.")
        if not recommendations:
            recommendations.append("No immediate forensic action required; retain hash for chain of custody.")

        risk = RiskAssessment(
            score=score,
            level=level,
            summary=f"Overall forensic risk assessed as {level.value.upper()} ({score}/100).",
            factors=factors,
            recommendations=recommendations,
        )

        self.store.set_results(
            analysis_id=analysis_id,
            metadata=metadata,
            findings=findings,
            risk_assessment=risk,
            visuals=visuals,
        )
        self.store.add_event(
            analysis_id,
            "forensic_classification",
            StageStatus.COMPLETED,
            risk.summary,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            details={"risk_score": score, "risk_level": level.value},
        )
        self.store.set_status(analysis_id, JobStatus.COMPLETED)
        return analysis_id


_ENGINE: Optional[ImageForensicsEngine] = None


def get_forensics_engine() -> ImageForensicsEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = ImageForensicsEngine()
    return _ENGINE
