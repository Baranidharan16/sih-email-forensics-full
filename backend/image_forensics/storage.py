from __future__ import annotations

import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import (
    ForensicFinding,
    ImageMetadata,
    JobStatus,
    ProcessingEvent,
    RiskAssessment,
    StageStatus,
    VisualArtifacts,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_filename(filename: Optional[str]) -> str:
    if not filename:
        return "uploaded_image"
    # Strip directory components to prevent path traversal
    base = os.path.basename(filename.replace("\\", "/"))
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned[:128] or "uploaded_image"


class AnalysisRecord:
    def __init__(self, analysis_id: str, filename: str) -> None:
        now = utc_now_iso()
        self.analysis_id = analysis_id
        self.filename = filename
        self.status: JobStatus = JobStatus.QUEUED
        self.current_stage: Optional[str] = None
        self.completed_stages: List[str] = []
        self.failed_stages: List[str] = []
        self.events: List[ProcessingEvent] = []
        self.metadata: Optional[ImageMetadata] = None
        self.findings: List[ForensicFinding] = []
        self.risk_assessment: Optional[RiskAssessment] = None
        self.visuals: Optional[VisualArtifacts] = None
        self.error: Optional[str] = None
        self.created_at: str = now
        self.updated_at: str = now
        self.completed_at: Optional[str] = None
        self._created_ts: float = time.time()


class AnalysisStore:
    def __init__(self, retention_seconds: Optional[int] = None) -> None:
        self._lock = threading.Lock()
        self._records: Dict[str, AnalysisRecord] = {}
        self._retention_seconds = (
            retention_seconds
            if retention_seconds is not None
            else int(os.getenv("IMAGE_FORENSICS_RETENTION_SECONDS", "3600"))
        )

    def create_job(self, filename: str) -> AnalysisRecord:
        self._purge_expired()
        analysis_id = f"imgf_{uuid.uuid4().hex[:16]}"
        safe_name = sanitize_filename(filename)
        rec = AnalysisRecord(analysis_id=analysis_id, filename=safe_name)
        with self._lock:
            self._records[analysis_id] = rec
        return rec

    def get(self, analysis_id: str) -> Optional[AnalysisRecord]:
        with self._lock:
            return self._records.get(analysis_id)

    def set_status(self, analysis_id: str, status: JobStatus, error: Optional[str] = None) -> None:
        with self._lock:
            rec = self._records.get(analysis_id)
            if not rec:
                return
            rec.status = status
            rec.updated_at = utc_now_iso()
            if error:
                rec.error = error
            if status in (JobStatus.COMPLETED, JobStatus.FAILED):
                rec.completed_at = rec.updated_at
                rec.current_stage = None

    def add_event(
        self,
        analysis_id: str,
        stage: str,
        status: StageStatus,
        message: str,
        duration_ms: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        event = ProcessingEvent(
            stage=stage,
            status=status,
            message=message,
            timestamp=utc_now_iso(),
            duration_ms=duration_ms,
            details=details or {},
        )
        with self._lock:
            rec = self._records.get(analysis_id)
            if not rec:
                return
            rec.events.append(event)
            rec.updated_at = event.timestamp
            if status == StageStatus.RUNNING:
                rec.current_stage = stage
            elif status == StageStatus.COMPLETED:
                if stage not in rec.completed_stages:
                    rec.completed_stages.append(stage)
            elif status == StageStatus.FAILED:
                if stage not in rec.failed_stages:
                    rec.failed_stages.append(stage)

    def set_results(
        self,
        analysis_id: str,
        metadata: Optional[ImageMetadata],
        findings: List[ForensicFinding],
        risk_assessment: Optional[RiskAssessment],
        visuals: Optional[VisualArtifacts],
    ) -> None:
        with self._lock:
            rec = self._records.get(analysis_id)
            if not rec:
                return
            rec.metadata = metadata
            rec.findings = findings
            rec.risk_assessment = risk_assessment
            rec.visuals = visuals
            rec.updated_at = utc_now_iso()

    def _purge_expired(self) -> None:
        if self._retention_seconds <= 0:
            return
        cutoff = time.time() - self._retention_seconds
        with self._lock:
            expired = [k for k, v in self._records.items() if v._created_ts < cutoff]
            for k in expired:
                del self._records[k]


_STORE: Optional[AnalysisStore] = None


def get_analysis_store() -> AnalysisStore:
    global _STORE
    if _STORE is None:
        _STORE = AnalysisStore()
    return _STORE
