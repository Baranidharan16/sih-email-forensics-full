from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class FindingStatus(str, Enum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


class StageStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class JobStatus(str, Enum):
    QUEUED = "queued"
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class ProcessingEvent(BaseModel):
    stage: str
    status: StageStatus
    message: str
    timestamp: str
    duration_ms: Optional[float] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class ForensicFinding(BaseModel):
    id: str
    category: str
    title: str
    status: FindingStatus
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    visual_hint: Optional[str] = None


class ImageMetadata(BaseModel):
    filename: str
    format: Optional[str] = None
    mode: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    size_bytes: int
    sha256: str
    exif: Dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100)
    level: RiskLevel
    summary: str
    factors: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)


class VisualArtifacts(BaseModel):
    rgb_channels: Dict[str, str] = Field(default_factory=dict)
    bit_planes: Dict[str, str] = Field(default_factory=dict)
    bit_plane_entropy: List[float] = Field(default_factory=list)
    pixel_grid_sample: Dict[str, Any] = Field(default_factory=dict)


class AnalyzeSubmitResponse(BaseModel):
    analysis_id: str
    status: JobStatus
    created_at: str
    message: str
    endpoints: Dict[str, str]


class AnalysisStatusResponse(BaseModel):
    analysis_id: str
    status: JobStatus
    current_stage: Optional[str] = None
    completed_stages: List[str] = Field(default_factory=list)
    failed_stages: List[str] = Field(default_factory=list)
    created_at: str
    updated_at: str
    completed_at: Optional[str] = None
    error: Optional[str] = None


class AnalysisEventsResponse(BaseModel):
    analysis_id: str
    status: JobStatus
    events: List[ProcessingEvent] = Field(default_factory=list)


class AnalysisResultsResponse(BaseModel):
    analysis_id: str
    status: JobStatus
    metadata: Optional[ImageMetadata] = None
    findings: List[ForensicFinding] = Field(default_factory=list)
    risk_assessment: Optional[RiskAssessment] = None
    visuals: Optional[VisualArtifacts] = None
    error: Optional[str] = None


class AnalysisReportResponse(BaseModel):
    analysis_id: str
    generated_at: str
    status: JobStatus
    metadata: Optional[ImageMetadata] = None
    risk_assessment: Optional[RiskAssessment] = None
    findings: List[ForensicFinding] = Field(default_factory=list)
    stage_summary: List[Dict[str, Any]] = Field(default_factory=list)
    disclaimer: str
