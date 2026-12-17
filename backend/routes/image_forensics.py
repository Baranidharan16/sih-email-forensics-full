from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile, status

from image_forensics.auth import verify_forensics_access
from image_forensics.engine import MAX_IMAGE_BYTES, get_forensics_engine
from image_forensics.models import (
    AnalysisEventsResponse,
    AnalysisReportResponse,
    AnalysisResultsResponse,
    AnalysisStatusResponse,
    AnalyzeSubmitResponse,
    JobStatus,
)
from image_forensics.storage import get_analysis_store, utc_now_iso

router = APIRouter(
    prefix="/api/forensics",
    tags=["Image Forensics"],
    dependencies=[Depends(verify_forensics_access)],
)


def _get_record_or_404(analysis_id: str):
    store = get_analysis_store()
    rec = store.get(analysis_id)
    if rec is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis '{analysis_id}' not found or expired.",
        )
    return rec


@router.post(
    "/analyze",
    response_model=AnalyzeSubmitResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit an image for local forensic analysis",
)
async def analyze_image(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description="Image file (PNG, JPEG, GIF, BMP, TIFF, WEBP)"),
    async_mode: bool = Query(default=True, description="Run analysis asynchronously in background"),
):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {MAX_IMAGE_BYTES} bytes.",
        )

    store = get_analysis_store()
    engine = get_forensics_engine()
    rec = store.create_job(file.filename or "uploaded_image")

    if async_mode:
        background_tasks.add_task(engine.analyze_bytes, data, rec.filename, rec.analysis_id)
        msg = "Image accepted for asynchronous forensic analysis."
    else:
        engine.analyze_bytes(data, rec.filename, rec.analysis_id)
        msg = "Image forensic analysis completed."

    aid = rec.analysis_id
    return AnalyzeSubmitResponse(
        analysis_id=aid,
        status=rec.status,
        created_at=rec.created_at,
        message=msg,
        endpoints={
            "status": f"/api/forensics/status/{aid}",
            "results": f"/api/forensics/results/{aid}",
            "events": f"/api/forensics/events/{aid}",
            "report": f"/api/forensics/report/{aid}",
        },
    )


@router.get(
    "/status/{analysis_id}",
    response_model=AnalysisStatusResponse,
    summary="Check processing status of an image forensic analysis",
)
async def get_analysis_status(analysis_id: str):
    rec = _get_record_or_404(analysis_id)
    return AnalysisStatusResponse(
        analysis_id=rec.analysis_id,
        status=rec.status,
        current_stage=rec.current_stage,
        completed_stages=rec.completed_stages,
        failed_stages=rec.failed_stages,
        created_at=rec.created_at,
        updated_at=rec.updated_at,
        completed_at=rec.completed_at,
        error=rec.error,
    )


@router.get(
    "/results/{analysis_id}",
    response_model=AnalysisResultsResponse,
    summary="Retrieve structured forensic findings, risk assessment, and visual artifacts",
)
async def get_analysis_results(analysis_id: str):
    rec = _get_record_or_404(analysis_id)
    return AnalysisResultsResponse(
        analysis_id=rec.analysis_id,
        status=rec.status,
        metadata=rec.metadata,
        findings=rec.findings,
        risk_assessment=rec.risk_assessment,
        visuals=rec.visuals,
        error=rec.error,
    )


@router.get(
    "/events/{analysis_id}",
    response_model=AnalysisEventsResponse,
    summary="Retrieve real-time processing events for an analysis",
)
async def get_analysis_events(analysis_id: str):
    rec = _get_record_or_404(analysis_id)
    return AnalysisEventsResponse(
        analysis_id=rec.analysis_id,
        status=rec.status,
        events=rec.events,
    )


@router.get(
    "/report/{analysis_id}",
    response_model=AnalysisReportResponse,
    summary="Retrieve final structured forensic report",
)
async def get_analysis_report(analysis_id: str):
    rec = _get_record_or_404(analysis_id)
    if rec.status in (JobStatus.QUEUED, JobStatus.PROCESSING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis is still in progress. Poll /status/{analysis_id} until completed.",
        )

    stage_summary = [
        {
            "stage": ev.stage,
            "status": ev.status,
            "message": ev.message,
            "duration_ms": ev.duration_ms,
        }
        for ev in rec.events
        if ev.status.value in ("completed", "failed")
    ]

    return AnalysisReportResponse(
        analysis_id=rec.analysis_id,
        generated_at=utc_now_iso(),
        status=rec.status,
        metadata=rec.metadata,
        risk_assessment=rec.risk_assessment,
        findings=rec.findings,
        stage_summary=stage_summary,
        disclaimer=(
            "Automated local forensic indicators are probabilistic and explainable. "
            "Unusual pixel or bit-plane patterns alone do not prove malicious intent."
        ),
    )
