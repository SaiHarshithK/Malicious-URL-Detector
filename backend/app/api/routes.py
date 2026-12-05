from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.config import settings
from app.db import get_db
from app.features import normalize_url, sanitized_origin
from app.models import Feedback, Scan
from app.rate_limit import limiter
from app.schemas import (
    FeedbackCreate,
    FeedbackResult,
    Label,
    ScanCreate,
    ScanHistoryItem,
    ScanResult,
)
from app.services.classifier import ModelNotReadyError, classify_url

router = APIRouter(prefix="/api/v1")


@router.get("/health")
def health() -> dict[str, bool | str]:
    return {
        "status": "ok",
        "model_ready": settings.model_path.is_file(),
    }


@router.post("/scans", response_model=ScanResult, status_code=status.HTTP_201_CREATED)
@limiter.limit(f"{settings.rate_limit_per_minute}/minute")
def create_scan(payload: ScanCreate, request: Request, db: Session = Depends(get_db)) -> ScanResult:
    try:
        parsed = normalize_url(payload.url)
        prediction, confidence = classify_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No trained model is available. Train a model with a labeled dataset first.",
        ) from exc

    scan = Scan(
        url_origin=sanitized_origin(parsed),
        prediction=prediction,
        confidence=confidence,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return ScanResult(
        id=scan.id,
        url=scan.url_origin,
        prediction=Label(scan.prediction),
        confidence=scan.confidence,
        created_at=scan.created_at,
    )


@router.get("/scans", response_model=list[ScanHistoryItem])
def list_scans(
    limit: int = 50,
    db: Session = Depends(get_db),
) -> list[ScanHistoryItem]:
    limit = max(1, min(limit, 100))
    scans = (
        db.query(Scan)
        .options(joinedload(Scan.feedback))
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        ScanHistoryItem(
            id=scan.id,
            url=scan.url_origin,
            prediction=Label(scan.prediction),
            confidence=scan.confidence,
            created_at=scan.created_at,
            corrected_label=Label(scan.feedback.corrected_label) if scan.feedback else None,
        )
        for scan in scans
    ]


@router.post(
    "/scans/{scan_id}/feedback",
    response_model=FeedbackResult,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(f"{settings.rate_limit_per_minute}/minute")
def create_feedback(
    scan_id: UUID,
    payload: FeedbackCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> FeedbackResult:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    feedback = Feedback(
        scan_id=scan_id,
        corrected_label=payload.corrected_label.value,
        note=payload.note,
    )
    db.add(feedback)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Feedback has already been submitted for this scan",
        ) from exc
    db.refresh(feedback)
    return FeedbackResult(
        id=feedback.id,
        scan_id=feedback.scan_id,
        corrected_label=Label(feedback.corrected_label),
        created_at=feedback.created_at,
    )
