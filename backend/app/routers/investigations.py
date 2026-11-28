
from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.models.evidence import Evidence
from backend.app.models.investigation import Investigation
from backend.app.schemas.evidence import EvidenceResponse
from backend.app.schemas.investigation import (
    EmailInvestigationRequest,
    InvestigationResponse,
    URLInvestigationRequest,
)
from backend.app.services.workflow_service import run_investigation_workflow


router = APIRouter(
    prefix="/api/investigations",
    tags=["Investigations"],
)


def create_investigation(
    db: Session,
    org_id: int,
    investigation_type: str,
    title: str,
    url: str | None = None,
    raw_email: str | None = None,
):
    """Create an investigation and execute its analysis workflow."""

    investigation = Investigation(
        org_id=org_id,
        title=title,
        investigation_type=investigation_type,
        status="queued",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    try:
        result = run_investigation_workflow(
            db=db,
            investigation_id=investigation.id,
            org_id=org_id,
            investigation_type=investigation_type,
            url=url,
            raw_email=raw_email,
        )

        db.refresh(investigation)

        evidence_records = (
            db.query(Evidence)
            .filter(
                Evidence.investigation_id == investigation.id,
                Evidence.org_id == org_id,
            )
            .order_by(Evidence.id)
            .all()
        )

        return {
            "investigation": InvestigationResponse.model_validate(
                investigation
            ),
            "findings": result.get("findings", {}),
            "explanation": result.get("explanation"),
            "evidence": [
                EvidenceResponse.model_validate(item)
                for item in evidence_records
            ],
        }

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Investigation analysis failed. Please try again.",
        )


@router.post("/url")
def analyze_url_endpoint(
    request: URLInvestigationRequest,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Create and analyze a URL investigation."""

    title = request.title or f"URL Investigation: {request.url}"

    return create_investigation(
        db=db,
        org_id=org_id,
        investigation_type="url",
        title=title,
        url=request.url,
    )


@router.post("/email")
def analyze_email_endpoint(
    request: EmailInvestigationRequest,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Create and analyze a suspicious email investigation."""

    title = request.title or "Email Phishing Investigation"

    return create_investigation(
        db=db,
        org_id=org_id,
        investigation_type="email",
        title=title,
        raw_email=request.raw_email,
    )


@router.get("/{investigation_id}")
def get_investigation(
    investigation_id: int,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Retrieve an investigation and its evidence."""

    investigation = (
        db.query(Investigation)
        .filter(
            Investigation.id == investigation_id,
            Investigation.org_id == org_id,
        )
        .first()
    )

    if investigation is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found.",
        )

    evidence_records = (
        db.query(Evidence)
        .filter(
            Evidence.investigation_id == investigation_id,
            Evidence.org_id == org_id,
        )
        .order_by(Evidence.id)
        .all()
    )

    return {
        "investigation": InvestigationResponse.model_validate(
            investigation
        ),
        "evidence": [
            EvidenceResponse.model_validate(item)
            for item in evidence_records
        ],
    }
