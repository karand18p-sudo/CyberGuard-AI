
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    Query,
)
from sqlalchemy.orm import Session

from backend.app.database import SessionLocal, get_db
from backend.app.models.agent_run import AgentRun
from backend.app.models.evidence import Evidence
from backend.app.models.investigation import Investigation
from backend.app.models.tool_call import ToolCall
from backend.app.schemas.evidence import EvidenceResponse
from backend.app.schemas.investigation import (
    EmailInvestigationRequest,
    InvestigationResponse,
    URLInvestigationRequest,
)
from backend.app.services.background_runner import (
    execute_background_investigation,
)


router = APIRouter(
    prefix="/api/investigations",
    tags=["Investigations"],
)


def create_investigation(
    db: Session,
    background_tasks: BackgroundTasks,
    org_id: int,
    investigation_type: str,
    title: str,
    url: str | None = None,
    raw_email: str | None = None,
):
    """Create an investigation and schedule its analysis in the background."""

    investigation = Investigation(
        org_id=org_id,
        title=title,
        investigation_type=investigation_type,
        status="queued",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    background_tasks.add_task(
        execute_background_investigation,
        SessionLocal,
        investigation.id,
        org_id,
        investigation_type,
        url,
        raw_email,
    )

    return {
        "investigation": InvestigationResponse.model_validate(
            investigation
        ),
        "message": "Investigation queued successfully.",
    }


@router.post("/url", status_code=202)
def analyze_url_endpoint(
    request: URLInvestigationRequest,
    background_tasks: BackgroundTasks,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Create and queue a URL investigation."""

    title = request.title or f"URL Investigation: {request.url}"

    return create_investigation(
        db=db,
        background_tasks=background_tasks,
        org_id=org_id,
        investigation_type="url",
        title=title,
        url=request.url,
    )


@router.post("/email", status_code=202)
def analyze_email_endpoint(
    request: EmailInvestigationRequest,
    background_tasks: BackgroundTasks,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Create and queue a suspicious email investigation."""

    title = request.title or "Email Phishing Investigation"

    return create_investigation(
        db=db,
        background_tasks=background_tasks,
        org_id=org_id,
        investigation_type="email",
        title=title,
        raw_email=request.raw_email,
    )


@router.get("")
def get_investigation_history(
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Retrieve saved investigations for an organization."""

    query = db.query(Investigation).filter(
        Investigation.org_id == org_id
    )

    total_count = query.count()

    investigations = (
        query
        .order_by(
            Investigation.created_at.desc(),
            Investigation.id.desc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "investigations": [
            InvestigationResponse.model_validate(item)
            for item in investigations
        ],
        "total_count": total_count,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{investigation_id}/timeline")
def get_investigation_timeline(
    investigation_id: int,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Retrieve investigation status, agent runs, and tool calls."""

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

    agent_runs = (
        db.query(AgentRun)
        .filter(
            AgentRun.investigation_id == investigation_id,
            AgentRun.org_id == org_id,
        )
        .order_by(AgentRun.id)
        .all()
    )

    tool_calls = (
        db.query(ToolCall)
        .filter(
            ToolCall.investigation_id == investigation_id,
            ToolCall.org_id == org_id,
        )
        .order_by(ToolCall.id)
        .all()
    )

    return {
        "investigation_id": investigation.id,
        "status": investigation.status,
        "risk_level": investigation.risk_level,
        "risk_score": investigation.risk_score,
        "confidence": investigation.confidence,
        "summary": investigation.summary,
        "agent_runs": [
            {
                "id": item.id,
                "agent_name": item.agent_name,
                "status": item.status,
                "input_summary": item.input_summary,
                "output_summary": item.output_summary,
                "error_message": item.error_message,
                "started_at": item.started_at,
                "completed_at": item.completed_at,
            }
            for item in agent_runs
        ],
        "tool_calls": [
            {
                "id": item.id,
                "agent_run_id": item.agent_run_id,
                "tool_name": item.tool_name,
                "status": item.status,
                "input_summary": item.input_summary,
                "output_summary": item.output_summary,
                "error_message": item.error_message,
                "duration_ms": item.duration_ms,
                "created_at": item.created_at,
            }
            for item in tool_calls
        ],
    }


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
