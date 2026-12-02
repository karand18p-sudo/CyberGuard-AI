
import json
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.models.agent_run import AgentRun
from backend.app.models.audit_log import AuditLog
from backend.app.models.evidence import Evidence
from backend.app.models.investigation import Investigation
from backend.app.models.recommendation import Recommendation
from backend.app.schemas.recommendation import RecommendationResponse


router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"],
)


class RecommendationDecision(BaseModel):
    decision: Literal["approve", "reject"]


@router.get("/summary")
def get_dashboard_summary(
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Return organization-specific security dashboard statistics."""

    # Only real investigations are included in dashboard metrics.
    investigations = db.query(Investigation).filter(
        Investigation.org_id == org_id,
        Investigation.is_demo.is_(False),
    )

    # Investigation totals
    total_investigations = investigations.count()

    url_investigations = investigations.filter(
        func.lower(Investigation.investigation_type) == "url"
    ).count()

    email_investigations = investigations.filter(
        func.lower(Investigation.investigation_type) == "email"
    ).count()

    # Risk distribution
    high_risk = investigations.filter(
        func.upper(Investigation.risk_level) == "HIGH"
    ).count()

    medium_risk = investigations.filter(
        func.upper(Investigation.risk_level) == "MEDIUM"
    ).count()

    low_risk = investigations.filter(
        func.upper(Investigation.risk_level) == "LOW"
    ).count()

    # Investigation status distribution
    queued = investigations.filter(
        func.lower(Investigation.status) == "queued"
    ).count()

    running = investigations.filter(
        func.lower(Investigation.status) == "running"
    ).count()

    completed = investigations.filter(
        func.lower(Investigation.status) == "completed"
    ).count()

    failed = investigations.filter(
        func.lower(Investigation.status) == "failed"
    ).count()

    # Evidence belonging only to real investigations
    total_evidence = (
        db.query(Evidence)
        .join(
            Investigation,
            Investigation.id == Evidence.investigation_id,
        )
        .filter(
            Evidence.org_id == org_id,
            Investigation.org_id == org_id,
            Investigation.is_demo.is_(False),
        )
        .count()
    )

    # Agent runs belonging only to real investigations
    agent_runs = (
        db.query(AgentRun)
        .join(
            Investigation,
            Investigation.id == AgentRun.investigation_id,
        )
        .filter(
            AgentRun.org_id == org_id,
            Investigation.org_id == org_id,
            Investigation.is_demo.is_(False),
        )
    )

    total_agent_runs = agent_runs.count()

    completed_agent_runs = agent_runs.filter(
        func.lower(AgentRun.status) == "completed",
    ).count()

    failed_agent_runs = agent_runs.filter(
        func.lower(AgentRun.status) == "failed",
    ).count()

    # Five most recent real investigations
    recent_records = (
        investigations
        .order_by(
            Investigation.created_at.desc(),
            Investigation.id.desc(),
        )
        .limit(5)
        .all()
    )

    recent_investigations = [
        {
            "id": item.id,
            "title": item.title,
            "investigation_type": item.investigation_type,
            "status": item.status,
            "risk_level": item.risk_level,
            "risk_score": item.risk_score,
            "created_at": item.created_at,
        }
        for item in recent_records
    ]

    # Five most recent real agent activities
    recent_runs = (
        db.query(AgentRun, Investigation.title)
        .join(
            Investigation,
            Investigation.id == AgentRun.investigation_id,
        )
        .filter(
            AgentRun.org_id == org_id,
            Investigation.org_id == org_id,
            Investigation.is_demo.is_(False),
        )
        .order_by(
            AgentRun.created_at.desc(),
            AgentRun.id.desc(),
        )
        .limit(5)
        .all()
    )

    recent_activity = [
        {
            "id": agent.id,
            "investigation_id": agent.investigation_id,
            "investigation_title": title,
            "agent_name": agent.agent_name,
            "status": agent.status,
            "created_at": agent.created_at,
        }
        for agent, title in recent_runs
    ]

    return {
        "organization_id": org_id,
        "investigations": {
            "total": total_investigations,
            "url": url_investigations,
            "email": email_investigations,
        },
        "risk_distribution": {
            "high": high_risk,
            "medium": medium_risk,
            "low": low_risk,
            "unclassified": (
                total_investigations
                - high_risk
                - medium_risk
                - low_risk
            ),
        },
        "status_distribution": {
            "queued": queued,
            "running": running,
            "completed": completed,
            "failed": failed,
        },
        "evidence": {
            "total": total_evidence,
        },
        "agents": {
            "total_runs": total_agent_runs,
            "completed": completed_agent_runs,
            "failed": failed_agent_runs,
        },
        "recent_investigations": recent_investigations,
        "recent_activity": recent_activity,
    }


@router.get("/recommendations")
def get_recommendations(
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Return recommendations belonging to the organization."""

    recommendations = (
        db.query(Recommendation)
        .filter(Recommendation.org_id == org_id)
        .order_by(Recommendation.created_at.desc())
        .all()
    )

    return [
        RecommendationResponse.model_validate(item)
        for item in recommendations
    ]


@router.post("/recommendations/{recommendation_id}/decision")
def decide_recommendation(
    recommendation_id: int,
    payload: RecommendationDecision,
    request: Request,
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Approve or reject a pending recommendation and record the decision."""

    recommendation = (
        db.query(Recommendation)
        .filter(
            Recommendation.id == recommendation_id,
            Recommendation.org_id == org_id,
        )
        .first()
    )

    if recommendation is None:
        raise HTTPException(
            status_code=404,
            detail="Recommendation not found",
        )

    if recommendation.status != "pending":
        raise HTTPException(
            status_code=409,
            detail="Recommendation has already been reviewed",
        )

    recommendation.status = (
        "approved" if payload.decision == "approve" else "rejected"
    )

    audit_log = AuditLog(
        org_id=org_id,
        user_id=None,
        action=f"recommendation.{recommendation.status}",
        resource_type="recommendation",
        resource_id=str(recommendation.id),
        details=json.dumps({
            "decision": payload.decision,
            "title": recommendation.title,
            "investigation_id": recommendation.investigation_id,
        }),
        ip_address=request.client.host if request.client else None,
    )

    db.add(audit_log)

    try:
        db.commit()
        db.refresh(recommendation)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Could not save recommendation decision",
        )

    return {
        "message": f"Recommendation {recommendation.status}",
        "recommendation": RecommendationResponse.model_validate(
            recommendation
        ).model_dump(),
    }


@router.get("/audit-logs")
def get_audit_logs(
    org_id: int = Header(..., alias="X-Org-ID", gt=0),
    db: Session = Depends(get_db),
):
    """Return audit logs belonging to the organization."""

    logs = (
        db.query(AuditLog)
        .filter(AuditLog.org_id == org_id)
        .order_by(
            AuditLog.created_at.desc(),
            AuditLog.id.desc(),
        )
        .all()
    )

    return [
        {
            "id": log.id,
            "action": log.action,
            "resource_type": log.resource_type,
            "resource_id": log.resource_id,
            "details": log.details,
            "ip_address": log.ip_address,
            "user_id": log.user_id,
            "created_at": log.created_at,
        }
        for log in logs
    ]
