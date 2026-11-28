
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.graph.workflow import workflow
from backend.app.models.agent_run import AgentRun
from backend.app.models.investigation import Investigation


def run_investigation_workflow(
    db: Session,
    investigation_id: int,
    org_id: int,
    investigation_type: str,
    url: str | None = None,
    raw_email: str | None = None,
) -> dict:
    """Execute a LangGraph investigation and track its execution."""

    # Validate investigation type.
    if investigation_type not in ("url", "email"):
        raise ValueError("Unsupported investigation type.")

    # Validate analysis input.
    if investigation_type == "url" and not url:
        raise ValueError("URL is required for URL analysis.")

    if investigation_type == "email" and not raw_email:
        raise ValueError("Raw email content is required for email analysis.")

    # Verify organization ownership.
    investigation = (
        db.query(Investigation)
        .filter(
            Investigation.id == investigation_id,
            Investigation.org_id == org_id,
        )
        .first()
    )

    if investigation is None:
        raise ValueError("Investigation not found for this organization.")

    # Select the appropriate agent.
    agent_name = (
        "URL Analyst"
        if investigation_type == "url"
        else "Phishing Analyst"
    )

    # Create an AgentRun record.
    agent_run = AgentRun(
        org_id=org_id,
        investigation_id=investigation_id,
        agent_name=agent_name,
        status="running",
        input_summary=(
            url
            if investigation_type == "url"
            else "Email content submitted for analysis."
        ),
        started_at=datetime.now(timezone.utc),
    )

    investigation.status = "running"

    db.add(agent_run)
    db.commit()
    db.refresh(agent_run)

    agent_run_id = agent_run.id

    # Prepare shared LangGraph state.
    state = {
        "agent_run_id": agent_run_id,
        "investigation_id": investigation_id,
        "org_id": org_id,
        "investigation_type": investigation_type,
        "db": db,
        "status": "pending",
        "agent_results": {},
        "findings": {},
    }

    if url:
        state["url"] = url

    if raw_email:
        state["raw_email"] = raw_email

    try:
        # Execute the investigation workflow.
        result = workflow.invoke(state)

        # Mark AgentRun as completed.
        agent_run.status = "completed"
        agent_run.output_summary = result.get("summary")
        agent_run.completed_at = datetime.now(timezone.utc)

        # Mark investigation as completed.
        investigation.status = "completed"

        db.commit()

        # Never expose the database session in the returned result.
        result.pop("db", None)

        return result

    except Exception as exc:
        # Roll back incomplete database operations.
        db.rollback()

        # Reload AgentRun after rollback.
        agent_run = (
            db.query(AgentRun)
            .filter(AgentRun.id == agent_run_id)
            .first()
        )

        # Reload the organization-scoped investigation.
        investigation = (
            db.query(Investigation)
            .filter(
                Investigation.id == investigation_id,
                Investigation.org_id == org_id,
            )
            .first()
        )

        # Mark AgentRun as failed.
        if agent_run:
            agent_run.status = "failed"
            agent_run.error_message = type(exc).__name__
            agent_run.completed_at = datetime.now(timezone.utc)

        # Mark investigation as failed.
        if investigation:
            investigation.status = "failed"

        db.commit()

        raise
