
from backend.app.agents.phishing import analyze_email
from backend.app.graph.state import AgentState
from backend.app.services.url_analyst import analyze_url


def url_analysis_node(state: AgentState) -> dict:
    """Run URL analysis and store its results in the shared state."""

    url = state.get("url")
    db = state.get("db")
    investigation_id = state.get("investigation_id")
    org_id = state.get("org_id")

    if not url:
        raise ValueError("URL is required for URL analysis.")

    if db is None:
        raise ValueError("Database session is required.")

    if investigation_id is None or org_id is None:
        raise ValueError("Investigation ID and organization ID are required.")

    result = analyze_url(
        url=url,
        db=db,
        investigation_id=investigation_id,
        org_id=org_id,
    )

    agent_results = dict(state.get("agent_results", {}))
    agent_results["url"] = result

    return {
        "status": "completed",
        "current_agent": "URL Analyst",
        "agent_results": agent_results,
        "findings": result["findings"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "confidence": result["confidence"],
        "summary": result["summary"],
    }


def email_analysis_node(state: AgentState) -> dict:
    """Run email analysis and store its results in the shared state."""

    raw_email = state.get("raw_email")
    db = state.get("db")
    investigation_id = state.get("investigation_id")
    org_id = state.get("org_id")

    if not raw_email:
        raise ValueError("Raw email content is required for email analysis.")

    if db is None:
        raise ValueError("Database session is required.")

    if investigation_id is None or org_id is None:
        raise ValueError("Investigation ID and organization ID are required.")

    result = analyze_email(
        raw_email=raw_email,
        db=db,
        investigation_id=investigation_id,
        org_id=org_id,
    )

    agent_results = dict(state.get("agent_results", {}))
    agent_results["email"] = result

    return {
        "status": "completed",
        "current_agent": "Phishing Analyst",
        "agent_results": agent_results,
        "findings": result["findings"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "confidence": result["confidence"],
        "summary": result["summary"],
    }
