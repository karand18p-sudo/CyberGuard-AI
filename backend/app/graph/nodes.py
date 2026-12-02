
from backend.app.agents.phishing import analyze_email
from backend.app.graph.state import AgentState
from backend.app.services.url_analyst import analyze_url
from backend.app.services.llm_explainer import generate_explanation
from backend.app.models.recommendation import Recommendation


def url_analysis_node(state: AgentState) -> dict:
    """Run URL analysis and store its results in the shared state."""

    url = state.get("url")
    db = state.get("db")
    investigation_id = state.get("investigation_id")
    org_id = state.get("org_id")
    agent_run_id = state.get("agent_run_id")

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
        agent_run_id=agent_run_id,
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
    agent_run_id = state.get("agent_run_id")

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
        agent_run_id=agent_run_id,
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


def explanation_node(state: AgentState) -> dict:
    """Generate an explanation and persist recommendations when DB context exists."""

    risk_score = state.get("risk_score")
    risk_level = state.get("risk_level")
    confidence = state.get("confidence")
    findings = state.get("findings", {})
    investigation_type = state.get("investigation_type")

    if (
        risk_score is None
        or risk_level is None
        or confidence is None
        or investigation_type not in ("url", "email")
    ):
        raise ValueError("Analysis results are required for explanation.")

    explanation = generate_explanation(
        investigation_type=investigation_type,
        findings=findings,
        risk_score=risk_score,
        risk_level=risk_level,
        confidence=confidence,
    )

    db = state.get("db")
    investigation_id = state.get("investigation_id")
    org_id = state.get("org_id")

    if db is not None and investigation_id is not None and org_id is not None:
        recommendations = explanation.get("recommendations", [])

        existing = (
            db.query(Recommendation)
            .filter(
                Recommendation.org_id == org_id,
                Recommendation.investigation_id == investigation_id,
            )
            .first()
        )

        if not existing:
            for recommendation_text in recommendations:
                if isinstance(recommendation_text, str) and recommendation_text.strip():
                    db.add(
                        Recommendation(
                            org_id=org_id,
                            investigation_id=investigation_id,
                            title=recommendation_text.strip()[:255],
                            description=recommendation_text.strip(),
                            priority="medium",
                            status="pending",
                        )
                    )

    return {"explanation": explanation}
