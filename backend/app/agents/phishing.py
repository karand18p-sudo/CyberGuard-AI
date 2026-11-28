
from sqlalchemy.orm import Session

from backend.app.models.investigation import Investigation
from backend.app.services.evidence import add_evidence
from backend.app.services.tool_tracking import run_tracked_tool
from backend.app.tools.email_parser import parse_email


# Risk weights for confirmed phishing indicators.
DETECTION_WEIGHTS = {
    "AUTH_FAIL": 35,
    "REPLYTO_MISMATCH": 30,
    "DISPLAY_NAME_IMPERSONATION": 30,
    "URGENCY_LANGUAGE": 10,
    "SHORTENER_OR_REDIRECT": 20,
}


def calculate_email_risk_score(detections: list[dict]) -> int:
    """Calculate email risk from confirmed phishing indicators."""

    confirmed_codes = {
        detection["code"]
        for detection in detections
        if detection.get("status") == "confirmed"
    }

    score = sum(
        weight
        for code, weight in DETECTION_WEIGHTS.items()
        if code in confirmed_codes
    )

    return min(score, 100)


def get_email_risk_level(score: int) -> str:
    """Convert an email risk score into a severity level."""

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def analyze_email(
    raw_email: str,
    db: Session,
    investigation_id: int,
    org_id: int,
    agent_run_id: int | None = None,
) -> dict:
    """
    Analyze an email using local phishing detection rules.

    Parses the email, calculates its risk score, saves evidence,
    and updates the associated investigation.

    No external API or LLM is required.
    """

    # Verify that the investigation belongs to this organization.
    investigation = (
        db.query(Investigation)
        .filter(
            Investigation.id == investigation_id,
            Investigation.org_id == org_id,
        )
        .first()
    )

    if investigation is None:
        raise ValueError(
            "Investigation not found for this organization."
        )

    # Parse the email and track the parser execution.
    parsed_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="Email Parser",
        input_summary="Email headers, body and links parsed locally",
        operation=lambda: parse_email(raw_email),
    )

    detections = parsed_result["detections"]

    # Calculate risk and severity.
    risk_score = calculate_email_risk_score(detections)
    risk_level = get_email_risk_level(risk_score)

    # All five local detection rules execute without external dependencies.
    # This measures check coverage, not certainty that an email is safe.
    confidence = 100.0

    detected_by_code = {
        detection["code"]: detection
        for detection in detections
    }

    # Record all five checks, including indicators not detected.
    for code in DETECTION_WEIGHTS:
        detection = detected_by_code.get(code)

        if detection:
            observation = detection["observation"]
            status = "confirmed"
        else:
            observation = (
                f"No {code} indicator was detected by the email parser."
            )
            status = "not_detected"

        add_evidence(
            db=db,
            investigation_id=investigation_id,
            org_id=org_id,
            agent="Phishing Analyst",
            tool="Email Parser",
            code=code,
            source="Local email content",
            observation=observation,
            status=status,
        )

    # Update investigation results.
    summary = (
        f"Email analysis completed. Risk: {risk_level} "
        f"({risk_score}/100). Confidence: {confidence}%."
    )

    investigation.risk_score = risk_score
    investigation.risk_level = risk_level
    investigation.confidence = confidence
    investigation.summary = summary

    db.commit()
    db.refresh(investigation)

    return {
        "subject": parsed_result["subject"],
        "from": parsed_result["from"],
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "summary": summary,
        "findings": parsed_result,
    }
