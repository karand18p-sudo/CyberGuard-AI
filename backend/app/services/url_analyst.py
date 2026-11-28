
from urllib.parse import urlsplit

import tldextract
from sqlalchemy.orm import Session

from backend.app.models.investigation import Investigation
from backend.app.services.evidence import add_evidence
from backend.app.services.tool_tracking import run_tracked_tool
from backend.app.security.ssrf_guard import validate_url

from backend.app.tools.virustotal import check_url_reputation
from backend.app.tools.safebrowsing import check_url_safebrowsing
from backend.app.tools.lookalike import analyze_lookalike
from backend.app.tools.dns_tools import get_dns_records
from backend.app.tools.rdap import get_domain_age


# Risk scoring weights
SCORE_SAFE_BROWSING = 60
SCORE_VIRUSTOTAL = 55
SCORE_LOOKALIKE = 25
SCORE_PUNYCODE = 30
SCORE_NEW_DOMAIN = 15


def calculate_risk_score(
    virustotal: dict,
    safebrowsing: dict,
    lookalike: dict,
    domain_age: dict,
) -> int:
    """Calculate URL risk score from confirmed findings."""

    score = 0

    if (
        safebrowsing.get("status") == "success"
        and safebrowsing.get("threat_detected") is True
    ):
        score += SCORE_SAFE_BROWSING

    if (
        virustotal.get("status") == "success"
        and virustotal.get("malicious") is True
    ):
        score += SCORE_VIRUSTOTAL

    lookalike_code = lookalike.get("evidence_code")

    if lookalike_code == "LOOKALIKE_DOMAIN_DETECTED":
        score += SCORE_LOOKALIKE
    elif lookalike_code == "PUNYCODE_DOMAIN_DETECTED":
        score += SCORE_PUNYCODE

    if domain_age.get("evidence_code") == "DOMAIN_NEW_UNDER_30D":
        score += SCORE_NEW_DOMAIN

    return min(score, 100)


def get_risk_level(score: int) -> str:
    """Convert score into a severity level."""

    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def calculate_confidence(
    virustotal: dict,
    safebrowsing: dict,
    lookalike: dict,
    domain_age: dict,
) -> float:
    """
    Calculate confidence based on how many independent checks
    returned usable results.
    """

    completed_checks = 0

    if virustotal.get("status") == "success":
        completed_checks += 1

    if safebrowsing.get("status") == "success":
        completed_checks += 1

    if lookalike.get("evidence_code") in (
        "LOOKALIKE_NOT_DETECTED",
        "LOOKALIKE_DOMAIN_DETECTED",
        "PUNYCODE_DOMAIN_DETECTED",
    ):
        completed_checks += 1

    if domain_age.get("evidence_code") in (
        "DOMAIN_AGE_AVAILABLE",
        "DOMAIN_NEW_UNDER_30D",
    ):
        completed_checks += 1

    return round((completed_checks / 4) * 100, 2)


def analyze_url(
    url: str,
    db: Session,
    investigation_id: int,
    org_id: int,
    agent_run_id: int | None = None,
) -> dict:
    """Run URL reputation checks and save the analysis."""

    # Validate and normalize URL to prevent SSRF
    url = validate_url(url)
    parsed_url = urlsplit(url)

    # Verify investigation belongs to the organization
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

    # Extract hostname and registered domain
    hostname = parsed_url.hostname.lower()

    extracted = tldextract.extract(hostname)
    domain = extracted.top_domain_under_public_suffix

    if not domain:
        domain = hostname

    # Run and track actual tool executions
    vt_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="VirusTotal",
        input_summary="URL reputation check",
        operation=lambda: check_url_reputation(url, db),
    )

    sb_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="Google Safe Browsing",
        input_summary="URL threat check",
        operation=lambda: check_url_safebrowsing(url, db),
    )

    lookalike_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="Lookalike Detection",
        input_summary="Domain similarity check",
        operation=lambda: analyze_lookalike(hostname),
    )

    dns_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="DNS Lookup",
        input_summary="Domain DNS record lookup",
        operation=lambda: get_dns_records(domain),
    )

    domain_age_result = run_tracked_tool(
        db=db,
        org_id=org_id,
        investigation_id=investigation_id,
        agent_run_id=agent_run_id,
        tool_name="RDAP Domain Age",
        input_summary="Domain registration age lookup",
        operation=lambda: get_domain_age(domain),
    )

    # Calculate risk and confidence
    risk_score = calculate_risk_score(
        vt_result,
        sb_result,
        lookalike_result,
        domain_age_result,
    )

    risk_level = get_risk_level(risk_score)

    confidence = calculate_confidence(
        vt_result,
        sb_result,
        lookalike_result,
        domain_age_result,
    )

    # Prepare evidence records
    findings = [
        (
            "VirusTotal",
            vt_result.get("evidence_code", "SOURCE_UNAVAILABLE"),
            vt_result.get("observation", "No observation available."),
            vt_result.get("status", "unavailable"),
        ),
        (
            "Google Safe Browsing",
            sb_result.get("evidence_code", "SOURCE_UNAVAILABLE"),
            sb_result.get("observation", "No observation available."),
            sb_result.get("status", "unavailable"),
        ),
        (
            "Lookalike Detection",
            lookalike_result.get(
                "evidence_code",
                "LOOKALIKE_CHECK_UNAVAILABLE",
            ),
            str(lookalike_result),
            "confirmed"
            if lookalike_result.get("evidence_code") in (
                "LOOKALIKE_DOMAIN_DETECTED",
                "PUNYCODE_DOMAIN_DETECTED",
            )
            else "not_detected"
            if lookalike_result.get("evidence_code") == "LOOKALIKE_NOT_DETECTED"
            else "unavailable",
        ),
        (
            "DNS Lookup",
            "DNS_RECORDS_CHECKED",
            str(dns_result),
            "completed",
        ),
        (
            "RDAP Domain Age",
            domain_age_result.get(
                "evidence_code",
                "DOMAIN_AGE_UNAVAILABLE",
            ),
            str(domain_age_result),
            "confirmed"
            if domain_age_result.get("evidence_code") == "DOMAIN_NEW_UNDER_30D"
            else "completed"
            if domain_age_result.get("evidence_code") == "DOMAIN_AGE_AVAILABLE"
            else "unavailable",
        ),
    ]

    # Save evidence records
    for tool, code, observation, status in findings:
        add_evidence(
            db=db,
            investigation_id=investigation_id,
            org_id=org_id,
            agent="URL Analyst",
            tool=tool,
            code=code,
            source=tool,
            observation=observation,
            status=status,
        )

    # Update investigation
    summary = (
        f"URL analysis completed. Risk: {risk_level} "
        f"({risk_score}/100). Confidence: {confidence}%."
    )

    investigation.risk_score = risk_score
    investigation.risk_level = risk_level
    investigation.confidence = confidence
    investigation.summary = summary

    db.commit()
    db.refresh(investigation)

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "summary": summary,
        "findings": {
            "virustotal": vt_result,
            "safebrowsing": sb_result,
            "lookalike": lookalike_result,
            "dns": dns_result,
            "domain_age": domain_age_result,
        },
    }
