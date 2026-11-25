
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.database import Base
from backend.app.models.org import Organization
from backend.app.models.investigation import Investigation
from backend.app.models.evidence import Evidence
from backend.app.services import url_analyst
from backend.app.security.ssrf_guard import validate_url


# ============================================================
# SCORING TESTS
# ============================================================

def test_all_malicious_findings():
    vt = {"status": "success", "malicious": True}
    sb = {"status": "success", "threat_detected": True}
    lookalike = {"evidence_code": "LOOKALIKE_DOMAIN_DETECTED"}
    age = {"evidence_code": "DOMAIN_NEW_UNDER_30D"}

    score = url_analyst.calculate_risk_score(
        vt, sb, lookalike, age
    )

    assert score == 100
    assert url_analyst.get_risk_level(score) == "HIGH"
    assert url_analyst.calculate_confidence(
        vt, sb, lookalike, age
    ) == 100.0


def test_clean_findings():
    vt = {"status": "success", "malicious": False}
    sb = {"status": "success", "threat_detected": False}
    lookalike = {"evidence_code": "LOOKALIKE_NOT_DETECTED"}
    age = {"evidence_code": "DOMAIN_AGE_AVAILABLE"}

    score = url_analyst.calculate_risk_score(
        vt, sb, lookalike, age
    )

    assert score == 0
    assert url_analyst.get_risk_level(score) == "LOW"
    assert url_analyst.calculate_confidence(
        vt, sb, lookalike, age
    ) == 100.0


def test_unavailable_sources_reduce_confidence():
    vt = {"status": "unavailable", "malicious": None}
    sb = {"status": "unavailable", "threat_detected": None}
    lookalike = {"evidence_code": "LOOKALIKE_NOT_DETECTED"}
    age = {"evidence_code": "DOMAIN_AGE_UNAVAILABLE"}

    score = url_analyst.calculate_risk_score(
        vt, sb, lookalike, age
    )

    assert score == 0
    assert url_analyst.get_risk_level(score) == "LOW"
    assert url_analyst.calculate_confidence(
        vt, sb, lookalike, age
    ) == 25.0


def test_punycode_increases_risk():
    vt = {"status": "success", "malicious": False}
    sb = {"status": "success", "threat_detected": False}
    lookalike = {"evidence_code": "PUNYCODE_DOMAIN_DETECTED"}
    age = {"evidence_code": "DOMAIN_AGE_AVAILABLE"}

    score = url_analyst.calculate_risk_score(
        vt, sb, lookalike, age
    )

    assert score == 30
    assert url_analyst.get_risk_level(score) == "MEDIUM"


def test_risk_score_is_capped_at_100():
    vt = {"status": "success", "malicious": True}
    sb = {"status": "success", "threat_detected": True}
    lookalike = {"evidence_code": "PUNYCODE_DOMAIN_DETECTED"}
    age = {"evidence_code": "DOMAIN_NEW_UNDER_30D"}

    assert url_analyst.calculate_risk_score(
        vt, sb, lookalike, age
    ) == 100


def test_risk_level_thresholds():
    assert url_analyst.get_risk_level(0) == "LOW"
    assert url_analyst.get_risk_level(29) == "LOW"
    assert url_analyst.get_risk_level(30) == "MEDIUM"
    assert url_analyst.get_risk_level(59) == "MEDIUM"
    assert url_analyst.get_risk_level(60) == "HIGH"
    assert url_analyst.get_risk_level(100) == "HIGH"


# ============================================================
# DATABASE FIXTURES
# ============================================================

@pytest.fixture
def analyst_db():
    engine = create_engine("sqlite:///:memory:")

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    session = TestingSessionLocal()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_test_investigation(db):
    org = Organization(name="URL Analyst Test Organization")
    db.add(org)
    db.commit()
    db.refresh(org)

    investigation = Investigation(
        org_id=org.id,
        title="URL Analyst Integration Test",
        investigation_type="url",
        status="queued",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    return org, investigation


# ============================================================
# FULL URL ANALYST INTEGRATION TESTS
# ============================================================

def test_analyze_url_runs_all_tools_and_saves_evidence(
    analyst_db, monkeypatch
):
    org, investigation = create_test_investigation(analyst_db)

    calls = []

    def mock_vt(url, db):
        calls.append("virustotal")
        return {
            "status": "success",
            "evidence_code": "VT_MALICIOUS_UNDER_3",
            "malicious": False,
            "observation": "No significant detections.",
        }

    def mock_sb(url, db):
        calls.append("safebrowsing")
        return {
            "status": "success",
            "evidence_code": "SB_NO_MATCH",
            "threat_detected": False,
            "observation": "No threats detected.",
        }

    def mock_lookalike(domain):
        calls.append("lookalike")
        return {
            "evidence_code": "LOOKALIKE_NOT_DETECTED",
            "observation": "No lookalike detected.",
        }

    def mock_dns(domain):
        calls.append("dns")
        return {
            "domain": domain,
            "a_records": ["93.184.216.34"],
            "mx_records": [],
        }

    def mock_rdap(domain):
        calls.append("rdap")
        return {
            "evidence_code": "DOMAIN_AGE_AVAILABLE",
            "domain": domain,
            "age_days": 500,
        }

    monkeypatch.setattr(
        url_analyst, "check_url_reputation", mock_vt
    )
    monkeypatch.setattr(
        url_analyst, "check_url_safebrowsing", mock_sb
    )
    monkeypatch.setattr(
        url_analyst, "analyze_lookalike", mock_lookalike
    )
    monkeypatch.setattr(
        url_analyst, "get_dns_records", mock_dns
    )
    monkeypatch.setattr(
        url_analyst, "get_domain_age", mock_rdap
    )

    result = url_analyst.analyze_url(
        "https://example.com",
        analyst_db,
        investigation.id,
        org.id,
    )

    assert set(calls) == {
        "virustotal",
        "safebrowsing",
        "lookalike",
        "dns",
        "rdap",
    }
    assert len(calls) == 5

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["confidence"] == 100.0

    analyst_db.refresh(investigation)

    assert investigation.risk_score == 0
    assert investigation.risk_level == "LOW"
    assert investigation.confidence == 100.0

    evidence_records = (
        analyst_db.query(Evidence)
        .filter(
            Evidence.investigation_id == investigation.id
        )
        .all()
    )

    assert len(evidence_records) == 5
    assert all(
        item.agent == "URL Analyst"
        for item in evidence_records
    )


def test_analyze_url_unavailable_sources_reduce_confidence(
    analyst_db, monkeypatch
):
    org, investigation = create_test_investigation(analyst_db)

    monkeypatch.setattr(
        url_analyst,
        "check_url_reputation",
        lambda url, db: {
            "status": "unavailable",
            "evidence_code": "SOURCE_UNAVAILABLE",
            "malicious": None,
            "observation": "VirusTotal unavailable.",
        },
    )

    monkeypatch.setattr(
        url_analyst,
        "check_url_safebrowsing",
        lambda url, db: {
            "status": "unavailable",
            "evidence_code": "SOURCE_UNAVAILABLE",
            "threat_detected": None,
            "observation": "Safe Browsing unavailable.",
        },
    )

    monkeypatch.setattr(
        url_analyst,
        "analyze_lookalike",
        lambda domain: {
            "evidence_code": "LOOKALIKE_NOT_DETECTED",
        },
    )

    monkeypatch.setattr(
        url_analyst,
        "get_dns_records",
        lambda domain: {
            "domain": domain,
            "a_records": [],
            "mx_records": [],
        },
    )

    monkeypatch.setattr(
        url_analyst,
        "get_domain_age",
        lambda domain: {
            "evidence_code": "DOMAIN_AGE_UNAVAILABLE",
            "age_days": None,
        },
    )

    result = url_analyst.analyze_url(
        "https://example.com",
        analyst_db,
        investigation.id,
        org.id,
    )

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["confidence"] == 25.0

    evidence_records = (
        analyst_db.query(Evidence)
        .filter(
            Evidence.investigation_id == investigation.id
        )
        .all()
    )

    assert len(evidence_records) == 5


def test_analyze_url_rejects_invalid_url(analyst_db):
    with pytest.raises(ValueError):
        url_analyst.analyze_url(
            "javascript:alert(1)",
            analyst_db,
            1,
            1,
        )


def test_analyze_url_rejects_missing_investigation(analyst_db):
    with pytest.raises(ValueError, match="Investigation not found"):
        url_analyst.analyze_url(
            "https://example.com",
            analyst_db,
            999,
            999,
        )
