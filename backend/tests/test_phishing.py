
from pathlib import Path

import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.database import Base
from backend.app.models.org import Organization
from backend.app.models.investigation import Investigation
from backend.app.models.evidence import Evidence
from backend.app.agents import phishing


FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(filename: str) -> str:
    return (FIXTURES / filename).read_text(encoding="utf-8")


# ============================================================
# RISK SCORING TESTS
# ============================================================

def test_all_confirmed_detections_produce_high_risk():
    detections = [
        {"code": code, "status": "confirmed"}
        for code in phishing.DETECTION_WEIGHTS
    ]

    score = phishing.calculate_email_risk_score(detections)

    assert score == 100
    assert phishing.get_email_risk_level(score) == "HIGH"


def test_no_detections_produce_low_risk():
    score = phishing.calculate_email_risk_score([])

    assert score == 0
    assert phishing.get_email_risk_level(score) == "LOW"


def test_unconfirmed_detections_do_not_increase_risk():
    detections = [
        {"code": "AUTH_FAIL", "status": "not_detected"},
        {"code": "URGENCY_LANGUAGE", "status": "not_detected"},
    ]

    assert phishing.calculate_email_risk_score(detections) == 0


def test_risk_level_thresholds():
    assert phishing.get_email_risk_level(0) == "LOW"
    assert phishing.get_email_risk_level(29) == "LOW"
    assert phishing.get_email_risk_level(30) == "MEDIUM"
    assert phishing.get_email_risk_level(59) == "MEDIUM"
    assert phishing.get_email_risk_level(60) == "HIGH"
    assert phishing.get_email_risk_level(100) == "HIGH"


# ============================================================
# DATABASE FIXTURE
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
    org = Organization(name="Phishing Analyst Test Organization")
    db.add(org)
    db.commit()
    db.refresh(org)

    investigation = Investigation(
        org_id=org.id,
        title="Phishing Analyst Integration Test",
        investigation_type="email",
        status="queued",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    return org, investigation


# ============================================================
# ANALYST INTEGRATION TESTS
# ============================================================

def test_analyze_phishing_email_saves_evidence(analyst_db):
    org, investigation = create_test_investigation(analyst_db)

    raw_email = load_fixture("phishing_auth_fail.eml")

    result = phishing.analyze_email(
        raw_email,
        analyst_db,
        investigation.id,
        org.id,
    )

    assert result["risk_score"] > 0
    assert result["risk_level"] in {"MEDIUM", "HIGH"}
    assert result["findings"]["detection_count"] > 0

    analyst_db.refresh(investigation)

    assert investigation.risk_score == result["risk_score"]
    assert investigation.risk_level == result["risk_level"]

    evidence_records = (
        analyst_db.query(Evidence)
        .filter(
            Evidence.investigation_id == investigation.id
        )
        .all()
    )

    assert len(evidence_records) == 5
    assert all(
        item.agent == "Phishing Analyst"
        for item in evidence_records
    )


def test_legitimate_email_produces_low_risk(analyst_db):
    org, investigation = create_test_investigation(analyst_db)

    raw_email = load_fixture("legitimate_personal.eml")

    result = phishing.analyze_email(
        raw_email,
        analyst_db,
        investigation.id,
        org.id,
    )

    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"
    assert result["findings"]["detection_count"] == 0


def test_analyze_email_rejects_missing_investigation(analyst_db):
    with pytest.raises(ValueError, match="Investigation not found"):
        phishing.analyze_email(
            load_fixture("phishing_auth_fail.eml"),
            analyst_db,
            999,
            999,
        )
