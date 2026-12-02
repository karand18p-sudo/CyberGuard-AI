
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app import models
from backend.app.database import Base, get_db
from backend.app.models.org import Organization
from backend.app.models.investigation import Investigation
from backend.app.models.evidence import Evidence
from backend.app.models.agent_run import AgentRun
from backend.app.models.recommendation import Recommendation
from backend.app.models.audit_log import AuditLog
from main import app


# --------------------------------------------------
# TEST DATABASE FIXTURE
# --------------------------------------------------

@pytest.fixture
def dashboard_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    db = TestingSessionLocal()

    first_org = Organization(name="Dashboard Test Organization")
    second_org = Organization(name="Another Dashboard Organization")

    db.add_all([first_org, second_org])
    db.commit()
    db.refresh(first_org)
    db.refresh(second_org)

    first_org_id = first_org.id
    second_org_id = second_org.id
    db.close()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield {
            "client": client,
            "org_id": first_org_id,
            "other_org_id": second_org_id,
            "session_factory": TestingSessionLocal,
        }

    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


# --------------------------------------------------
# TEST DATA HELPERS
# --------------------------------------------------

def create_investigation(
    db,
    org_id,
    title,
    investigation_type="url",
    status="completed",
    risk_level=None,
    risk_score=None,
):
    investigation = Investigation(
        org_id=org_id,
        title=title,
        investigation_type=investigation_type,
        status=status,
        risk_level=risk_level,
        risk_score=risk_score,
    )

    db.add(investigation)
    db.flush()

    return investigation


def create_recommendation(db, org_id, investigation_id, title):
    recommendation = Recommendation(
        org_id=org_id,
        investigation_id=investigation_id,
        title=title,
        description=f"Test description for {title}",
        priority="medium",
        status="pending",
    )

    db.add(recommendation)
    db.commit()
    db.refresh(recommendation)

    return recommendation


# --------------------------------------------------
# EMPTY DASHBOARD TEST
# --------------------------------------------------

def test_dashboard_empty_summary(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]

    response = client.get(
        "/api/dashboard/summary",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["organization_id"] == org_id

    assert data["investigations"] == {
        "total": 0,
        "url": 0,
        "email": 0,
    }

    assert data["risk_distribution"] == {
        "high": 0,
        "medium": 0,
        "low": 0,
        "unclassified": 0,
    }

    assert data["status_distribution"] == {
        "queued": 0,
        "running": 0,
        "completed": 0,
        "failed": 0,
    }

    assert data["evidence"]["total"] == 0

    assert data["agents"] == {
        "total_runs": 0,
        "completed": 0,
        "failed": 0,
    }

    assert data["recent_investigations"] == []
    assert data["recent_activity"] == []


# --------------------------------------------------
# DASHBOARD STATISTICS TEST
# --------------------------------------------------

def test_dashboard_statistics(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    first = create_investigation(
        db,
        org_id,
        "High Risk URL",
        "url",
        "completed",
        "HIGH",
        90,
    )

    second = create_investigation(
        db,
        org_id,
        "Medium Risk Email",
        "email",
        "queued",
        "Medium",
        45,
    )

    create_investigation(
        db,
        org_id,
        "Low Risk URL",
        "url",
        "failed",
        "low",
        10,
    )

    create_investigation(
        db,
        org_id,
        "Unclassified Email",
        "email",
        "running",
        None,
        None,
    )

    db.add_all([
        Evidence(
            org_id=org_id,
            investigation_id=first.id,
            evidence_code="URL_REPUTATION",
            agent="URL Analyst",
            tool="VirusTotal",
            code="VT_DETECTION",
            source="VirusTotal",
            observation="Multiple security vendors flagged this URL.",
            status="completed",
        ),
        Evidence(
            org_id=org_id,
            investigation_id=second.id,
            evidence_code="EMAIL_AUTH",
            agent="Phishing Analyst",
            tool="Email Parser",
            code="AUTH_FAIL",
            source="Email headers",
            observation="Email authentication failed.",
            status="completed",
        ),
    ])

    db.add_all([
        AgentRun(
            org_id=org_id,
            investigation_id=first.id,
            agent_name="URL Analyst",
            status="completed",
            input_summary="Analyze URL",
            output_summary="High risk detected",
        ),
        AgentRun(
            org_id=org_id,
            investigation_id=second.id,
            agent_name="Phishing Analyst",
            status="failed",
            input_summary="Analyze email",
            error_message="Test failure",
        ),
    ])

    db.commit()
    db.close()

    response = client.get(
        "/api/dashboard/summary",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["investigations"] == {
        "total": 4,
        "url": 2,
        "email": 2,
    }

    assert data["risk_distribution"] == {
        "high": 1,
        "medium": 1,
        "low": 1,
        "unclassified": 1,
    }

    assert data["status_distribution"] == {
        "queued": 1,
        "running": 1,
        "completed": 1,
        "failed": 1,
    }

    assert data["evidence"]["total"] == 2

    assert data["agents"] == {
        "total_runs": 2,
        "completed": 1,
        "failed": 1,
    }

    assert len(data["recent_investigations"]) == 4
    assert len(data["recent_activity"]) == 2


# --------------------------------------------------
# ORGANIZATION ISOLATION TEST
# --------------------------------------------------

def test_dashboard_isolates_organizations(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    other_org_id = dashboard_client["other_org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    create_investigation(
        db,
        org_id,
        "First Organization Investigation",
        risk_level="HIGH",
    )

    create_investigation(
        db,
        other_org_id,
        "Second Organization Investigation",
        risk_level="HIGH",
    )

    db.commit()
    db.close()

    response = client.get(
        "/api/dashboard/summary",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["investigations"]["total"] == 1
    assert data["risk_distribution"]["high"] == 1
    assert data["recent_investigations"][0]["title"] == (
        "First Organization Investigation"
    )


# --------------------------------------------------
# ORGANIZATION HEADER VALIDATION
# --------------------------------------------------

def test_dashboard_requires_organization_header(dashboard_client):
    client = dashboard_client["client"]

    response = client.get("/api/dashboard/summary")

    assert response.status_code == 422


# --------------------------------------------------
# RECOMMENDATION LIST TEST
# --------------------------------------------------

def test_get_recommendations(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    other_org_id = dashboard_client["other_org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    investigation = create_investigation(
        db,
        org_id,
        "Test Investigation",
    )

    other_investigation = create_investigation(
        db,
        other_org_id,
        "Other Investigation",
    )

    first = create_recommendation(
        db,
        org_id,
        investigation.id,
        "Block suspicious URL",
    )

    first_id = first.id

    create_recommendation(
        db,
        other_org_id,
        other_investigation.id,
        "Review suspicious email",
    )

    db.close()

    response = client.get(
        "/api/dashboard/recommendations",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200

    data = response.json()
    assert len(data) == 1
    assert data[0]["id"] == first_id
    assert data[0]["title"] == "Block suspicious URL"
    assert data[0]["status"] == "pending"
    assert data[0]["title"] == "Block suspicious URL"
    assert data[0]["status"] == "pending"


# --------------------------------------------------
# APPROVE RECOMMENDATION TEST
# --------------------------------------------------

def test_approve_recommendation_creates_audit_log(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    investigation = create_investigation(
        db,
        org_id,
        "Approval Test Investigation",
    )

    recommendation = create_recommendation(
        db,
        org_id,
        investigation.id,
        "Block phishing URL",
    )

    recommendation_id = recommendation.id
    db.close()

    response = client.post(
        f"/api/dashboard/recommendations/{recommendation_id}/decision",
        headers={"X-Org-ID": str(org_id)},
        json={"decision": "approve"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["recommendation"]["status"] == "approved"

    db = session_factory()

    saved_recommendation = db.query(Recommendation).filter(
        Recommendation.id == recommendation_id
    ).first()

    audit_log = db.query(AuditLog).filter(
        AuditLog.org_id == org_id,
        AuditLog.resource_id == str(recommendation_id),
    ).first()

    assert saved_recommendation.status == "approved"
    assert audit_log is not None
    assert audit_log.action == "recommendation.approved"

    db.close()


# --------------------------------------------------
# REJECT RECOMMENDATION TEST
# --------------------------------------------------

def test_reject_recommendation_creates_audit_log(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    investigation = create_investigation(
        db,
        org_id,
        "Rejection Test Investigation",
    )

    recommendation = create_recommendation(
        db,
        org_id,
        investigation.id,
        "Delete suspicious attachment",
    )

    recommendation_id = recommendation.id
    db.close()

    response = client.post(
        f"/api/dashboard/recommendations/{recommendation_id}/decision",
        headers={"X-Org-ID": str(org_id)},
        json={"decision": "reject"},
    )

    assert response.status_code == 200

    assert response.json()["recommendation"]["status"] == "rejected"

    db = session_factory()

    saved_recommendation = db.query(Recommendation).filter(
        Recommendation.id == recommendation_id
    ).first()

    audit_log = db.query(AuditLog).filter(
        AuditLog.org_id == org_id,
        AuditLog.resource_id == str(recommendation_id),
    ).first()

    assert saved_recommendation.status == "rejected"
    assert audit_log is not None
    assert audit_log.action == "recommendation.rejected"

    db.close()


# --------------------------------------------------
# RECOMMENDATION ORGANIZATION ISOLATION TEST
# --------------------------------------------------

def test_recommendation_organization_isolation(dashboard_client):
    client = dashboard_client["client"]
    org_id = dashboard_client["org_id"]
    other_org_id = dashboard_client["other_org_id"]
    session_factory = dashboard_client["session_factory"]

    db = session_factory()

    other_investigation = create_investigation(
        db,
        other_org_id,
        "Other Organization Investigation",
    )

    recommendation = create_recommendation(
        db,
        other_org_id,
        other_investigation.id,
        "Other organization's recommendation",
    )

    recommendation_id = recommendation.id
    db.close()

    response = client.post(
        f"/api/dashboard/recommendations/{recommendation_id}/decision",
        headers={"X-Org-ID": str(org_id)},
        json={"decision": "approve"},
    )

    assert response.status_code == 404

    response = client.get(
        "/api/dashboard/recommendations",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200
    assert response.json() == []
