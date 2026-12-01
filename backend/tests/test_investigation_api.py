
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app import models
from backend.app.database import Base, get_db
from backend.app.models.org import Organization
from backend.app.models.investigation import Investigation
from backend.app.models.agent_run import AgentRun
from backend.app.models.tool_call import ToolCall
from main import app


@pytest.fixture
def api_client():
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

    first_org = Organization(name="API Test Organization")
    second_org = Organization(name="Another API Organization")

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


def create_test_investigation(session_factory, org_id):
    db = session_factory()

    investigation = Investigation(
        org_id=org_id,
        title="Test Investigation",
        investigation_type="url",
        status="completed",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    investigation_id = investigation.id
    db.close()

    return investigation_id


# --------------------------------------------------
# URL INVESTIGATION TESTS
# --------------------------------------------------

def test_url_investigation_endpoint(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    with patch(
        "backend.app.routers.investigations.execute_background_investigation"
    ) as mock_background:
        response = client.post(
            "/api/investigations/url",
            headers={"X-Org-ID": str(org_id)},
            json={"url": "https://example.com"},
        )

    assert response.status_code == 202

    data = response.json()
    assert data["investigation"]["investigation_type"] == "url"
    assert data["investigation"]["org_id"] == org_id
    assert data["investigation"]["status"] == "queued"
    assert data["message"] == "Investigation queued successfully."

    mock_background.assert_called_once()


def test_missing_organization_header(api_client):
    client = api_client["client"]

    response = client.post(
        "/api/investigations/url",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 422


def test_invalid_url_returns_422(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    response = client.post(
        "/api/investigations/url",
        headers={"X-Org-ID": str(org_id)},
        json={"url": "not-a-valid-url"},
    )

    assert response.status_code == 422


# --------------------------------------------------
# EMAIL INVESTIGATION TESTS
# --------------------------------------------------

def test_email_investigation_endpoint(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    with patch(
        "backend.app.routers.investigations.execute_background_investigation"
    ) as mock_background:
        response = client.post(
            "/api/investigations/email",
            headers={"X-Org-ID": str(org_id)},
            json={
                "raw_email": (
                    "From: sender@example.com\n"
                    "Subject: Test email\n\n"
                    "This is a test email."
                )
            },
        )

    assert response.status_code == 202

    data = response.json()
    assert data["investigation"]["investigation_type"] == "email"
    assert data["investigation"]["org_id"] == org_id
    assert data["investigation"]["status"] == "queued"

    mock_background.assert_called_once()


# --------------------------------------------------
# INVESTIGATION RETRIEVAL TESTS
# --------------------------------------------------

def test_get_investigation_success(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    investigation_id = create_test_investigation(
        api_client["session_factory"],
        org_id,
    )

    response = client.get(
        f"/api/investigations/{investigation_id}",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200
    assert response.json()["investigation"]["id"] == investigation_id
    assert response.json()["investigation"]["org_id"] == org_id
    assert response.json()["evidence"] == []


def test_other_organization_cannot_access_investigation(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]
    other_org_id = api_client["other_org_id"]

    investigation_id = create_test_investigation(
        api_client["session_factory"],
        org_id,
    )

    response = client.get(
        f"/api/investigations/{investigation_id}",
        headers={"X-Org-ID": str(other_org_id)},
    )

    assert response.status_code == 404


# --------------------------------------------------
# INVESTIGATION TIMELINE TESTS
# --------------------------------------------------

def test_get_investigation_timeline_success(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]
    session_factory = api_client["session_factory"]

    db = session_factory()

    investigation = Investigation(
        org_id=org_id,
        title="Timeline Test",
        investigation_type="url",
        status="completed",
        risk_level="High",
        risk_score=85,
        confidence=90,
        summary="Test investigation",
    )

    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    agent_run = AgentRun(
        org_id=org_id,
        investigation_id=investigation.id,
        agent_name="URL Analyst",
        status="completed",
        input_summary="Analyze example URL",
        output_summary="High risk detected",
    )

    db.add(agent_run)
    db.commit()
    db.refresh(agent_run)

    tool_call = ToolCall(
        org_id=org_id,
        investigation_id=investigation.id,
        agent_run_id=agent_run.id,
        tool_name="VirusTotal",
        status="completed",
        duration_ms=250,
    )

    db.add(tool_call)
    db.commit()

    investigation_id = investigation.id
    db.close()

    response = client.get(
        f"/api/investigations/{investigation_id}/timeline",
        headers={"X-Org-ID": str(org_id)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["investigation_id"] == investigation_id
    assert data["status"] == "completed"
    assert data["risk_level"] == "High"
    assert data["risk_score"] == 85
    assert data["confidence"] == 90

    assert len(data["agent_runs"]) == 1
    assert data["agent_runs"][0]["agent_name"] == "URL Analyst"
    assert data["agent_runs"][0]["status"] == "completed"

    assert len(data["tool_calls"]) == 1
    assert data["tool_calls"][0]["tool_name"] == "VirusTotal"
    assert data["tool_calls"][0]["status"] == "completed"
    assert data["tool_calls"][0]["duration_ms"] == 250


def test_timeline_rejects_other_organization(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]
    other_org_id = api_client["other_org_id"]

    investigation_id = create_test_investigation(
        api_client["session_factory"],
        org_id,
    )

    response = client.get(
        f"/api/investigations/{investigation_id}/timeline",
        headers={"X-Org-ID": str(other_org_id)},
    )

    assert response.status_code == 404


def test_timeline_requires_organization_header(api_client):
    client = api_client["client"]

    response = client.get(
        "/api/investigations/1/timeline",
    )

    assert response.status_code == 422

def test_email_content_over_100000_characters_returns_422(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    response = client.post(
        "/api/investigations/email",
        headers={"X-Org-ID": str(org_id)},
        json={"raw_email": "A" * 100001},
    )

    assert response.status_code == 422
