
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


def test_url_investigation_endpoint(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    workflow_result = {
        "findings": {"url_check": "completed"},
        "explanation": {"summary": "Test explanation"},
    }

    with patch(
        "backend.app.routers.investigations.run_investigation_workflow",
        return_value=workflow_result,
    ) as mock_workflow:
        response = client.post(
            "/api/investigations/url",
            headers={"X-Org-ID": str(org_id)},
            json={"url": "https://example.com"},
        )

    assert response.status_code == 200
    data = response.json()

    assert data["investigation"]["investigation_type"] == "url"
    assert data["investigation"]["org_id"] == org_id
    assert data["findings"] == workflow_result["findings"]
    assert data["explanation"] == workflow_result["explanation"]

    mock_workflow.assert_called_once()


def test_email_investigation_endpoint(api_client):
    client = api_client["client"]
    org_id = api_client["org_id"]

    workflow_result = {
        "findings": {"email_check": "completed"},
        "explanation": {"summary": "Email test explanation"},
    }

    with patch(
        "backend.app.routers.investigations.run_investigation_workflow",
        return_value=workflow_result,
    ) as mock_workflow:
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

    assert response.status_code == 200
    data = response.json()

    assert data["investigation"]["investigation_type"] == "email"
    assert data["investigation"]["org_id"] == org_id
    assert data["findings"] == workflow_result["findings"]

    mock_workflow.assert_called_once()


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
