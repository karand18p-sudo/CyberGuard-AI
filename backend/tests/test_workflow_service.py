
from unittest.mock import MagicMock, patch

import pytest

from backend.app.models.investigation import Investigation
from backend.app.services.workflow_service import run_investigation_workflow


@pytest.fixture
def mock_db():
    db = MagicMock()
    investigation = MagicMock(spec=Investigation)
    investigation.id = 1
    investigation.org_id = 1
    investigation.investigation_type = "url"

    db.query.return_value.filter.return_value.first.return_value = investigation

    return db, investigation


def test_workflow_success(mock_db):
    db, investigation = mock_db

    workflow_result = {
        "summary": "URL analysis completed.",
        "risk_score": 20,
        "risk_level": "LOW",
        "confidence": 90,
        "findings": {},
    }

    with patch(
        "backend.app.services.workflow_service.workflow.invoke",
        return_value=workflow_result,
    ) as mock_invoke:
        result = run_investigation_workflow(
            db=db,
            investigation_id=1,
            org_id=1,
            investigation_type="url",
            url="https://example.com",
        )

    assert result["summary"] == "URL analysis completed."
    assert result["risk_level"] == "LOW"
    assert "db" not in result

    mock_invoke.assert_called_once()
    assert investigation.status == "completed"
    assert db.commit.call_count == 2


def test_workflow_rejects_unsupported_type():
    with pytest.raises(ValueError, match="Unsupported investigation type"):
        run_investigation_workflow(
            db=MagicMock(),
            investigation_id=1,
            org_id=1,
            investigation_type="unknown",
        )


def test_workflow_requires_url():
    with pytest.raises(ValueError, match="URL is required"):
        run_investigation_workflow(
            db=MagicMock(),
            investigation_id=1,
            org_id=1,
            investigation_type="url",
        )


def test_workflow_requires_email():
    with pytest.raises(ValueError, match="Raw email content is required"):
        run_investigation_workflow(
            db=MagicMock(),
            investigation_id=1,
            org_id=1,
            investigation_type="email",
        )


def test_workflow_rejects_missing_investigation():
    db = MagicMock()
    db.query.return_value.filter.return_value.first.return_value = None

    with pytest.raises(ValueError, match="Investigation not found"):
        run_investigation_workflow(
            db=db,
            investigation_id=999,
            org_id=1,
            investigation_type="url",
            url="https://example.com",
        )

def test_workflow_failure_updates_status(mock_db):
    db, investigation = mock_db

    with patch(
        "backend.app.services.workflow_service.workflow.invoke",
        side_effect=RuntimeError("Agent execution failed"),
    ):
        with pytest.raises(RuntimeError, match="Agent execution failed"):
            run_investigation_workflow(
                db=db,
                investigation_id=1,
                org_id=1,
                investigation_type="url",
                url="https://example.com",
            )

    assert investigation.status == "failed"
    assert db.rollback.call_count == 1
    assert db.commit.call_count == 2
