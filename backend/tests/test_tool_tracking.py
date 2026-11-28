
from unittest.mock import MagicMock

import pytest

from backend.app.models.tool_call import ToolCall
from backend.app.services.tool_tracking import (
    _safe_output_summary,
    run_tracked_tool,
)


def test_tracked_tool_success():
    """A successful tool execution should create a completed ToolCall."""

    db = MagicMock()

    expected_result = {
        "status": "safe",
        "malicious": False,
        "detection_count": 0,
    }

    result = run_tracked_tool(
        db=db,
        org_id=1,
        investigation_id=10,
        agent_run_id=20,
        tool_name="VirusTotal",
        input_summary="URL reputation check",
        operation=lambda: expected_result,
    )

    assert result == expected_result

    db.add.assert_called_once()
    db.commit.assert_called_once()
    db.rollback.assert_not_called()

    tool_call = db.add.call_args.args[0]

    assert isinstance(tool_call, ToolCall)
    assert tool_call.org_id == 1
    assert tool_call.investigation_id == 10
    assert tool_call.agent_run_id == 20
    assert tool_call.tool_name == "VirusTotal"
    assert tool_call.input_summary == "URL reputation check"
    assert tool_call.status == "completed"
    assert tool_call.duration_ms >= 0
    assert '"malicious": false' in tool_call.output_summary


def test_tracked_tool_failure():
    """A failed tool execution should create a failed ToolCall."""

    db = MagicMock()

    def failing_operation():
        raise ValueError("Sensitive internal error details")

    with pytest.raises(ValueError, match="Sensitive internal error details"):
        run_tracked_tool(
            db=db,
            org_id=2,
            investigation_id=30,
            agent_run_id=40,
            tool_name="DNS Lookup",
            input_summary="DNS records lookup",
            operation=failing_operation,
        )

    db.rollback.assert_called_once()
    db.add.assert_called_once()
    db.commit.assert_called_once()

    tool_call = db.add.call_args.args[0]

    assert isinstance(tool_call, ToolCall)
    assert tool_call.org_id == 2
    assert tool_call.investigation_id == 30
    assert tool_call.agent_run_id == 40
    assert tool_call.tool_name == "DNS Lookup"
    assert tool_call.status == "failed"
    assert tool_call.error_message == "ValueError"
    assert "Sensitive internal error details" not in (
        tool_call.error_message or ""
    )
    assert tool_call.duration_ms >= 0


def test_safe_output_summary_excludes_sensitive_observation():
    """Tool output summaries should not store arbitrary observation text."""

    result = {
        "status": "completed",
        "malicious": False,
        "observation": "Sensitive email or internal content",
        "api_key": "secret-api-key",
    }

    summary = _safe_output_summary(result)

    assert "completed" in summary
    assert "Sensitive email or internal content" not in summary
    assert "secret-api-key" not in summary
    assert "api_key" not in summary


def test_safe_output_summary_handles_non_dictionary():
    """Non-dictionary results should produce a safe type summary."""

    summary = _safe_output_summary("example result")

    assert summary == "str"
