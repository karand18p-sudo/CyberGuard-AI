
import json
from time import perf_counter
from typing import Any, Callable

from sqlalchemy.orm import Session

from backend.app.models.tool_call import ToolCall


def _safe_output_summary(result: Any) -> str:
    """Keep tool output summaries short and avoid storing sensitive content."""

    if not isinstance(result, dict):
        return type(result).__name__

    allowed_keys = (
        "status",
        "evidence_code",
        "malicious",
        "threat_detected",
        "detection_count",
    )

    summary = {
        key: result[key]
        for key in allowed_keys
        if key in result
    }

    if not summary:
        summary = {"result": "Tool completed."}

    return json.dumps(summary, default=str)[:500]


def run_tracked_tool(
    *,
    db: Session,
    org_id: int,
    investigation_id: int,
    agent_run_id: int | None,
    tool_name: str,
    input_summary: str,
    operation: Callable[[], Any],
) -> Any:
    """Run a tool and save its execution status and duration."""

    started = perf_counter()

    try:
        result = operation()

        duration_ms = int((perf_counter() - started) * 1000)

        tool_call = ToolCall(
            org_id=org_id,
            investigation_id=investigation_id,
            agent_run_id=agent_run_id,
            tool_name=tool_name,
            input_summary=input_summary,
            output_summary=_safe_output_summary(result),
            status="completed",
            duration_ms=duration_ms,
        )

        db.add(tool_call)
        db.commit()

        return result

    except Exception as exc:
        duration_ms = int((perf_counter() - started) * 1000)

        # Clear any failed or incomplete database transaction.
        db.rollback()

        failed_call = ToolCall(
            org_id=org_id,
            investigation_id=investigation_id,
            agent_run_id=agent_run_id,
            tool_name=tool_name,
            input_summary=input_summary,
            status="failed",
            error_message=type(exc).__name__,
            duration_ms=duration_ms,
        )

        try:
            db.add(failed_call)
            db.commit()
        except Exception:
            # Do not hide the original tool error if tracking also fails.
            db.rollback()

        raise
