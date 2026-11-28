
from typing import Any, TypedDict

from sqlalchemy.orm import Session


class AgentState(TypedDict, total=False):
    """
    Shared state passed between CyberGuard AI LangGraph nodes.
    """

    # Investigation context
    investigation_id: int
    org_id: int
    investigation_type: str

    # Agent execution tracking
    agent_run_id: int

    # Analysis input
    url: str
    raw_email: str

    # Database session
    db: Session

    # Agent execution status
    status: str
    current_agent: str
    agent_results: dict[str, Any]

    # Analysis findings
    explanation: dict[str, Any]
    risk_score: int
    risk_level: str
    confidence: float
    summary: str

    # Error tracking
    error: str
