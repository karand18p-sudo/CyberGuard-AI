
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func

from backend.app.database import Base


class ToolCall(Base):
    __tablename__ = "tool_calls"

    id = Column(Integer, primary_key=True, index=True)

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    investigation_id = Column(
        Integer,
        ForeignKey("investigations.id"),
        nullable=False,
        index=True
    )

    agent_run_id = Column(
        Integer,
        ForeignKey("agent_runs.id"),
        nullable=True
    )

    tool_name = Column(String(100), nullable=False)

    input_summary = Column(Text, nullable=True)
    output_summary = Column(Text, nullable=True)

    status = Column(String(30), nullable=False)
    error_message = Column(Text, nullable=True)

    duration_ms = Column(Integer, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )
