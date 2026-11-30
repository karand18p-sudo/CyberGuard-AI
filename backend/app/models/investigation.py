
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    Float,
    Boolean,
)
from sqlalchemy.sql import func

from backend.app.database import Base


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)

    org_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True
    )

    title = Column(String(255), nullable=False)
    investigation_type = Column(String(20), nullable=False)

    status = Column(String(20), nullable=False, default="queued")

    risk_level = Column(String(20), nullable=True)
    risk_score = Column(Float, nullable=True)
    confidence = Column(Float, nullable=True)

    summary = Column(Text, nullable=True)

    is_demo = Column(Boolean, nullable=False, default=False, server_default="0")

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    updated_at = Column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now()
    )
