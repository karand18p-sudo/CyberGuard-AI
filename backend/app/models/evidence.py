
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func

from backend.app.database import Base


class Evidence(Base):
    __tablename__ = "evidence"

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

    evidence_code = Column(String(30), nullable=False)

    agent = Column(String(100), nullable=False)
    tool = Column(String(100), nullable=False)
    code = Column(String(100), nullable=False)

    source = Column(String(500), nullable=True)
    observation = Column(Text, nullable=False)
    status = Column(String(30), nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )
