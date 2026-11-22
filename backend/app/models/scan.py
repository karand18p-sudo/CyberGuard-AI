
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, Float
from sqlalchemy.sql import func

from backend.app.database import Base


class Scan(Base):
    __tablename__ = "scans"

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
        nullable=True,
        index=True
    )

    scan_type = Column(String(20), nullable=False)
    target = Column(Text, nullable=False)

    risk_level = Column(String(20), nullable=True)
    risk_score = Column(Float, nullable=True)

    status = Column(String(30), nullable=False, default="pending")
    result_summary = Column(Text, nullable=True)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )
 