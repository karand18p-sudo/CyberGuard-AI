
from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.sql import func

from backend.app.database import Base


class SafeBrowsingCache(Base):
    __tablename__ = "safebrowsing_cache"

    id = Column(Integer, primary_key=True, index=True)

    url_hash = Column(
        String(64),
        nullable=False,
        unique=True,
        index=True,
    )

    response_json = Column(Text, nullable=False)

    cached_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
