
from datetime import datetime
from pydantic import BaseModel


class TimelineEvent(BaseModel):
    event_type: str
    title: str
    description: str | None = None
    timestamp: datetime | None = None
    status: str | None = None
