
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class InvestigationCreate(BaseModel):
    title: str
    investigation_type: str


class InvestigationResponse(BaseModel):
    id: int
    org_id: int
    title: str
    investigation_type: str
    status: str
    risk_level: Optional[str] = None
    risk_score: Optional[float] = None
    confidence: Optional[float] = None
    summary: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)
