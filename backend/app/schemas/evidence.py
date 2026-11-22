
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class EvidenceCreate(BaseModel):
    agent: str
    tool: str
    code: str
    source: str | None = None
    observation: str
    status: str


class EvidenceResponse(BaseModel):
    id: int
    org_id: int
    investigation_id: int
    evidence_code: str
    agent: str
    tool: str
    code: str
    source: str | None = None
    observation: str
    status: str
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
