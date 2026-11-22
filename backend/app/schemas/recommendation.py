
from datetime import datetime
from pydantic import BaseModel, ConfigDict


class RecommendationCreate(BaseModel):
    title: str
    description: str
    priority: str = "medium"


class RecommendationResponse(BaseModel):
    id: int
    org_id: int
    investigation_id: int
    title: str
    description: str
    priority: str
    status: str
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
