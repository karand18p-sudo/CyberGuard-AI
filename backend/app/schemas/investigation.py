
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from urllib.parse import urlsplit


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    investigation_type: Literal["url", "email"]

    model_config = ConfigDict(extra="forbid")


class URLInvestigationRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    title: str | None = Field(default=None, max_length=255)

    model_config = ConfigDict(extra="forbid")

    @field_validator("url")
    @classmethod
    def validate_url_format(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("URL cannot be empty.")

        parsed = urlsplit(value)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("A valid HTTP or HTTPS URL is required.")

        return value


class EmailInvestigationRequest(BaseModel):
    raw_email: str = Field(min_length=1, max_length=100000)
    title: str | None = Field(default=None, max_length=255)

    model_config = ConfigDict(extra="forbid")

    @field_validator("raw_email")
    @classmethod
    def validate_email_content(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Email content cannot be empty.")

        return value


class InvestigationResponse(BaseModel):
    id: int
    org_id: int
    title: str
    investigation_type: str
    status: str
    risk_level: str | None = None
    risk_score: float | None = None
    confidence: float | None = None
    summary: str | None = None
    is_demo: bool = False
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class InvestigationResultResponse(InvestigationResponse):
    findings: dict = Field(default_factory=dict)
    explanation: dict | None = None
