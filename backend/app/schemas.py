from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Label(str, Enum):
    BENIGN = "benign"
    PHISHING = "phishing"
    MALICIOUS = "malicious"


class ScanCreate(BaseModel):
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def trim_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("URL must not be blank")
        return value


class ScanResult(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    url: str
    prediction: Label
    confidence: float
    created_at: datetime


class ScanHistoryItem(ScanResult):
    corrected_label: Label | None = None


class FeedbackCreate(BaseModel):
    corrected_label: Label
    note: str | None = Field(default=None, max_length=1000)


class FeedbackResult(BaseModel):
    id: UUID
    scan_id: UUID
    corrected_label: Label
    created_at: datetime
