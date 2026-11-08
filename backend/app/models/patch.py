from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class PatchStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class PatchBase(BaseModel):
    finding_id: UUID
    diff: str = Field(description="Unified diff format proposed patch")
    notes: str = Field(default="", description="Developer or reviewer notes")


class PatchCreate(PatchBase):
    pass


class Patch(PatchBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID = Field(default_factory=uuid4)
    status: PatchStatus = PatchStatus.PENDING
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
