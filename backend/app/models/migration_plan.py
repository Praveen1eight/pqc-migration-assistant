from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from app.models.patch import Patch
from app.models.recommendation import Recommendation


class MigrationPlanBase(BaseModel):
    project_id: UUID
    title: str = Field(default="PQC Migration Plan", max_length=255)
    status: str = Field(default="draft", max_length=50)


class MigrationPlanCreate(MigrationPlanBase):
    pass


class MigrationPlan(MigrationPlanBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID = Field(default_factory=uuid4)
    recommendations: list[Recommendation] = Field(default_factory=list)
    patches: list[Patch] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
