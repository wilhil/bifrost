"""Contracts for native role groups."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field


class RoleGroupRoleSummary(BaseModel):
    id: UUID
    name: str
    description: str | None = None
    permissions: list[str] = Field(default_factory=list)


class RoleGroupSummary(BaseModel):
    id: UUID
    name: str
    description: str | None = None
    is_archived: bool
    role_count: int
    assigned_user_count: int
    created_at: datetime
    updated_at: datetime


class RoleGroupAudienceUsage(BaseModel):
    """Where an edit to this group's contents would be visible."""

    kind: str
    entity_id: UUID
    name: str
    organization_id: UUID | None = None


class RoleGroupDetail(RoleGroupSummary):
    roles: list[RoleGroupRoleSummary] = Field(default_factory=list)
    audiences: list[RoleGroupAudienceUsage] = Field(default_factory=list)


class RoleGroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=2000)
    role_ids: list[UUID] = Field(default_factory=list)


class RoleGroupUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=2000)
    is_archived: bool | None = None


class RoleGroupRolesUpdate(BaseModel):
    role_ids: list[UUID]
