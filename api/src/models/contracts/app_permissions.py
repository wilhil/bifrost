"""Contracts for App Defined Permissions administration and consumption."""

from __future__ import annotations

from uuid import UUID

from pydantic import BaseModel, Field


class AppPermissionDeclaration(BaseModel):
    key: str
    label: str
    description: str | None = None
    is_retired: bool = False
    role_ids: list[UUID] = Field(default_factory=list)
    group_ids: list[UUID] = Field(default_factory=list)


class AppPermissionsResponse(BaseModel):
    application_id: UUID
    permissions: list[AppPermissionDeclaration]


class AppPermissionGrantsUpdate(BaseModel):
    role_ids: list[UUID] = Field(default_factory=list)
    group_ids: list[UUID] = Field(default_factory=list)


class AppPermissionPolicyInput(BaseModel):
    application_id: UUID
    permission_keys: list[str] = Field(min_length=1)
    expected_revision: int | None = Field(
        default=None,
        description=(
            "The revision the administrator edited from. A mismatch returns 409 "
            "with the current revision instead of overwriting another edit."
        ),
    )


class AppPermissionPolicyPublic(BaseModel):
    entity_type: str
    entity_id: UUID
    application_id: UUID
    permission_keys: list[str]
    revision: int
