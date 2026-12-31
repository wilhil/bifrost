"""Read and replace a resource's group audience.

A group audience is an admission alternative to the resource's role list, not
a grant: it never confers the group's roles. Replacement validates every group
before writing, so an invalid id leaves the previous audience untouched.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.orm.role_groups import (
    AgentRoleGroup,
    AppRoleGroup,
    FormRoleGroup,
    RoleGroup,
    WorkflowRoleGroup,
)

_MODELS = {
    "app": (AppRoleGroup, AppRoleGroup.app_id),
    "form": (FormRoleGroup, FormRoleGroup.form_id),
    "agent": (AgentRoleGroup, AgentRoleGroup.agent_id),
    "workflow": (WorkflowRoleGroup, WorkflowRoleGroup.workflow_id),
}


class AudienceGroupError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


async def get_audience_group_ids(
    session: AsyncSession, kind: str, entity_id: UUID
) -> list[UUID]:
    model, entity_column = _MODELS[kind]
    rows = (
        await session.execute(select(model.group_id).where(entity_column == entity_id))
    ).scalars().all()
    return list(rows)


async def replace_audience_groups(
    session: AsyncSession,
    *,
    kind: str,
    entity_id: UUID,
    group_ids: list[UUID],
    assigned_by: str | None,
) -> None:
    unique = list(dict.fromkeys(group_ids))
    if unique:
        found = set(
            (
                await session.execute(
                    select(RoleGroup.id).where(
                        RoleGroup.id.in_(unique), RoleGroup.is_archived.is_(False)
                    )
                )
            ).scalars().all()
        )
        missing = set(unique) - found
        if missing:
            raise AudienceGroupError(422, f"Role group {sorted(missing)[0]} not found")
    model, entity_column = _MODELS[kind]
    await session.execute(delete(model).where(entity_column == entity_id))
    for group_id in unique:
        session.add(model(**{entity_column.key: entity_id, "group_id": group_id, "assigned_by": assigned_by}))
    await session.flush()
