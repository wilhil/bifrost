"""Group membership and group audiences.

A group *audience* on a resource admits an actual member of that group. It is
not a role shortcut: holding one of the group's roles does not make someone a
member, and being admitted by a group never grants the group's roles.

Membership is bounded exactly like a role assignment: an ``organization``
boundary covers that organization, ``managed_organizations`` every customer
organization (never the provider org, never Global), and ``platform`` covers
Global resources.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.constants import PROVIDER_ORG_ID
from src.models.orm.role_groups import (
    AgentRoleGroup,
    AppRoleGroup,
    FormRoleGroup,
    RoleGroup,
    UserRoleGroupBoundary,
    WorkflowRoleGroup,
)
from src.services.authorization.context import BoundaryKind


def boundary_covers(kind: str, boundary_organization_id: UUID | None, organization_id: UUID | None) -> bool:
    """Whether a group assignment boundary covers ``organization_id``
    (``None`` is Global)."""
    if kind == BoundaryKind.PLATFORM:
        return organization_id is None
    if kind == BoundaryKind.MANAGED_ORGANIZATIONS:
        return organization_id is not None and organization_id != PROVIDER_ORG_ID
    return organization_id is not None and boundary_organization_id == organization_id


async def effective_group_ids(
    session: AsyncSession, user_id: UUID, organization_id: UUID | None
) -> frozenset[UUID]:
    """Groups ``user_id`` actually belongs to at ``organization_id``.

    Archived groups are excluded: an empty or disabled group confers nothing.
    """
    rows = (
        await session.execute(
            select(
                UserRoleGroupBoundary.group_id,
                UserRoleGroupBoundary.kind,
                UserRoleGroupBoundary.organization_id,
            )
            .join(RoleGroup, RoleGroup.id == UserRoleGroupBoundary.group_id)
            .where(
                UserRoleGroupBoundary.user_id == user_id,
                RoleGroup.is_archived.is_(False),
            )
        )
    ).all()
    return frozenset(
        group_id
        for group_id, kind, boundary_organization_id in rows
        if boundary_covers(kind, boundary_organization_id, organization_id)
    )


_AUDIENCE_MODELS = {
    "app": (AppRoleGroup, AppRoleGroup.app_id),
    "form": (FormRoleGroup, FormRoleGroup.form_id),
    "agent": (AgentRoleGroup, AgentRoleGroup.agent_id),
    "workflow": (WorkflowRoleGroup, WorkflowRoleGroup.workflow_id),
}


async def audience_group_ids(
    session: AsyncSession, kind: str, entity_id: UUID
) -> frozenset[UUID]:
    model, entity_column = _AUDIENCE_MODELS[kind]
    rows = (
        await session.execute(select(model.group_id).where(entity_column == entity_id))
    ).scalars().all()
    return frozenset(rows)


async def is_group_audience_member(
    session: AsyncSession,
    *,
    user_id: UUID | None,
    kind: str,
    entity_id: UUID,
    organization_id: UUID | None,
) -> bool:
    """Whether ``user_id`` is an actual, in-scope member of a group the entity
    lists as an audience."""
    if user_id is None:
        return False
    audience = await audience_group_ids(session, kind, entity_id)
    if not audience:
        return False
    membership = await effective_group_ids(session, user_id, organization_id)
    return bool(audience & membership)
