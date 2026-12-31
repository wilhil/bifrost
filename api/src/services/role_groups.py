"""Role group definitions: create, edit, archive, and constituent roles.

Groups are global definitions like roles. They only ever bundle *eligible*
additional roles: never a builtin role, never a base role, never a role that
carries privileged permissions. Assignment to users (and its boundaries) lives
in ``src.services.user_role_assignments``, which reuses the native holder,
privilege and boundary checks for every constituent role.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from shared.builtin_roles import BASE_ROLE_IDS, WILDCARD_PERMISSION
from src.models.contracts.permissions import PRIVILEGED_PERMISSIONS
from src.models.contracts.role_groups import (
    RoleGroupAudienceUsage,
    RoleGroupCreate,
    RoleGroupDetail,
    RoleGroupRoleSummary,
    RoleGroupSummary,
    RoleGroupUpdate,
)
from src.models.orm.agents import Agent
from src.models.orm.applications import Application
from src.models.orm.forms import Form
from src.models.orm.role_groups import (
    AgentRoleGroup,
    AppRoleGroup,
    FormRoleGroup,
    RoleGroup,
    RoleGroupRole,
    UserRoleGroup,
    WorkflowRoleGroup,
)
from src.models.orm.users import Role, RolePermission, User
from src.models.orm.workflows import Workflow


class RoleGroupError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class GroupRole:
    id: UUID
    name: str
    description: str | None
    is_builtin: bool
    permissions: frozenset[str]


def ineligible_reason(role: GroupRole) -> str | None:
    """Why ``role`` may not be a group constituent, or None when eligible."""
    if role.id in BASE_ROLE_IDS:
        return "base roles cannot be part of a role group"
    if role.is_builtin:
        return "builtin roles cannot be part of a role group"
    if any(
        permission == WILDCARD_PERMISSION or permission in PRIVILEGED_PERMISSIONS
        for permission in role.permissions
    ):
        return "privileged roles cannot be part of a role group"
    return None


async def load_group_roles(
    session: AsyncSession, group_ids: list[UUID] | set[UUID]
) -> dict[UUID, list[GroupRole]]:
    """Every constituent role, for the given groups, in two queries."""
    ids = list(group_ids)
    if not ids:
        return {}
    rows = (
        await session.execute(
            select(
                RoleGroupRole.group_id,
                Role.id,
                Role.name,
                Role.description,
                Role.is_builtin,
            )
            .join(Role, Role.id == RoleGroupRole.role_id)
            .where(RoleGroupRole.group_id.in_(ids))
            .order_by(Role.name)
        )
    ).all()
    role_ids = {row[1] for row in rows}
    permissions: dict[UUID, set[str]] = {}
    if role_ids:
        permission_rows = (
            await session.execute(
                select(RolePermission.role_id, RolePermission.permission).where(
                    RolePermission.role_id.in_(role_ids)
                )
            )
        ).all()
        for role_id, permission in permission_rows:
            permissions.setdefault(role_id, set()).add(permission)
    out: dict[UUID, list[GroupRole]] = {group_id: [] for group_id in ids}
    for group_id, role_id, name, description, is_builtin in rows:
        out[group_id].append(
            GroupRole(
                id=role_id,
                name=name,
                description=description,
                is_builtin=is_builtin,
                permissions=frozenset(permissions.get(role_id, ())),
            )
        )
    return out


async def _validate_role_ids(
    session: AsyncSession, role_ids: list[UUID]
) -> list[GroupRole]:
    unique = list(dict.fromkeys(role_ids))
    if not unique:
        return []
    roles = await load_group_roles_for_roles(session, unique)
    missing = set(unique) - set(roles)
    if missing:
        raise RoleGroupError(422, f"Role {sorted(missing)[0]} not found")
    for role_id in unique:
        reason = ineligible_reason(roles[role_id])
        if reason is not None:
            raise RoleGroupError(422, f"'{roles[role_id].name}': {reason}")
    return [roles[role_id] for role_id in unique]


async def load_group_roles_for_roles(
    session: AsyncSession, role_ids: list[UUID]
) -> dict[UUID, GroupRole]:
    if not role_ids:
        return {}
    rows = (
        await session.execute(
            select(Role.id, Role.name, Role.description, Role.is_builtin).where(
                Role.id.in_(role_ids)
            )
        )
    ).all()
    permission_rows = (
        await session.execute(
            select(RolePermission.role_id, RolePermission.permission).where(
                RolePermission.role_id.in_(role_ids)
            )
        )
    ).all()
    permissions: dict[UUID, set[str]] = {}
    for role_id, permission in permission_rows:
        permissions.setdefault(role_id, set()).add(permission)
    return {
        role_id: GroupRole(
            id=role_id,
            name=name,
            description=description,
            is_builtin=is_builtin,
            permissions=frozenset(permissions.get(role_id, ())),
        )
        for role_id, name, description, is_builtin in rows
    }


async def _usage(session: AsyncSession, group_id: UUID) -> list[RoleGroupAudienceUsage]:
    """Resources and role bindings that reference this group."""
    usage: list[RoleGroupAudienceUsage] = []
    for model, entity_column, entity_model, kind in (
        (AppRoleGroup, AppRoleGroup.app_id, Application, "app"),
        (FormRoleGroup, FormRoleGroup.form_id, Form, "form"),
        (AgentRoleGroup, AgentRoleGroup.agent_id, Agent, "agent"),
        (WorkflowRoleGroup, WorkflowRoleGroup.workflow_id, Workflow, "workflow"),
    ):
        rows = (
            await session.execute(
                select(entity_model.id, entity_model.name, entity_model.organization_id)
                .join(model, entity_column == entity_model.id)
                .where(model.group_id == group_id)
            )
        ).all()
        usage.extend(
            RoleGroupAudienceUsage(
                kind=kind, entity_id=entity_id, name=name, organization_id=organization_id
            )
            for entity_id, name, organization_id in rows
        )
    role_rows = (
        await session.execute(
            select(Role.id, Role.name)
            .join(RoleGroupRole, RoleGroupRole.role_id == Role.id)
            .where(RoleGroupRole.group_id == group_id)
        )
    ).all()
    usage.extend(
        RoleGroupAudienceUsage(kind="role_binding", entity_id=role_id, name=name)
        for role_id, name in role_rows
    )
    return usage


async def _counts(session: AsyncSession, group_ids: list[UUID]) -> tuple[dict[UUID, int], dict[UUID, int]]:
    role_counts: dict[UUID, int] = {}
    user_counts: dict[UUID, int] = {}
    if not group_ids:
        return role_counts, user_counts
    for group_id, count in (
        await session.execute(
            select(RoleGroupRole.group_id, func.count())
            .where(RoleGroupRole.group_id.in_(group_ids))
            .group_by(RoleGroupRole.group_id)
        )
    ).all():
        role_counts[group_id] = count
    for group_id, count in (
        await session.execute(
            select(UserRoleGroup.group_id, func.count())
            .where(UserRoleGroup.group_id.in_(group_ids))
            .group_by(UserRoleGroup.group_id)
        )
    ).all():
        user_counts[group_id] = count
    return role_counts, user_counts


def _summary(
    group: RoleGroup, *, role_count: int, assigned_user_count: int
) -> RoleGroupSummary:
    return RoleGroupSummary(
        id=group.id,
        name=group.name,
        description=group.description,
        is_archived=group.is_archived,
        role_count=role_count,
        assigned_user_count=assigned_user_count,
        created_at=group.created_at,
        updated_at=group.updated_at,
    )


async def list_groups(
    session: AsyncSession, *, include_archived: bool = False
) -> list[RoleGroupSummary]:
    query = select(RoleGroup).order_by(RoleGroup.name)
    if not include_archived:
        query = query.where(RoleGroup.is_archived.is_(False))
    groups = list((await session.execute(query)).scalars().all())
    role_counts, user_counts = await _counts(session, [g.id for g in groups])
    return [
        _summary(
            group,
            role_count=role_counts.get(group.id, 0),
            assigned_user_count=user_counts.get(group.id, 0),
        )
        for group in groups
    ]


async def get_group(session: AsyncSession, group_id: UUID) -> RoleGroupDetail:
    group = await session.get(RoleGroup, group_id)
    if group is None:
        raise RoleGroupError(404, "Role group not found")
    roles = (await load_group_roles(session, [group_id]))[group_id]
    role_counts, user_counts = await _counts(session, [group_id])
    return RoleGroupDetail(
        **_summary(
            group,
            role_count=role_counts.get(group_id, 0),
            assigned_user_count=user_counts.get(group_id, 0),
        ).model_dump(),
        roles=[
            RoleGroupRoleSummary(
                id=role.id,
                name=role.name,
                description=role.description,
                permissions=sorted(role.permissions),
            )
            for role in roles
        ],
        audiences=await _usage(session, group_id),
    )


async def create_group(
    session: AsyncSession, *, request: RoleGroupCreate, created_by: str
) -> RoleGroupDetail:
    name = request.name.strip()
    if not name:
        raise RoleGroupError(422, "Name is required")
    if await session.scalar(select(RoleGroup.id).where(RoleGroup.name == name)):
        raise RoleGroupError(409, "A role group with that name already exists")
    roles = await _validate_role_ids(session, request.role_ids)
    group = RoleGroup(
        name=name,
        description=request.description,
        created_by=created_by,
    )
    session.add(group)
    await session.flush()
    for role in roles:
        session.add(
            RoleGroupRole(group_id=group.id, role_id=role.id, assigned_by=created_by)
        )
    await session.flush()
    from src.services.audit import emit_audit

    await emit_audit(
        session,
        "role_group.created",
        resource_type="role_group",
        resource_id=group.id,
        details={"name": group.name, "role_ids": [str(role.id) for role in roles]},
    )
    return await get_group(session, group.id)


async def update_group(
    session: AsyncSession, *, group_id: UUID, request: RoleGroupUpdate, actor: str
) -> RoleGroupDetail:
    group = await session.get(RoleGroup, group_id, with_for_update=True)
    if group is None:
        raise RoleGroupError(404, "Role group not found")
    if request.name is not None:
        name = request.name.strip()
        if not name:
            raise RoleGroupError(422, "Name is required")
        duplicate = await session.scalar(
            select(RoleGroup.id).where(RoleGroup.name == name, RoleGroup.id != group_id)
        )
        if duplicate:
            raise RoleGroupError(409, "A role group with that name already exists")
        group.name = name
    if request.description is not None:
        group.description = request.description
    if request.is_archived is not None:
        group.is_archived = request.is_archived
    group.updated_at = datetime.now(timezone.utc)
    await session.flush()
    await _invalidate_users_in_group(session, group_id)
    from src.services.audit import emit_audit

    await emit_audit(
        session,
        "role_group.updated",
        resource_type="role_group",
        resource_id=group_id,
        details={
            "name": group.name,
            "is_archived": group.is_archived,
            "actor": actor,
        },
    )
    return await get_group(session, group_id)


async def replace_group_roles(
    session: AsyncSession, *, group_id: UUID, role_ids: list[UUID], actor: str
) -> RoleGroupDetail:
    """Replace a group's constituents atomically.

    Every role is validated before any row is written, so an invalid edit
    leaves the previous contents untouched. Members who would gain a role
    they cannot legally hold at their assigned boundary are rejected as a
    whole edit rather than partially applied.
    """
    group = await session.get(RoleGroup, group_id, with_for_update=True)
    if group is None:
        raise RoleGroupError(404, "Role group not found")
    if group.is_archived:
        raise RoleGroupError(409, "Archived role groups cannot be edited")
    roles = await _validate_role_ids(session, role_ids)
    await _assert_members_can_hold(session, group_id, roles)
    await session.execute(delete(RoleGroupRole).where(RoleGroupRole.group_id == group_id))
    for role in roles:
        session.add(RoleGroupRole(group_id=group_id, role_id=role.id, assigned_by=actor))
    group.updated_at = datetime.now(timezone.utc)
    await session.flush()
    await _invalidate_users_in_group(session, group_id)
    from src.services.audit import emit_audit

    await emit_audit(
        session,
        "role_group.roles_updated",
        resource_type="role_group",
        resource_id=group_id,
        details={"role_ids": [str(role.id) for role in roles], "actor": actor},
    )
    return await get_group(session, group_id)


async def _assert_members_can_hold(
    session: AsyncSession, group_id: UUID, roles: list[GroupRole]
) -> None:
    """Refuse a contents edit that would give an existing member a role they
    could not legally hold at their organization."""
    from src.services.user_role_assignments import load_roles, may_hold

    member_rows = (
        await session.execute(
            select(UserRoleGroup.user_id, User.organization_id)
            .join(User, User.id == UserRoleGroup.user_id)
            .where(UserRoleGroup.group_id == group_id)
        )
    ).all()
    if not member_rows:
        return
    role_infos = await load_roles(session, [role.id for role in roles])
    for _user_id, organization_id in member_rows:
        for role in roles:
            info = role_infos.get(role.id)
            if info is None:
                continue
            if not may_hold(info, organization_id):
                raise RoleGroupError(
                    409,
                    f"'{role.name}' cannot be held by a member in that organization",
                )


async def _invalidate_users_in_group(session: AsyncSession, group_id: UUID) -> None:
    from shared.role_cache import invalidate_user

    user_ids = (
        await session.execute(
            select(UserRoleGroup.user_id).where(UserRoleGroup.group_id == group_id)
        )
    ).scalars().all()
    for user_id in user_ids:
        await invalidate_user(user_id)
