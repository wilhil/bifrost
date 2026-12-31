"""Role groups: named bundles of eligible additional roles.

Definitions are managed with the role-authoring permission (``roles.readwrite``,
platform boundary); assigning a group to a user goes through the user's
role-assignment endpoint, where every constituent role is held to the native
holder, privilege and boundary checks.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, status

from src.core.auth import CurrentActiveUser
from src.core.db_deps import DbSession
from src.models.contracts.role_groups import (
    RoleGroupCreate,
    RoleGroupDetail,
    RoleGroupRolesUpdate,
    RoleGroupSummary,
    RoleGroupUpdate,
)
from src.services.authorization.enforce import GLOBAL, authorize_operation
from src.services.operation_catalog import operation_route
from src.services.role_groups import (
    RoleGroupError,
    create_group,
    get_group,
    list_groups,
    replace_group_roles,
    update_group,
)

router = APIRouter(prefix="/api/role-groups", tags=["role-groups"])


def _raise(exc: RoleGroupError) -> HTTPException:
    return HTTPException(exc.status_code, exc.detail)


@router.get("", response_model=list[RoleGroupSummary], **operation_route("rolegroups.list"))
async def get_role_groups(
    db: DbSession,
    user: CurrentActiveUser,
    include_archived: bool = Query(default=False),
) -> list[RoleGroupSummary]:
    await authorize_operation(db, user, "rolegroups.list", GLOBAL)
    return await list_groups(db, include_archived=include_archived)


@router.post(
    "",
    response_model=RoleGroupDetail,
    status_code=status.HTTP_201_CREATED,
    **operation_route("rolegroups.create"),
)
async def post_role_group(
    request: RoleGroupCreate, db: DbSession, user: CurrentActiveUser
) -> RoleGroupDetail:
    await authorize_operation(db, user, "rolegroups.create", GLOBAL)
    try:
        return await create_group(db, request=request, created_by=user.email)
    except RoleGroupError as exc:
        raise _raise(exc) from None


@router.get("/{group_id}", response_model=RoleGroupDetail, **operation_route("rolegroups.get"))
async def get_role_group(
    group_id: UUID, db: DbSession, user: CurrentActiveUser
) -> RoleGroupDetail:
    await authorize_operation(db, user, "rolegroups.get", GLOBAL)
    try:
        return await get_group(db, group_id)
    except RoleGroupError as exc:
        raise _raise(exc) from None


@router.patch("/{group_id}", response_model=RoleGroupDetail, **operation_route("rolegroups.update"))
async def patch_role_group(
    group_id: UUID,
    request: RoleGroupUpdate,
    db: DbSession,
    user: CurrentActiveUser,
) -> RoleGroupDetail:
    await authorize_operation(db, user, "rolegroups.update", GLOBAL)
    try:
        return await update_group(db, group_id=group_id, request=request, actor=user.email)
    except RoleGroupError as exc:
        raise _raise(exc) from None


@router.put("/{group_id}/roles", response_model=RoleGroupDetail, **operation_route("rolegroups.roles"))
async def put_role_group_roles(
    group_id: UUID,
    request: RoleGroupRolesUpdate,
    db: DbSession,
    user: CurrentActiveUser,
) -> RoleGroupDetail:
    await authorize_operation(db, user, "rolegroups.roles", GLOBAL)
    try:
        return await replace_group_roles(
            db, group_id=group_id, role_ids=request.role_ids, actor=user.email
        )
    except RoleGroupError as exc:
        raise _raise(exc) from None
