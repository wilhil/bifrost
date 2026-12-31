"""App Defined Permissions administration and the caller-only snapshot.

Declarations come from app source. This router reads them with their grants,
replaces grants per key, binds a resource's opt-in entry policy, and serves the
current caller's ``can(key)`` snapshot to the hosted web SDK.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, HTTPException, status

from src.core.auth import CurrentActiveUser
from src.core.db_deps import DbSession
from src.models.contracts.app_permissions import (
    AppPermissionDeclaration,
    AppPermissionGrantsUpdate,
    AppPermissionPolicyInput,
    AppPermissionPolicyPublic,
    AppPermissionsResponse,
)
from src.models.orm.agents import Agent
from src.models.orm.applications import Application
from src.models.orm.workflows import Workflow
from src.services.app_permissions import (
    AppPermissionError,
    caller_permission_snapshot,
    load_definitions,
    load_grants,
    load_group_grants,
    load_policy,
    replace_grants,
    replace_group_grants,
    replace_policy,
)
from src.services.authorization.enforce import (
    load_caller,
    require_named_permission,
)

router = APIRouter(prefix="/api", tags=["App Permissions"])

_ENTITY_MODELS = {"app": Application, "workflow": Workflow, "agent": Agent}


def _raise(exc: AppPermissionError) -> HTTPException:
    return HTTPException(exc.status_code, exc.detail)


async def _app_for_management(db, user, application_id: UUID) -> Application:
    app = await db.get(Application, application_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Application not found")
    caller = await load_caller(db, user)
    require_named_permission(caller, "apps.readwrite", app.organization_id)
    return app


@router.get(
    "/applications/{application_id}/permissions",
    response_model=AppPermissionsResponse,
)
async def get_app_permissions(
    application_id: UUID, db: DbSession, user: CurrentActiveUser
) -> AppPermissionsResponse:
    app = await _app_for_management(db, user, application_id)
    definitions = await load_definitions(db, app.id)
    grants = await load_grants(db, app.id)
    group_grants = await load_group_grants(db, app.id)
    return AppPermissionsResponse(
        application_id=app.id,
        permissions=[
            AppPermissionDeclaration(
                key=definition.key,
                label=definition.label,
                description=definition.description,
                is_retired=definition.is_retired,
                role_ids=grants.get(definition.key, []),
                group_ids=group_grants.get(definition.key, []),
            )
            for definition in definitions
        ],
    )


@router.put(
    "/applications/{application_id}/permissions/{key}",
    response_model=AppPermissionsResponse,
)
async def put_app_permission_grants(
    application_id: UUID,
    key: str,
    request: AppPermissionGrantsUpdate,
    db: DbSession,
    user: CurrentActiveUser,
) -> AppPermissionsResponse:
    await _app_for_management(db, user, application_id)
    try:
        await replace_grants(
            db,
            application_id=application_id,
            key=key,
            role_ids=request.role_ids,
            assigned_by=user.email,
        )
        await replace_group_grants(
            db,
            application_id=application_id,
            key=key,
            group_ids=request.group_ids,
            assigned_by=user.email,
        )
    except AppPermissionError as exc:
        raise _raise(exc) from None
    return await get_app_permissions(application_id, db, user)


@router.get(
    "/applications/{application_id}/my-permissions",
    response_model=dict[str, bool],
)
async def get_my_app_permissions(
    application_id: UUID, db: DbSession, user: CurrentActiveUser
) -> dict[str, bool]:
    """The caller-only snapshot the hosted web SDK exposes to app code.

    No role ids, grants, mappings or other users' data are returned.
    """
    app = await db.get(Application, application_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Application not found")
    caller = await load_caller(db, user)
    require_named_permission(caller, "apps.readbasic", app.organization_id)
    if caller.ctx is None:
        return {}
    return await caller_permission_snapshot(
        db,
        application_id=app.id,
        user_id=caller.ctx.user_id,
        organization_id=app.organization_id,
    )


@router.get(
    "/app-permission-policies/{entity_type}/{entity_id}",
    response_model=AppPermissionPolicyPublic,
)
async def get_app_permission_policy(
    entity_type: str, entity_id: UUID, db: DbSession, user: CurrentActiveUser
) -> AppPermissionPolicyPublic:
    policy = await load_policy(db, entity_type, entity_id)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No App Permission policy")
    await _app_for_management(db, user, policy.application_id)
    return AppPermissionPolicyPublic(
        entity_type=policy.entity_type,
        entity_id=policy.entity_id,
        application_id=policy.application_id,
        permission_keys=list(policy.permission_keys),
        revision=policy.revision,
    )


@router.put(
    "/app-permission-policies/{entity_type}/{entity_id}",
    response_model=AppPermissionPolicyPublic,
)
async def put_app_permission_policy(
    entity_type: str,
    entity_id: UUID,
    request: AppPermissionPolicyInput,
    db: DbSession,
    user: CurrentActiveUser,
) -> AppPermissionPolicyPublic:
    model = _ENTITY_MODELS.get(entity_type)
    if model is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown entity type")
    entity = await db.get(model, entity_id)
    if entity is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{entity_type.title()} not found")
    await _app_for_management(db, user, request.application_id)
    try:
        policy = await replace_policy(
            db,
            entity_type=entity_type,
            entity_id=entity_id,
            application_id=request.application_id,
            permission_keys=request.permission_keys,
            assigned_by=user.email,
            expected_revision=request.expected_revision,
        )
    except AppPermissionError as exc:
        raise _raise(exc) from None
    return AppPermissionPolicyPublic(
        entity_type=policy.entity_type,
        entity_id=policy.entity_id,
        application_id=policy.application_id,
        permission_keys=list(policy.permission_keys),
        revision=policy.revision,
    )
