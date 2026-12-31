"""App-defined permissions: declaration, administration, and enforcement.

Declarations are read from the App's portable source; grants and entry
policies are stored against the installed App's immutable id. Enforcement
asks one question - does the verified original caller hold a role, at the
target's scope, that an administrator mapped to one of the policy's live
keys? - and never consults app code, a header, a display name, or run-as.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from shared.builtin_roles import BASE_ROLE_IDS
from src.core.constants import PROVIDER_ORG_ID
from src.models.orm.app_permissions import (
    AppPermissionDefinition,
    AppPermissionGrant,
    AppPermissionPolicy,
)
from src.models.orm.applications import Application
from src.models.orm.users import Role

KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_PERMISSIONS = 64
MAX_LABEL = 100
MAX_DESCRIPTION = 500

ENTITY_TYPES = frozenset({"app", "workflow", "agent"})


class AppPermissionError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True)
class DeclaredPermission:
    key: str
    label: str
    description: str | None


@dataclass(frozen=True)
class EntryPolicy:
    entity_type: str
    entity_id: UUID
    application_id: UUID
    permission_keys: tuple[str, ...]
    revision: int


def parse_declarations(source_files: dict[str, bytes]) -> list[DeclaredPermission]:
    """Read and validate ``package.json`` -> ``bifrost.permissions``.

    A missing block means "no app permissions": an existing app keeps working.
    An invalid block refuses the build rather than silently shipping a key
    nobody can grant.
    """
    raw = source_files.get("package.json")
    if raw is None:
        return []
    try:
        package = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AppPermissionError(422, f"package.json is not valid JSON: {exc}") from None
    if not isinstance(package, dict):
        raise AppPermissionError(422, "package.json must contain an object")
    bifrost = package.get("bifrost")
    if bifrost is None:
        return []
    if not isinstance(bifrost, dict):
        raise AppPermissionError(422, "package.json 'bifrost' must be an object")
    declared = bifrost.get("permissions")
    if declared is None:
        return []
    if not isinstance(declared, list):
        raise AppPermissionError(422, "bifrost.permissions must be a list")
    if len(declared) > MAX_PERMISSIONS:
        raise AppPermissionError(
            422, f"An App may declare at most {MAX_PERMISSIONS} permissions"
        )
    out: list[DeclaredPermission] = []
    seen: set[str] = set()
    for index, item in enumerate(declared):
        if not isinstance(item, dict):
            raise AppPermissionError(422, f"bifrost.permissions[{index}] must be an object")
        key = item.get("key")
        label = item.get("label")
        description = item.get("description")
        if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
            raise AppPermissionError(
                422,
                f"bifrost.permissions[{index}].key must match {KEY_PATTERN.pattern}",
            )
        if key in seen:
            raise AppPermissionError(422, f"Duplicate app permission key '{key}'")
        seen.add(key)
        if not isinstance(label, str) or not label.strip() or len(label) > MAX_LABEL:
            raise AppPermissionError(
                422,
                f"bifrost.permissions[{index}].label must be 1-{MAX_LABEL} characters",
            )
        if description is not None and (
            not isinstance(description, str) or len(description) > MAX_DESCRIPTION
        ):
            raise AppPermissionError(
                422,
                f"bifrost.permissions[{index}].description must be at most "
                f"{MAX_DESCRIPTION} characters",
            )
        out.append(
            DeclaredPermission(
                key=key,
                label=label.strip(),
                description=description.strip() if description else None,
            )
        )
    return out


async def sync_declarations(
    session: AsyncSession,
    *,
    application_id: UUID,
    declarations: list[DeclaredPermission],
) -> None:
    """Reconcile an installation's definitions with the build being activated.

    Labels are refreshed; keys absent from the new build are retired and their
    grants cleared, so a later build cannot silently revive an old grant.
    """
    existing = {
        definition.key: definition
        for definition in (
            await session.execute(
                select(AppPermissionDefinition).where(
                    AppPermissionDefinition.application_id == application_id
                )
            )
        ).scalars().all()
    }
    declared_keys = {declaration.key for declaration in declarations}
    for ordinal, declaration in enumerate(declarations):
        definition = existing.get(declaration.key)
        if definition is None:
            session.add(
                AppPermissionDefinition(
                    application_id=application_id,
                    key=declaration.key,
                    label=declaration.label,
                    description=declaration.description,
                    ordinal=ordinal,
                )
            )
            continue
        definition.label = declaration.label
        definition.description = declaration.description
        definition.ordinal = ordinal
        definition.is_retired = False
    for key, definition in existing.items():
        if key in declared_keys:
            continue
        definition.is_retired = True
        await session.execute(
            delete(AppPermissionGrant).where(
                AppPermissionGrant.definition_id == definition.id
            )
        )
        from src.models.orm.app_permission_groups import AppPermissionGroupGrant

        await session.execute(
            delete(AppPermissionGroupGrant).where(
                AppPermissionGroupGrant.definition_id == definition.id
            )
        )
    await session.flush()


async def load_definitions(
    session: AsyncSession, application_id: UUID
) -> list[AppPermissionDefinition]:
    return list(
        (
            await session.execute(
                select(AppPermissionDefinition)
                .where(AppPermissionDefinition.application_id == application_id)
                .order_by(AppPermissionDefinition.ordinal, AppPermissionDefinition.key)
            )
        ).scalars().all()
    )


async def load_grants(
    session: AsyncSession, application_id: UUID
) -> dict[str, list[UUID]]:
    rows = (
        await session.execute(
            select(AppPermissionDefinition.key, AppPermissionGrant.role_id)
            .join(
                AppPermissionGrant,
                AppPermissionGrant.definition_id == AppPermissionDefinition.id,
            )
            .where(
                AppPermissionDefinition.application_id == application_id,
                AppPermissionDefinition.is_retired.is_(False),
            )
        )
    ).all()
    out: dict[str, list[UUID]] = {}
    for key, role_id in rows:
        out.setdefault(key, []).append(role_id)
    return out


async def load_group_grants(
    session: AsyncSession, application_id: UUID
) -> dict[str, list[UUID]]:
    """Integration-only: explicit role-group grants per declared key."""
    from src.models.orm.app_permission_groups import AppPermissionGroupGrant

    rows = (
        await session.execute(
            select(AppPermissionDefinition.key, AppPermissionGroupGrant.group_id)
            .join(
                AppPermissionGroupGrant,
                AppPermissionGroupGrant.definition_id == AppPermissionDefinition.id,
            )
            .where(
                AppPermissionDefinition.application_id == application_id,
                AppPermissionDefinition.is_retired.is_(False),
            )
        )
    ).all()
    out: dict[str, list[UUID]] = {}
    for key, group_id in rows:
        out.setdefault(key, []).append(group_id)
    return out


async def replace_grants(
    session: AsyncSession,
    *,
    application_id: UUID,
    key: str,
    role_ids: list[UUID],
    assigned_by: str,
) -> None:
    definition = await session.scalar(
        select(AppPermissionDefinition).where(
            AppPermissionDefinition.application_id == application_id,
            AppPermissionDefinition.key == key,
            AppPermissionDefinition.is_retired.is_(False),
        )
    )
    if definition is None:
        raise AppPermissionError(404, f"App permission '{key}' is not declared")
    unique = list(dict.fromkeys(role_ids))
    if unique:
        roles = {
            role.id: role
            for role in (
                await session.execute(select(Role).where(Role.id.in_(unique)))
            ).scalars().all()
        }
        missing = set(unique) - set(roles)
        if missing:
            raise AppPermissionError(422, f"Role {sorted(missing)[0]} not found")
        for role_id in unique:
            role = roles[role_id]
            if role.is_builtin or role_id in BASE_ROLE_IDS:
                raise AppPermissionError(
                    422,
                    f"'{role.name}' is not an ordinary additional job role",
                )
    await session.execute(
        delete(AppPermissionGrant).where(
            AppPermissionGrant.definition_id == definition.id
        )
    )
    for role_id in unique:
        session.add(
            AppPermissionGrant(
                definition_id=definition.id,
                role_id=role_id,
                assigned_by=assigned_by,
            )
        )
    await session.flush()


async def replace_policy(
    session: AsyncSession,
    *,
    entity_type: str,
    entity_id: UUID,
    application_id: UUID,
    permission_keys: list[str],
    assigned_by: str,
    expected_revision: int | None = None,
) -> AppPermissionPolicy:
    """Bind a resource's entry policy to an installed App and its live keys.

    ``expected_revision`` makes two administrators' edits conflict instead of
    overwriting one another; the losing writer receives the current revision.
    """
    if entity_type not in ENTITY_TYPES:
        raise AppPermissionError(422, f"Unsupported entity type '{entity_type}'")
    if not permission_keys:
        raise AppPermissionError(
            422, "An App Permission audience needs at least one permission key"
        )
    app = await session.get(Application, application_id)
    if app is None:
        raise AppPermissionError(404, "Installed App not found")
    definitions = {
        definition.key: definition
        for definition in await load_definitions(session, application_id)
        if not definition.is_retired
    }
    unknown = [key for key in permission_keys if key not in definitions]
    if unknown:
        raise AppPermissionError(
            422,
            f"App permission '{unknown[0]}' is not declared by this installation",
        )
    existing = await session.scalar(
        select(AppPermissionPolicy).where(
            AppPermissionPolicy.entity_type == entity_type,
            AppPermissionPolicy.entity_id == entity_id,
        )
    )
    if existing is None:
        policy = AppPermissionPolicy(
            entity_type=entity_type,
            entity_id=entity_id,
            application_id=application_id,
            permission_keys=list(dict.fromkeys(permission_keys)),
            revision=1,
            updated_by=assigned_by,
        )
        session.add(policy)
        await session.flush()
        return policy
    if expected_revision is not None and existing.revision != expected_revision:
        raise AppPermissionError(
            409,
            f"The policy was changed by someone else (current revision {existing.revision})",
        )
    existing.application_id = application_id
    existing.permission_keys = list(dict.fromkeys(permission_keys))
    existing.revision += 1
    existing.updated_by = assigned_by
    existing.updated_at = datetime.now(timezone.utc)
    await session.flush()
    return existing


async def load_policy(
    session: AsyncSession, entity_type: str, entity_id: UUID
) -> EntryPolicy | None:
    row = await session.scalar(
        select(AppPermissionPolicy).where(
            AppPermissionPolicy.entity_type == entity_type,
            AppPermissionPolicy.entity_id == entity_id,
        )
    )
    if row is None:
        return None
    return EntryPolicy(
        entity_type=row.entity_type,
        entity_id=row.entity_id,
        application_id=row.application_id,
        permission_keys=tuple(row.permission_keys or ()),
        revision=row.revision,
    )


def _covers(kind: str, boundary_org: UUID | None, target_org: UUID | None) -> bool:
    if kind == "platform":
        return target_org is None
    if kind == "managed_organizations":
        return target_org is not None and target_org != PROVIDER_ORG_ID
    return target_org is not None and boundary_org == target_org


async def replace_group_grants(
    session: AsyncSession,
    *,
    application_id: UUID,
    key: str,
    group_ids: list[UUID],
    assigned_by: str,
) -> None:
    """Integration-only: replace a key's explicit role-group mappings."""
    from src.models.orm.app_permission_groups import AppPermissionGroupGrant
    from src.models.orm.role_groups import RoleGroup

    definition = await session.scalar(
        select(AppPermissionDefinition).where(
            AppPermissionDefinition.application_id == application_id,
            AppPermissionDefinition.key == key,
            AppPermissionDefinition.is_retired.is_(False),
        )
    )
    if definition is None:
        raise AppPermissionError(404, f"App permission '{key}' is not declared")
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
            raise AppPermissionError(422, f"Role group {sorted(missing)[0]} not found")
    await session.execute(
        delete(AppPermissionGroupGrant).where(
            AppPermissionGroupGrant.definition_id == definition.id
        )
    )
    for group_id in unique:
        session.add(
            AppPermissionGroupGrant(
                definition_id=definition.id,
                group_id=group_id,
                assigned_by=assigned_by,
            )
        )
    await session.flush()


async def _held_role_ids(
    session: AsyncSession, user_id: UUID, organization_id: UUID | None
) -> set[UUID]:
    """Roles the user holds *at this organization*, inherited groups included."""
    from src.services.authorization.context import build_authorization_context

    ctx = await build_authorization_context(session, user_id)
    held: set[UUID] = set()
    home_kind = "platform" if ctx.home_organization_id is None else "organization"
    if _covers(home_kind, ctx.home_organization_id, organization_id):
        held.add(ctx.base_role_id)
    for grant in ctx.role_grants:
        for boundary in grant.boundaries:
            if _covers(boundary.kind.value, boundary.organization_id, organization_id):
                held.add(grant.role_id)
    return held


async def _held_group_ids(
    session: AsyncSession, user_id: UUID, organization_id: UUID | None
) -> set[UUID]:
    from shared.role_group_access import effective_group_ids

    return set(await effective_group_ids(session, user_id, organization_id))


async def decision(
    session: AsyncSession,
    *,
    policy: EntryPolicy,
    user_id: UUID | None,
    organization_id: UUID | None,
) -> bool:
    """Whether the original caller may enter through this policy.

    A policy is evaluable only while every selected key resolves to a live
    definition of the same installation; a stale reference denies.
    """
    if user_id is None or not policy.permission_keys:
        return False
    definitions = [
        definition
        for definition in await load_definitions(session, policy.application_id)
        if not definition.is_retired
    ]
    by_key = {definition.key: definition for definition in definitions}
    if any(key not in by_key for key in policy.permission_keys):
        return False
    definition_ids = [by_key[key].id for key in policy.permission_keys]
    granted_role_ids = set(
        (
            await session.execute(
                select(AppPermissionGrant.role_id).where(
                    AppPermissionGrant.definition_id.in_(definition_ids)
                )
            )
        ).scalars().all()
    )
    from src.models.orm.app_permission_groups import AppPermissionGroupGrant

    granted_group_ids = set(
        (
            await session.execute(
                select(AppPermissionGroupGrant.group_id).where(
                    AppPermissionGroupGrant.definition_id.in_(definition_ids)
                )
            )
        ).scalars().all()
    )
    if not granted_role_ids and not granted_group_ids:
        return False
    if granted_role_ids and granted_role_ids & await _held_role_ids(
        session, user_id, organization_id
    ):
        return True
    return bool(
        granted_group_ids
        & await _held_group_ids(session, user_id, organization_id)
    )


async def require_entry(
    session: AsyncSession,
    *,
    entity_type: str,
    entity_id: UUID,
    user_id: UUID | None,
    organization_id: UUID | None,
    denied_detail: str = "Not found",
) -> None:
    """Raise a non-disclosing denial unless the policy admits the caller."""
    policy = await load_policy(session, entity_type, entity_id)
    if policy is None:
        raise AppPermissionError(404, denied_detail)
    if not await decision(
        session,
        policy=policy,
        user_id=user_id,
        organization_id=organization_id,
    ):
        raise AppPermissionError(404, denied_detail)


async def caller_permission_snapshot(
    session: AsyncSession,
    *,
    application_id: UUID,
    user_id: UUID,
    organization_id: UUID | None,
) -> dict[str, bool]:
    """Caller-only ``key -> can()`` for the hosted web SDK.

    Derived from the authenticated app context: no role catalogue, no mappings
    and no other users' data leave the server.
    """
    definitions = [
        definition
        for definition in await load_definitions(session, application_id)
        if not definition.is_retired
    ]
    if not definitions:
        return {}
    held = await _held_role_ids(session, user_id, organization_id)
    rows = (
        await session.execute(
            select(AppPermissionDefinition.key, AppPermissionGrant.role_id)
            .join(
                AppPermissionGrant,
                AppPermissionGrant.definition_id == AppPermissionDefinition.id,
            )
            .where(
                AppPermissionDefinition.application_id == application_id,
                AppPermissionDefinition.is_retired.is_(False),
            )
        )
    ).all()
    granted: dict[str, set[UUID]] = {}
    for key, role_id in rows:
        granted.setdefault(key, set()).add(role_id)
    from src.models.orm.app_permission_groups import AppPermissionGroupGrant

    group_rows = (
        await session.execute(
            select(AppPermissionDefinition.key, AppPermissionGroupGrant.group_id)
            .join(
                AppPermissionGroupGrant,
                AppPermissionGroupGrant.definition_id == AppPermissionDefinition.id,
            )
            .where(
                AppPermissionDefinition.application_id == application_id,
                AppPermissionDefinition.is_retired.is_(False),
            )
        )
    ).all()
    granted_groups: dict[str, set[UUID]] = {}
    for key, group_id in group_rows:
        granted_groups.setdefault(key, set()).add(group_id)
    held_groups = await _held_group_ids(session, user_id, organization_id)
    return {
        definition.key: bool(
            (granted.get(definition.key, set()) & held)
            or (granted_groups.get(definition.key, set()) & held_groups)
        )
        for definition in definitions
    }
