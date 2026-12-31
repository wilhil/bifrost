"""The caller description the authorization evaluator decides against.

An ``AuthorizationContext`` is built from the person's base role, the roles
they hold beyond it (directly, or inherited from a role group), and where each
of those roles applies (its boundaries). Everything is decided from one list of
effective grants, (permission, boundary) pairs; no role is recognised by its
identity. Platform Admin is whoever holds the wildcard permission at the
platform boundary, which only the built-in Platform Admin role carries (as a
stored ``role_permissions`` row, never assignable to a custom role).

It deliberately does NOT carry the provider-org scope-bypass flag: that
non-admin path is exactly what the role/boundary model replaces.

``src.services.authorization.enforce`` builds one per request on the routes
cut over to the evaluator.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal
from uuid import UUID

from sqlalchemy import bindparam, select
from sqlalchemy.ext.asyncio import AsyncSession

from shared.builtin_roles import WILDCARD_PERMISSION
from shared.role_membership import effective_permissions_by_role
from src.models.contracts.permissions import PRIVILEGED_PERMISSIONS
from src.models.orm.role_groups import RoleGroup, RoleGroupRole, UserRoleGroup, UserRoleGroupBoundary
from src.models.orm.users import Role, User, UserRoleBoundary


class BoundaryKind(StrEnum):
    """Where a role assignment applies (mirrors ``user_role_boundaries.kind``)."""

    # Exactly one organization (``organization_id`` set).
    ORGANIZATION = "organization"
    # Every customer organization: not the provider org, not Global.
    MANAGED_ORGANIZATIONS = "managed_organizations"
    # Global / platform-level targets.
    PLATFORM = "platform"


@dataclass(frozen=True)
class Boundary:
    kind: BoundaryKind
    organization_id: UUID | None = None


@dataclass(frozen=True)
class GrantSource:
    """How a role reached the person.

    ``direct`` is a ``user_roles`` row; ``group`` is a role group they are
    assigned. The distinction is provenance only: evaluation treats both as
    additive, exactly as it treated direct assignments before groups existed.
    """

    kind: Literal["direct", "group"]
    group_id: UUID | None = None


DIRECT = GrantSource("direct")


@dataclass(frozen=True)
class RoleGrant:
    """One additional role the person holds, with where it applies."""

    role_id: UUID
    permissions: frozenset[str]
    boundaries: tuple[Boundary, ...]
    sources: tuple[GrantSource, ...] = (DIRECT,)


def _effective_grants(
    home_organization_id: UUID | None,
    base_permissions: Iterable[str],
    role_grants: Iterable[RoleGrant],
) -> tuple[tuple[str, Boundary], ...]:
    """Every (permission, boundary) a person holds: the base role at their
    home boundary, then each additional role at its boundaries."""
    home = (
        Boundary(BoundaryKind.PLATFORM)
        if home_organization_id is None
        else Boundary(BoundaryKind.ORGANIZATION, home_organization_id)
    )
    grants = [(permission, home) for permission in sorted(base_permissions)]
    for grant in role_grants:
        grants.extend(
            (permission, boundary)
            for permission in sorted(grant.permissions)
            for boundary in grant.boundaries
        )
    return tuple(grants)


def _holds_platform_wildcard(grants: Iterable[tuple[str, Boundary]]) -> bool:
    return any(
        permission == WILDCARD_PERMISSION and boundary.kind == BoundaryKind.PLATFORM
        for permission, boundary in grants
    )


@dataclass(frozen=True)
class AuthorizationContext:
    user_id: UUID
    home_organization_id: UUID | None
    base_role_id: UUID
    is_external: bool
    # Permissions of the base role (User or a custom role), held at the
    # person's home organization.
    base_permissions: frozenset[str]
    role_grants: tuple[RoleGrant, ...] = ()

    @property
    def effective_grants(self) -> tuple[tuple[str, Boundary], ...]:
        return _effective_grants(
            self.home_organization_id, self.base_permissions, self.role_grants
        )

    @property
    def is_platform_admin(self) -> bool:
        """Whether the person holds the wildcard at the platform boundary."""
        return _holds_platform_wildcard(self.effective_grants)

    @property
    def held_permissions(self) -> frozenset[str]:
        """Everything the person holds at any boundary. For deciding whether
        they are a protected target, not for deciding an operation (that is
        boundary-aware; see ``decide``)."""
        return frozenset(permission for permission, _ in self.effective_grants)


_users = User.__table__.c
_USER_FACTS = select(_users.organization_id, _users.base_role_id, _users.is_external).where(
    _users.id == bindparam("user", type_=_users.id.type)
)
_boundaries = UserRoleBoundary.__table__.c
_ROLE_BOUNDARIES = select(
    _boundaries.role_id, _boundaries.kind, _boundaries.organization_id
).where(_boundaries.user_id == bindparam("user", type_=_boundaries.user_id.type))


async def build_authorization_context(
    db: AsyncSession, user_id: UUID
) -> AuthorizationContext:
    """Load the context for ``user_id``: the user row, their role boundaries,
    their group assignments, and the permissions of every applicable role —
    a fixed number of queries, no per-role lookups."""
    user_row = (
        await db.execute(_USER_FACTS, {"user": user_id})
    ).one()
    home_organization_id, base_role_id, is_external = user_row
    return await authorization_context_for_user_row(
        db,
        user_id,
        home_organization_id=home_organization_id,
        base_role_id=base_role_id,
        is_external=is_external,
    )


async def authorization_context_for_user_row(
    db: AsyncSession,
    user_id: UUID,
    *,
    home_organization_id: UUID | None,
    base_role_id: UUID,
    is_external: bool,
) -> AuthorizationContext:
    """The context for a user whose row the caller already read."""
    boundary_rows = (
        await db.execute(_ROLE_BOUNDARIES, {"user": user_id})
    ).all()
    boundaries_by_role: dict[UUID, set[Boundary]] = {}
    sources_by_role: dict[UUID, set[GrantSource]] = {}
    for role_id, kind, organization_id in boundary_rows:
        boundaries_by_role.setdefault(role_id, set()).add(
            Boundary(BoundaryKind(kind), organization_id)
        )
        sources_by_role.setdefault(role_id, set()).add(DIRECT)

    group_boundaries: dict[UUID, set[Boundary]] = {}
    group_rows = (
        await db.execute(
            select(
                UserRoleGroup.group_id,
                UserRoleGroupBoundary.kind,
                UserRoleGroupBoundary.organization_id,
            )
            .join(
                UserRoleGroupBoundary,
                (UserRoleGroupBoundary.user_id == UserRoleGroup.user_id)
                & (UserRoleGroupBoundary.group_id == UserRoleGroup.group_id),
            )
            .join(RoleGroup, RoleGroup.id == UserRoleGroup.group_id)
            .where(
                UserRoleGroup.user_id == user_id,
                RoleGroup.is_archived.is_(False),
            )
        )
    ).all()
    for group_id, kind, organization_id in group_rows:
        group_boundaries.setdefault(group_id, set()).add(
            Boundary(BoundaryKind(kind), organization_id)
        )

    if group_boundaries:
        group_role_rows = (
            await db.execute(
                select(RoleGroupRole.group_id, RoleGroupRole.role_id, Role.is_builtin)
                .join(Role, Role.id == RoleGroupRole.role_id)
                .where(RoleGroupRole.group_id.in_(group_boundaries))
            )
        ).all()
        for group_id, role_id, is_builtin in group_role_rows:
            # A group is a bundle of eligible additional roles. Builtin roles
            # are never eligible; if one was written by an older/edited state,
            # it confers nothing here.
            if is_builtin:
                continue
            boundaries_by_role.setdefault(role_id, set()).update(
                group_boundaries[group_id]
            )
            sources_by_role.setdefault(role_id, set()).add(
                GrantSource("group", group_id)
            )

    all_role_ids = {base_role_id, *boundaries_by_role}
    permissions_by_role = await effective_permissions_by_role(db, all_role_ids)

    base_permissions = permissions_by_role.get(base_role_id, frozenset())
    role_grants: list[RoleGrant] = []
    for role_id, boundaries in boundaries_by_role.items():
        permissions = permissions_by_role.get(role_id, frozenset())
        sources = sources_by_role.get(role_id, {DIRECT})
        # Defence in depth: a role reached only through a group must not carry
        # privileged permissions (a later role edit must not widen a group).
        if not sources & {DIRECT} and any(
            permission == WILDCARD_PERMISSION or permission in PRIVILEGED_PERMISSIONS
            for permission in permissions
        ):
            continue
        role_grants.append(
            RoleGrant(
                role_id=role_id,
                permissions=permissions,
                boundaries=tuple(sorted(boundaries, key=lambda b: (b.kind.value, str(b.organization_id)))),
                sources=tuple(sorted(sources, key=lambda s: (s.kind, str(s.group_id)))),
            )
        )
    return AuthorizationContext(
        user_id=user_id,
        home_organization_id=home_organization_id,
        base_role_id=base_role_id,
        is_external=bool(is_external),
        base_permissions=base_permissions,
        role_grants=tuple(role_grants),
    )
