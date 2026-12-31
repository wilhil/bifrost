"""Role groups: a named bundle of eligible additional roles.

A group is a *definition* (which roles it contains) plus bounded *assignments*
to users. It never copies roles onto a user: evaluation expands the group into
the same ``RoleGrant`` shape a direct assignment produces, carrying the source
so explanations can distinguish direct from inherited access.

Groups are global definitions, like roles. Where a group applies is carried by
its assignment boundaries, mirroring ``user_role_boundaries``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from src.models.orm.base import Base


class RoleGroup(Base):
    """A named collection of eligible additional roles."""

    __tablename__ = "role_groups"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    # Archived groups confer nothing and cannot be assigned. Kept so audit
    # history and existing assignments remain readable.
    is_archived: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=text("NOW()"),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        Index("ix_role_groups_is_archived", "is_archived"),
    )


class RoleGroupRole(Base):
    """One eligible additional role a group contains."""

    __tablename__ = "role_group_roles"

    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    role_id: Mapped[UUID] = mapped_column(
        ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (
        Index("ix_role_group_roles_role_id", "role_id"),
    )


class UserRoleGroup(Base):
    """A group assigned to a user, with where it applies."""

    __tablename__ = "user_role_groups"

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (
        Index("ix_user_role_groups_group_id", "group_id"),
    )


class AppRoleGroup(Base):
    __tablename__ = "app_role_groups"

    app_id: Mapped[UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str | None] = mapped_column(String(255), default=None)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (Index("ix_app_role_groups_group_id", "group_id"),)


class FormRoleGroup(Base):
    __tablename__ = "form_role_groups"

    form_id: Mapped[UUID] = mapped_column(
        ForeignKey("forms.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str | None] = mapped_column(String(255), default=None)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (Index("ix_form_role_groups_group_id", "group_id"),)


class AgentRoleGroup(Base):
    __tablename__ = "agent_role_groups"

    agent_id: Mapped[UUID] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str | None] = mapped_column(String(255), default=None)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (Index("ix_agent_role_groups_group_id", "group_id"),)


class WorkflowRoleGroup(Base):
    __tablename__ = "workflow_role_groups"

    workflow_id: Mapped[UUID] = mapped_column(
        ForeignKey("workflows.id", ondelete="CASCADE", onupdate="CASCADE"), primary_key=True
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), primary_key=True
    )
    assigned_by: Mapped[str | None] = mapped_column(String(255), default=None)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (Index("ix_workflow_role_groups_group_id", "group_id"),)


class UserRoleGroupBoundary(Base):
    """Where a user's group assignment applies (same shape as role boundaries)."""

    __tablename__ = "user_role_group_boundaries"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(nullable=False)
    group_id: Mapped[UUID] = mapped_column(nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["user_id", "group_id"],
            ["user_role_groups.user_id", "user_role_groups.group_id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "kind IN ('organization', 'managed_organizations', 'platform')",
            name="ck_user_role_group_boundaries_kind",
        ),
        CheckConstraint(
            "(kind = 'organization') = (organization_id IS NOT NULL)",
            name="ck_user_role_group_boundaries_org_kind_match",
        ),
        Index(
            "ux_user_role_group_boundaries_org",
            "user_id",
            "group_id",
            "kind",
            "organization_id",
            unique=True,
            postgresql_where=text("organization_id IS NOT NULL"),
        ),
        Index(
            "ux_user_role_group_boundaries_no_org",
            "user_id",
            "group_id",
            "kind",
            unique=True,
            postgresql_where=text("organization_id IS NULL"),
        ),
    )
