"""App-defined permissions: declared keys, per-install grants, entry policies.

An App declares stable permission keys in its portable source
(``package.json`` -> ``bifrost.permissions``). A platform administrator maps
job roles to those keys on the installed App. A resource may opt in to an
``app_permission`` audience that names one or more of an installed App's keys.

Nothing here is portable: declarations travel with the App source, while
grants and policy bindings belong to one installation (``applications.id``).
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from src.models.orm.base import Base


class AppPermissionDefinition(Base):
    """One permission key a specific installed App declared."""

    __tablename__ = "app_permission_definitions"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(64), nullable=False)
    label: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # A key the active build no longer declares. Kept for diagnostics; it can
    # never authorise and its grants are cleared when it retires.
    is_retired: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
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
        UniqueConstraint("application_id", "key", name="uq_app_permission_definitions_app_key"),
        Index("ix_app_permission_definitions_application_id", "application_id"),
    )


class AppPermissionGrant(Base):
    """An administrator's role -> permission mapping for one installation."""

    __tablename__ = "app_permission_grants"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    definition_id: Mapped[UUID] = mapped_column(
        ForeignKey("app_permission_definitions.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[UUID] = mapped_column(
        ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    assigned_by: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (
        UniqueConstraint("definition_id", "role_id", name="uq_app_permission_grants_definition_role"),
        Index("ix_app_permission_grants_role_id", "role_id"),
    )


class AppPermissionPolicy(Base):
    """A resource's opt-in entry policy: an installed App and its key refs.

    ``entity_type`` is ``app``, ``workflow`` or ``agent``. For an App's own
    entry the entity is the App itself. ``revision`` makes administrator edits
    optimistic-concurrency safe.
    """

    __tablename__ = "app_permission_policies"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    entity_type: Mapped[str] = mapped_column(String(16), nullable=False)
    entity_id: Mapped[UUID] = mapped_column(nullable=False)
    application_id: Mapped[UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"), nullable=False
    )
    permission_keys: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by: Mapped[str | None] = mapped_column(String(255), default=None)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=text("NOW()"),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    __table_args__ = (
        UniqueConstraint("entity_type", "entity_id", name="uq_app_permission_policies_entity"),
        Index("ix_app_permission_policies_application_id", "application_id"),
    )
