"""Integration-only: an App permission key mapped to an explicit role group.

Standalone App Defined Permissions maps ordinary job roles. The combined build
also lets an administrator name a role group, so membership of that group is
itself a grant. Group-derived roles already reach the matcher through role
grants; this table is only for the explicit group mapping.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, Index, String, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from src.models.orm.base import Base


class AppPermissionGroupGrant(Base):
    __tablename__ = "app_permission_group_grants"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    definition_id: Mapped[UUID] = mapped_column(
        ForeignKey("app_permission_definitions.id", ondelete="CASCADE"), nullable=False
    )
    group_id: Mapped[UUID] = mapped_column(
        ForeignKey("role_groups.id", ondelete="CASCADE"), nullable=False
    )
    assigned_by: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("NOW()")
    )

    __table_args__ = (
        UniqueConstraint(
            "definition_id", "group_id", name="uq_app_permission_group_grants_definition_group"
        ),
        Index("ix_app_permission_group_grants_group_id", "group_id"),
    )
