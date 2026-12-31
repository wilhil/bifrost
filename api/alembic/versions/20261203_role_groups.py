"""Add native role groups and bounded group audiences.

Revision ID: 20261203_role_groups
Revises: 20261201_embedding_protocol
"""

import sqlalchemy as sa
from alembic import op

revision = "20261203_role_groups"
down_revision = "20261201_embedding_protocol"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "role_groups",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.UniqueConstraint("name", name="uq_role_groups_name"),
    )
    op.create_index("ix_role_groups_is_archived", "role_groups", ["is_archived"])

    op.create_table(
        "role_group_roles",
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("role_id", sa.Uuid(), nullable=False),
        sa.Column("assigned_by", sa.String(255), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(["group_id"], ["role_groups.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("group_id", "role_id"),
    )
    op.create_index("ix_role_group_roles_role_id", "role_group_roles", ["role_id"])

    op.create_table(
        "user_role_groups",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("assigned_by", sa.String(255), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["group_id"], ["role_groups.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "group_id"),
    )
    op.create_index("ix_user_role_groups_group_id", "user_role_groups", ["group_id"])

    op.create_table(
        "user_role_group_boundaries",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id", "group_id"],
            ["user_role_groups.user_id", "user_role_groups.group_id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.CheckConstraint(
            "kind IN ('organization', 'managed_organizations', 'platform')",
            name="ck_user_role_group_boundaries_kind",
        ),
        sa.CheckConstraint(
            "(kind = 'organization') = (organization_id IS NOT NULL)",
            name="ck_user_role_group_boundaries_org_kind_match",
        ),
    )
    op.create_index(
        "ux_user_role_group_boundaries_org",
        "user_role_group_boundaries",
        ["user_id", "group_id", "kind", "organization_id"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NOT NULL"),
    )
    op.create_index(
        "ux_user_role_group_boundaries_no_org",
        "user_role_group_boundaries",
        ["user_id", "group_id", "kind"],
        unique=True,
        postgresql_where=sa.text("organization_id IS NULL"),
    )

    for table, entity_column, entity_table in (
        ("app_role_groups", "app_id", "applications"),
        ("form_role_groups", "form_id", "forms"),
        ("agent_role_groups", "agent_id", "agents"),
        ("workflow_role_groups", "workflow_id", "workflows"),
    ):
        op.create_table(
            table,
            sa.Column(entity_column, sa.Uuid(), nullable=False),
            sa.Column("group_id", sa.Uuid(), nullable=False),
            sa.Column("assigned_by", sa.String(255), nullable=True),
            sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
            sa.ForeignKeyConstraint([entity_column], [f"{entity_table}.id"], ondelete="CASCADE", onupdate="CASCADE"),
            sa.ForeignKeyConstraint(["group_id"], ["role_groups.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint(entity_column, "group_id"),
        )
        op.create_index(f"ix_{table}_group_id", table, ["group_id"])


def downgrade() -> None:
    for table in ("workflow_role_groups", "agent_role_groups", "form_role_groups", "app_role_groups"):
        op.drop_index(f"ix_{table}_group_id", table_name=table)
        op.drop_table(table)
    op.drop_index("ux_user_role_group_boundaries_no_org", table_name="user_role_group_boundaries")
    op.drop_index("ux_user_role_group_boundaries_org", table_name="user_role_group_boundaries")
    op.drop_table("user_role_group_boundaries")
    op.drop_index("ix_user_role_groups_group_id", table_name="user_role_groups")
    op.drop_table("user_role_groups")
    op.drop_index("ix_role_group_roles_role_id", table_name="role_group_roles")
    op.drop_table("role_group_roles")
    op.drop_index("ix_role_groups_is_archived", table_name="role_groups")
    op.drop_table("role_groups")
