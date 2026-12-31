"""Integration-only table: explicit role-group grants for App permissions.

Revision ID: 20261204_access_integration
Revises: 20261203_app_permissions
"""

import sqlalchemy as sa
from alembic import op

revision = "20261204_access_integration"
down_revision = "20261203_app_permissions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "app_permission_group_grants",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("definition_id", sa.Uuid(), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("assigned_by", sa.String(255), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(
            ["definition_id"], ["app_permission_definitions.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["group_id"], ["role_groups.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "definition_id", "group_id", name="uq_app_permission_group_grants_definition_group"
        ),
    )
    op.create_index(
        "ix_app_permission_group_grants_group_id",
        "app_permission_group_grants",
        ["group_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_app_permission_group_grants_group_id",
        table_name="app_permission_group_grants",
    )
    op.drop_table("app_permission_group_grants")
