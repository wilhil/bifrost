"""Add app-defined permission declarations, grants, and entry policies.

Revision ID: 20261203_app_permissions
Revises: 20261201_embedding_protocol
"""

import sqlalchemy as sa
from alembic import op

revision = "20261203_app_permissions"
down_revision = "20261203_role_groups"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ``agents.access_level`` is a PostgreSQL enum. The new opt-in entry mode
    # must exist before any App can use it. PostgreSQL cannot remove an enum
    # value, so downgrade leaves it in place (it is unused).
    op.execute(
        "ALTER TYPE agent_access_level ADD VALUE IF NOT EXISTS 'app_permission'"
    )
    op.create_table(
        "app_permission_definitions",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("ordinal", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_retired", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("application_id", "key", name="uq_app_permission_definitions_app_key"),
    )
    op.create_index(
        "ix_app_permission_definitions_application_id",
        "app_permission_definitions",
        ["application_id"],
    )

    op.create_table(
        "app_permission_grants",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("definition_id", sa.Uuid(), nullable=False),
        sa.Column("role_id", sa.Uuid(), nullable=False),
        sa.Column("assigned_by", sa.String(255), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(
            ["definition_id"], ["app_permission_definitions.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "definition_id", "role_id", name="uq_app_permission_grants_definition_role"
        ),
    )
    op.create_index("ix_app_permission_grants_role_id", "app_permission_grants", ["role_id"])

    op.create_table(
        "app_permission_policies",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("entity_type", sa.String(16), nullable=False),
        sa.Column("entity_id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("permission_keys", sa.JSON(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_by", sa.String(255), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("NOW()")),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("entity_type", "entity_id", name="uq_app_permission_policies_entity"),
    )
    op.create_index(
        "ix_app_permission_policies_application_id",
        "app_permission_policies",
        ["application_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_app_permission_policies_application_id", table_name="app_permission_policies")
    op.drop_table("app_permission_policies")
    op.drop_index("ix_app_permission_grants_role_id", table_name="app_permission_grants")
    op.drop_table("app_permission_grants")
    op.drop_index(
        "ix_app_permission_definitions_application_id",
        table_name="app_permission_definitions",
    )
    op.drop_table("app_permission_definitions")
