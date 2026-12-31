"""Bump the authority epoch when role-group facts change.

Role groups contribute effective roles to access tokens. Every table the
minter reads for a group-derived grant must invalidate tokens when it
changes, exactly like direct role assignments.

Revision ID: 20261205_role_group_epochs
Revises: 20261204_access_integration
"""

from alembic import op

revision = "20261205_role_group_epochs"
down_revision = "20261204_access_integration"
branch_labels = None
depends_on = None

_TABLES = (
    "role_groups",
    "role_group_roles",
    "user_role_groups",
    "user_role_group_boundaries",
)


def upgrade() -> None:
    # Group expansion reads ``roles.is_builtin`` to exclude builtin roles, so a
    # change to that flag must invalidate tokens as well.
    op.execute("DROP TRIGGER authz_epoch_upd ON roles")
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER authz_epoch_upd AFTER UPDATE ON roles
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (OLD.id IS DISTINCT FROM NEW.id
            OR OLD.name IS DISTINCT FROM NEW.name
            OR OLD.is_builtin IS DISTINCT FROM NEW.is_builtin)
        EXECUTE FUNCTION authz_epoch_bump_trigger()
        """
    )
    for table in _TABLES:
        op.execute(
            f"""
            CREATE CONSTRAINT TRIGGER authz_epoch_ins AFTER INSERT ON {table}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            EXECUTE FUNCTION authz_epoch_bump_trigger()
            """
        )
        op.execute(
            f"""
            CREATE CONSTRAINT TRIGGER authz_epoch_upd AFTER UPDATE ON {table}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (to_jsonb(OLD) IS DISTINCT FROM to_jsonb(NEW))
            EXECUTE FUNCTION authz_epoch_bump_trigger()
            """
        )
        op.execute(
            f"""
            CREATE CONSTRAINT TRIGGER authz_epoch_del AFTER DELETE ON {table}
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            EXECUTE FUNCTION authz_epoch_bump_trigger()
            """
        )
        op.execute(
            f"""
            CREATE TRIGGER authz_epoch_truncate AFTER TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump_trigger()
            """
        )


def downgrade() -> None:
    for table in _TABLES:
        for trigger in (
            "authz_epoch_ins",
            "authz_epoch_upd",
            "authz_epoch_del",
            "authz_epoch_truncate",
        ):
            op.execute(f"DROP TRIGGER {trigger} ON {table}")
    op.execute("DROP TRIGGER authz_epoch_upd ON roles")
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER authz_epoch_upd AFTER UPDATE ON roles
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (OLD.id IS DISTINCT FROM NEW.id
            OR OLD.name IS DISTINCT FROM NEW.name)
        EXECUTE FUNCTION authz_epoch_bump_trigger()
        """
    )
