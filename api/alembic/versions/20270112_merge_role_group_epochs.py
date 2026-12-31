"""Join the role-group epochs and agent knowledge-writes migration heads.

Revision ID: 20270112_merge_role_group_epochs
Revises: 20261205_role_group_epochs, 20270111_agent_knowledge_writes
"""

from collections.abc import Sequence

revision: str = "20270112_merge_role_group_epochs"
down_revision: tuple[str, str] = (
    "20261205_role_group_epochs",
    "20270111_agent_knowledge_writes",
)
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
