"""Pure decision rules for role groups.

Group constituents are eligible additional roles only; a group audience is an
alternative to a role audience, never a source of roles.
"""

from uuid import uuid4

from shared.workflow_access import user_can_access_workflow
from src.services.role_groups import GroupRole, ineligible_reason


def _role(*permissions: str, is_builtin: bool = False) -> GroupRole:
    return GroupRole(
        id=uuid4(),
        name="Role",
        description=None,
        is_builtin=is_builtin,
        permissions=frozenset(permissions),
    )


def test_ordinary_custom_role_is_eligible() -> None:
    assert ineligible_reason(_role("workflows.read", "apps.readbasic")) is None


def test_builtin_role_is_ineligible() -> None:
    assert "builtin" in (ineligible_reason(_role("workflows.read", is_builtin=True)) or "")


def test_privileged_role_is_ineligible() -> None:
    reason = ineligible_reason(_role("users.readwrite"))
    assert reason is not None and "privileged" in reason


def test_wildcard_role_is_ineligible() -> None:
    reason = ineligible_reason(_role("*"))
    assert reason is not None


def test_empty_role_grants_nothing_but_is_eligible() -> None:
    assert ineligible_reason(_role()) is None


def test_group_audience_is_an_alternative_to_roles() -> None:
    role_id = uuid4()
    group_id = uuid4()
    assert user_can_access_workflow(
        access_level="role_based",
        is_external=False,
        user_role_ids={role_id},
        workflow_role_ids=set(),
        user_group_ids={group_id},
        workflow_group_ids={group_id},
    )
    assert not user_can_access_workflow(
        access_level="role_based",
        is_external=False,
        user_role_ids={role_id},
        workflow_role_ids=set(),
        user_group_ids=set(),
        workflow_group_ids={group_id},
    )
