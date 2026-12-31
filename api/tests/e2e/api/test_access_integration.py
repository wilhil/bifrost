"""Integration: App Permission matching accepts inherited roles and groups.

The combined build maps a key to a role (which a group can confer) and another
key to the group itself. A person assigned only the group must get both, and
removal must take both away.
"""

from uuid import UUID, uuid4

import pytest

from src.services.app_permissions import DeclaredPermission, sync_declarations
from tests.e2e.fixtures.setup import E2EUser, _register_and_authenticate_user


async def _declare(session_factory, app_id: str) -> None:
    async with session_factory() as db:
        await sync_declarations(
            db,
            application_id=UUID(app_id),
            declarations=[
                DeclaredPermission(key="read", label="Read register", description=None),
                DeclaredPermission(key="dns", label="Manage DNS", description=None),
            ],
        )
        await db.commit()


def _create_role(client, admin_headers, name: str) -> dict:
    response = client.post(
        "/api/roles", headers=admin_headers, json={"name": f"{name} {uuid4().hex[:8]}"}
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_group(client, admin_headers, role_ids: list[str]) -> dict:
    response = client.post(
        "/api/role-groups",
        headers=admin_headers,
        json={"name": f"DNS Duty {uuid4().hex[:8]}", "role_ids": role_ids},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_app(client, admin_headers, org_id: str) -> dict:
    suffix = uuid4().hex[:8]
    response = client.post(
        "/api/applications",
        headers=admin_headers,
        json={
            "name": f"Domain Manager {suffix}",
            "slug": f"domain-manager-{suffix}",
            "app_model": "standalone_v2",
            "organization_id": org_id,
            "access_level": "app_permission",
            "role_ids": [],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_user(client, admin_headers, org_id: str) -> E2EUser:
    suffix = uuid4().hex[:8]
    created = client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": f"group-user-{suffix}@gobifrost.dev",
            "name": f"Group User {suffix}",
            "organization_id": org_id,
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    return _register_and_authenticate_user(
        E2EUser(
            email=body["email"],
            password="GroupPermission123!",
            name=body.get("name") or "Group User",
            organization_id=UUID(org_id),
        )
    )


def _set_groups(client, admin_headers, user_id, group_ids: list[str]) -> None:
    current = client.get(f"/api/users/{user_id}/role-assignments", headers=admin_headers)
    assert current.status_code == 200, current.text
    body = current.json()
    response = client.put(
        f"/api/users/{user_id}/role-assignments",
        headers=admin_headers,
        json={
            "base_role_id": body["base_role"]["id"],
            "additional": [
                {"role_id": role["role_id"], "boundaries": [
                    {"kind": b["kind"], "organization_id": b["organization_id"]}
                    for b in role["boundaries"]
                ]}
                for role in body["additional"]
            ],
            "groups": [{"group_id": group_id} for group_id in group_ids],
        },
    )
    assert response.status_code == 200, response.text


@pytest.mark.e2e
async def test_app_permission_from_inherited_role_and_explicit_group(
    e2e_client, platform_admin, org1, async_session_factory
):
    engineer = _create_role(e2e_client, platform_admin.headers, "Engineer")
    group = _create_group(e2e_client, platform_admin.headers, [engineer["id"]])
    app = _create_app(e2e_client, platform_admin.headers, org1["id"])
    await _declare(async_session_factory, app["id"])

    # read -> the Engineer role (inherited through the group)
    read_grant = e2e_client.put(
        f"/api/applications/{app['id']}/permissions/read",
        headers=platform_admin.headers,
        json={"role_ids": [engineer["id"]], "group_ids": []},
    )
    assert read_grant.status_code == 200, read_grant.text
    # dns -> the group itself (explicit group mapping)
    dns_grant = e2e_client.put(
        f"/api/applications/{app['id']}/permissions/dns",
        headers=platform_admin.headers,
        json={"role_ids": [], "group_ids": [group["id"]]},
    )
    assert dns_grant.status_code == 200, dns_grant.text

    policy = e2e_client.put(
        f"/api/app-permission-policies/app/{app['id']}",
        headers=platform_admin.headers,
        json={"application_id": app["id"], "permission_keys": ["read", "dns"]},
    )
    assert policy.status_code == 200, policy.text

    user = _create_user(e2e_client, platform_admin.headers, org1["id"])
    _set_groups(e2e_client, platform_admin.headers, user.user_id, [group["id"]])

    snapshot = e2e_client.get(
        f"/api/applications/{app['id']}/my-permissions", headers=user.headers
    )
    assert snapshot.status_code == 200, snapshot.text
    assert snapshot.json() == {"read": True, "dns": True}

    # The same person with the group removed loses both: no direct role was
    # ever assigned.
    _set_groups(e2e_client, platform_admin.headers, user.user_id, [])
    after = e2e_client.get(
        f"/api/applications/{app['id']}/my-permissions", headers=user.headers
    )
    assert after.status_code == 200
    assert after.json() == {"read": False, "dns": False}
