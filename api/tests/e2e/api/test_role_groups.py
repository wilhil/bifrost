"""Native role groups: inherited grants, group audiences, and revocation.

One group bundles an ordinary additional role. A member inherits the role's
permissions at the group assignment's boundary, a resource that lists the
group admits the member, and neither direction gives a role-holder group
membership or the group's roles.
"""

from uuid import UUID, uuid4

import pytest

from tests.e2e.fixtures.setup import E2EUser, _register_and_authenticate_user


def _create_role(client, admin_headers, permission: str) -> dict:
    suffix = uuid4().hex[:8]
    response = client.post(
        "/api/roles",
        headers=admin_headers,
        json={"name": f"Group Role {suffix}", "description": "POC role"},
    )
    assert response.status_code == 201, response.text
    role = response.json()
    permissions = client.put(
        f"/api/roles/{role['id']}/permissions",
        headers=admin_headers,
        json={"permissions": [permission]},
    )
    assert permissions.status_code == 200, permissions.text
    return role


def _create_group(client, admin_headers, role_ids: list[str]) -> dict:
    suffix = uuid4().hex[:8]
    response = client.post(
        "/api/role-groups",
        headers=admin_headers,
        json={"name": f"Group {suffix}", "description": "POC group", "role_ids": role_ids},
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_org_user(client, admin_headers, org_id: str, tag: str) -> E2EUser:
    suffix = uuid4().hex[:8]
    created = client.post(
        "/api/users",
        headers=admin_headers,
        json={
            "email": f"{tag}-{suffix}@gobifrost.dev",
            "name": f"{tag} {suffix}",
            "organization_id": org_id,
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    return _register_and_authenticate_user(
        E2EUser(
            email=body["email"],
            password="GroupPass123!",
            name=body.get("name") or tag,
            organization_id=UUID(org_id),
        )
    )


def _set_groups(client, admin_headers, user_id, group_ids: list[str], base_role_id: str) -> dict:
    current = client.get(
        f"/api/users/{user_id}/role-assignments", headers=admin_headers
    )
    assert current.status_code == 200, current.text
    body = current.json()
    response = client.put(
        f"/api/users/{user_id}/role-assignments",
        headers=admin_headers,
        json={
            "base_role_id": base_role_id,
            "additional": [
                {
                    "role_id": role["role_id"],
                    "boundaries": [
                        {"kind": boundary["kind"], "organization_id": boundary["organization_id"]}
                        for boundary in role["boundaries"]
                    ],
                }
                for role in body["additional"]
            ],
            "groups": [{"group_id": group_id} for group_id in group_ids],
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.e2e
def test_group_membership_inherits_roles_with_provenance_and_revokes(
    e2e_client, platform_admin, org1
):
    role = _create_role(e2e_client, platform_admin.headers, "roles.read")
    group = _create_group(e2e_client, platform_admin.headers, [role["id"]])
    user = _create_org_user(e2e_client, platform_admin.headers, org1["id"], "member")
    base_role_id = e2e_client.get(
        f"/api/users/{user.user_id}/role-assignments", headers=platform_admin.headers
    ).json()["base_role"]["id"]

    assigned = _set_groups(
        e2e_client, platform_admin.headers, user.user_id, [group["id"]], base_role_id
    )
    assert [g["group_id"] for g in assigned["groups"]] == [group["id"]]
    assert {r["name"] for r in assigned["groups"][0]["roles"]} == {role["name"]}

    summary = e2e_client.get("/auth/authorization", headers=user.headers)
    assert summary.status_code == 200, summary.text
    inherited = [
        grant
        for grant in summary.json()["grants"]
        if grant["permission"] == "roles.read"
    ]
    assert inherited, "the group's role must contribute its permission"
    assert any(
        grant["source"] == "group" and grant["group_id"] == group["id"]
        for grant in inherited
    ), inherited

    # Leaving the group removes the inherited permission on the next request,
    # with the same warm session.
    _set_groups(e2e_client, platform_admin.headers, user.user_id, [], base_role_id)
    after = e2e_client.get("/auth/authorization", headers=user.headers)
    assert after.status_code == 200
    assert not [
        grant for grant in after.json()["grants"] if grant["permission"] == "roles.read"
    ]


@pytest.mark.e2e
def test_group_audience_admits_members_not_role_holders(
    e2e_client, platform_admin, org1
):
    role = _create_role(e2e_client, platform_admin.headers, "roles.read")
    group = _create_group(e2e_client, platform_admin.headers, [role["id"]])
    suffix = uuid4().hex[:8]
    role_app = e2e_client.post(
        "/api/applications",
        headers=platform_admin.headers,
        json={
            "name": f"Role App {suffix}",
            "slug": f"role-app-{suffix}",
            "app_model": "standalone_v2",
            "organization_id": org1["id"],
            "access_level": "role_based",
            "role_ids": [role["id"]],
        },
    )
    assert role_app.status_code == 201, role_app.text
    group_app = e2e_client.post(
        "/api/applications",
        headers=platform_admin.headers,
        json={
            "name": f"Group App {suffix}",
            "slug": f"group-app-{suffix}",
            "app_model": "standalone_v2",
            "organization_id": org1["id"],
            "access_level": "role_based",
            "role_ids": [],
            "group_ids": [group["id"]],
        },
    )
    assert group_app.status_code == 201, group_app.text

    user = _create_org_user(e2e_client, platform_admin.headers, org1["id"], "audience")
    assignments = e2e_client.get(
        f"/api/users/{user.user_id}/role-assignments", headers=platform_admin.headers
    ).json()
    direct = e2e_client.put(
        f"/api/users/{user.user_id}/role-assignments",
        headers=platform_admin.headers,
        json={
            "base_role_id": assignments["base_role"]["id"],
            "additional": [{"role_id": role["id"]}],
            "groups": [],
        },
    )
    assert direct.status_code == 200, direct.text

    def visible_apps() -> set[str]:
        response = e2e_client.get("/api/applications", headers=user.headers)
        assert response.status_code == 200, response.text
        return {app["id"] for app in response.json()["applications"]}

    # Direct role holder: the role audience admits, the group audience does not.
    assert role_app.json()["id"] in visible_apps()
    assert group_app.json()["id"] not in visible_apps()

    # Group membership is an alternative audience. It does not confer the
    # group's roles: the role app stays visible through the direct role only.
    _set_groups(
        e2e_client,
        platform_admin.headers,
        user.user_id,
        [group["id"]],
        assignments["base_role"]["id"],
    )
    visible = visible_apps()
    assert group_app.json()["id"] in visible
    assert role_app.json()["id"] in visible

    # Removing the group removes the group audience admission and the direct
    # role is untouched.
    _set_groups(
        e2e_client, platform_admin.headers, user.user_id, [], assignments["base_role"]["id"]
    )
    visible = visible_apps()
    assert role_app.json()["id"] in visible
    assert group_app.json()["id"] not in visible


@pytest.mark.e2e
def test_group_refuses_builtin_and_privileged_roles(e2e_client, platform_admin):
    from shared.builtin_roles import PLATFORM_ADMIN_ROLE_ID

    builtin = e2e_client.post(
        "/api/role-groups",
        headers=platform_admin.headers,
        json={
            "name": f"Builtin {uuid4().hex[:8]}",
            "role_ids": [str(PLATFORM_ADMIN_ROLE_ID)],
        },
    )
    assert builtin.status_code == 422, builtin.text

    privileged_role = _create_role(e2e_client, platform_admin.headers, "users.readwrite")
    privileged = e2e_client.post(
        "/api/role-groups",
        headers=platform_admin.headers,
        json={"name": f"Privileged {uuid4().hex[:8]}", "role_ids": [privileged_role["id"]]},
    )
    assert privileged.status_code == 422, privileged.text


@pytest.mark.e2e
def test_group_audience_grants_no_roles(e2e_client, platform_admin, org1):
    role = _create_role(e2e_client, platform_admin.headers, "roles.read")
    group = _create_group(e2e_client, platform_admin.headers, [role["id"]])
    suffix = uuid4().hex[:8]
    app = e2e_client.post(
        "/api/applications",
        headers=platform_admin.headers,
        json={
            "name": f"Audience Only {suffix}",
            "slug": f"audience-only-{suffix}",
            "app_model": "standalone_v2",
            "organization_id": org1["id"],
            "access_level": "role_based",
            "role_ids": [],
            "group_ids": [group["id"]],
        },
    )
    assert app.status_code == 201, app.text
    user = _create_org_user(e2e_client, platform_admin.headers, org1["id"], "grantless")
    summary = e2e_client.get("/auth/authorization", headers=user.headers)
    assert summary.status_code == 200
    assert not [
        grant for grant in summary.json()["grants"] if grant["permission"] == "roles.read"
    ]
