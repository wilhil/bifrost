"""App Defined Permissions: admin mapping, entry, and live changes.

An App's entry audience is opt-in and names its own declared keys. Mapping a
job role admits that role and nothing else: administration, an app name, or a
role holding another key never substitutes.
"""

from uuid import UUID, uuid4

import pytest

from src.services.app_permissions import DeclaredPermission, sync_declarations
from tests.e2e.fixtures.setup import E2EUser, _register_and_authenticate_user


async def _declare(session_factory, app_id: str, keys: list[tuple[str, str]]) -> None:
    """Stand in for a build: the same reconciliation a successful deploy runs."""
    async with session_factory() as db:
        await sync_declarations(
            db,
            application_id=UUID(app_id),
            declarations=[
                DeclaredPermission(key=key, label=label, description=None)
                for key, label in keys
            ],
        )
        await db.commit()


def _create_role(client, admin_headers, name: str) -> dict:
    response = client.post(
        "/api/roles", headers=admin_headers, json={"name": f"{name} {uuid4().hex[:8]}"}
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_user(client, admin_headers, org_id: str, tag: str) -> E2EUser:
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
            password="AppPermission123!",
            name=body.get("name") or tag,
            organization_id=UUID(org_id),
        )
    )


def _assign_role(client, admin_headers, role_id: str, user_id) -> None:
    response = client.post(
        f"/api/roles/{role_id}/users",
        headers=admin_headers,
        json={"user_ids": [str(user_id)]},
    )
    assert response.status_code in (200, 201, 204), response.text


def _create_app(client, admin_headers, org_id: str) -> dict:
    suffix = uuid4().hex[:8]
    response = client.post(
        "/api/applications",
        headers=admin_headers,
        json={
            "name": f"Permissions App {suffix}",
            "slug": f"permissions-app-{suffix}",
            "app_model": "standalone_v2",
            "organization_id": org_id,
            "access_level": "app_permission",
            "role_ids": [],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_agent(client, admin_headers, org_id: str) -> dict:
    response = client.post(
        "/api/agents",
        headers=admin_headers,
        json={
            "name": f"DNS Agent {uuid4().hex[:8]}",
            "system_prompt": "Help with DNS.",
            "channels": ["chat"],
            "organization_id": org_id,
            "access_level": "app_permission",
            "role_ids": [],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _set_policy(client, admin_headers, entity_type: str, entity_id: str, app_id: str, keys: list[str], revision=None):
    body = {
        "application_id": app_id,
        "permission_keys": keys,
    }
    if revision is not None:
        body["expected_revision"] = revision
    return client.put(
        f"/api/app-permission-policies/{entity_type}/{entity_id}",
        headers=admin_headers,
        json=body,
    )


@pytest.mark.e2e
async def test_app_permission_admits_mapped_roles_and_changes_immediately(
    e2e_client, platform_admin, org1, async_session_factory
):
    engineer = _create_role(e2e_client, platform_admin.headers, "Engineer")
    senior = _create_role(e2e_client, platform_admin.headers, "Senior Engineer")
    app = _create_app(e2e_client, platform_admin.headers, org1["id"])
    agent = _create_agent(e2e_client, platform_admin.headers, org1["id"])
    await _declare(
        async_session_factory,
        app["id"],
        [("read", "Read register"), ("dns", "Manage DNS")],
    )

    # Map keys to job roles without touching app code.
    assert e2e_client.put(
        f"/api/applications/{app['id']}/permissions/read",
        headers=platform_admin.headers,
        json={"role_ids": [engineer["id"]]},
    ).status_code == 200
    assert e2e_client.put(
        f"/api/applications/{app['id']}/permissions/dns",
        headers=platform_admin.headers,
        json={"role_ids": [senior["id"]]},
    ).status_code == 200

    app_policy = _set_policy(
        e2e_client, platform_admin.headers, "app", app["id"], app["id"], ["read"]
    )
    assert app_policy.status_code == 200, app_policy.text
    agent_policy = _set_policy(
        e2e_client, platform_admin.headers, "agent", agent["id"], app["id"], ["dns"]
    )
    assert agent_policy.status_code == 200, agent_policy.text

    engineer_user = _create_user(e2e_client, platform_admin.headers, org1["id"], "engineer")
    _assign_role(e2e_client, platform_admin.headers, engineer["id"], engineer_user.user_id)

    apps = e2e_client.get("/api/applications", headers=engineer_user.headers)
    assert apps.status_code == 200, apps.text
    assert app["id"] in {item["id"] for item in apps.json()["applications"]}

    agents = e2e_client.get("/api/agents", headers=engineer_user.headers)
    assert agents.status_code == 200, agents.text
    assert agent["id"] not in {item["id"] for item in agents.json()}

    snapshot = e2e_client.get(
        f"/api/applications/{app['id']}/my-permissions", headers=engineer_user.headers
    )
    assert snapshot.status_code == 200, snapshot.text
    assert snapshot.json() == {"read": True, "dns": False}

    # Ordinary users cannot read the mappings; management is not use.
    forbidden = e2e_client.get(
        f"/api/applications/{app['id']}/permissions", headers=engineer_user.headers
    )
    assert forbidden.status_code == 403

    # The administrator edits a mapping; the next request is decided from it,
    # with no app rebuild.
    assert e2e_client.put(
        f"/api/applications/{app['id']}/permissions/dns",
        headers=platform_admin.headers,
        json={"role_ids": [senior["id"], engineer["id"]]},
    ).status_code == 200
    agents = e2e_client.get("/api/agents", headers=engineer_user.headers)
    assert agent["id"] in {item["id"] for item in agents.json()}
    snapshot = e2e_client.get(
        f"/api/applications/{app['id']}/my-permissions", headers=engineer_user.headers
    ).json()
    assert snapshot == {"read": True, "dns": True}

    # A Platform Admin with no mapped role is still not entitled to use it.
    admin_snapshot = e2e_client.get(
        f"/api/applications/{app['id']}/my-permissions", headers=platform_admin.headers
    )
    assert admin_snapshot.status_code == 200
    assert admin_snapshot.json() == {"read": False, "dns": False}


@pytest.mark.e2e
async def test_app_permission_policy_revision_conflict(
    e2e_client, platform_admin, org1, async_session_factory
):
    senior = _create_role(e2e_client, platform_admin.headers, "Senior Engineer")
    app = _create_app(e2e_client, platform_admin.headers, org1["id"])
    agent = _create_agent(e2e_client, platform_admin.headers, org1["id"])
    await _declare(async_session_factory, app["id"], [("dns", "Manage DNS")])
    assert e2e_client.put(
        f"/api/applications/{app['id']}/permissions/dns",
        headers=platform_admin.headers,
        json={"role_ids": [senior["id"]]},
    ).status_code == 200

    first = _set_policy(
        e2e_client, platform_admin.headers, "agent", agent["id"], app["id"], ["dns"]
    )
    assert first.status_code == 200, first.text
    revision = first.json()["revision"]

    updated = _set_policy(
        e2e_client,
        platform_admin.headers,
        "agent",
        agent["id"],
        app["id"],
        ["dns"],
        revision=revision,
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["revision"] == revision + 1

    stale = _set_policy(
        e2e_client,
        platform_admin.headers,
        "agent",
        agent["id"],
        app["id"],
        ["dns"],
        revision=revision,
    )
    assert stale.status_code == 409, stale.text
    assert f"revision {revision + 1}" in stale.json()["detail"]
