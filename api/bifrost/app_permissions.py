"""App Permission checks for workflow code.

``await app_permissions.require("dns")`` asks the platform, before the next
protected operation, whether the original initiator of this run may use that
key. The check is server-enforced: the key is the only input, and the server
resolves the installation, the resource binding, and the initiator itself.

A missing binding or a denial raises; it never falls back to allowed.
"""

from __future__ import annotations

from .client import BifrostAPIError, get_client, raise_for_status_with_detail


class AppPermissionDenied(BifrostAPIError):
    """The original initiator may not use this App permission."""


class app_permissions:
    """Authoritative App Permission checks for the current run."""

    @staticmethod
    async def require(key: str) -> None:
        """Raise unless the original caller may use ``key`` for this run.

        Call this before each protected operation of a mixed workflow; entry
        to the workflow does not imply every action inside it.
        """
        client = get_client()
        response = await client.engine_request(
            "POST",
            "/api/sdk/app-permissions/require",
            json={"key": key},
        )
        if response.status_code == 403:
            raise AppPermissionDenied(
                f"App permission '{key}' is not granted to this run's initiator",
                request=response.request,
                response=response,
            )
        raise_for_status_with_detail(response)
