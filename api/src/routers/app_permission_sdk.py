"""Server-enforced App Permission check for workflow code.

App code supplies only the key. The server resolves the resource's trusted
binding (the executed workflow's entry policy), the installation, and the
original initiator from its own records; a caller-supplied user id, role list,
header or run-as identity is never proof.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from src.core.auth import CurrentActiveUser
from src.core.db_deps import DbSession
from src.models.orm.executions import Execution
from src.models.orm.workflows import Workflow
from src.services.app_permissions import EntryPolicy, decision, load_policy

router = APIRouter(prefix="/api/sdk/app-permissions", tags=["App Permissions"])


class RequirePermissionRequest(BaseModel):
    key: str = Field(min_length=1, max_length=64)


async def _execution_for_principal(db, user) -> Execution | None:
    execution_id = user.engine_execution_id
    if not execution_id:
        return None
    try:
        return await db.get(Execution, UUID(execution_id))
    except ValueError:
        return None


@router.post("/require", status_code=status.HTTP_204_NO_CONTENT)
async def require_app_permission(
    request: RequirePermissionRequest, db: DbSession, user: CurrentActiveUser
) -> None:
    """Authoritative check before a protected operation in a mixed workflow."""
    execution = await _execution_for_principal(db, user)
    if execution is None or execution.workflow_id is None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "App permissions are only available to a verified workflow initiator",
        )
    workflow = await db.get(Workflow, execution.workflow_id)
    if workflow is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied")
    policy = await load_policy(db, "workflow", workflow.id)
    if policy is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied")
    initiator = execution.run_user_id or execution.executed_by
    action_policy = EntryPolicy(
        entity_type="workflow",
        entity_id=workflow.id,
        application_id=policy.application_id,
        permission_keys=(request.key,),
        revision=policy.revision,
    )
    if not await decision(
        db,
        policy=action_policy,
        user_id=initiator,
        organization_id=workflow.organization_id,
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied")
