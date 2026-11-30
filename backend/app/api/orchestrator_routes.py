"""backend/app/api/orchestrator_routes.py
REST API endpoints for AMOJA AI Central Agent Orchestrator.
Exposes:
1. Agent Registry Management: List 7 specialized agents, view permissions, toggle status.
2. Intelligent Task Planning: Generate step-by-step multi-agent execution plans from objectives.
3. Task Lifecycle Management: Create, execute, monitor, resume, and cancel multi-agent tasks.
4. Human-in-the-Loop Integrations: Review and execute paused approval tickets.
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from ..db.database import connect
from ..core.auth import security_bearer, decode_access_token
from ..engines.orchestrator import (
    get_orchestrator_agents,
    get_orchestrator_agent,
    update_orchestrator_agent_status,
    register_orchestrator_agent,
    get_orchestrator_fleet_health,
    generate_task_plan,
    create_orchestrator_task,
    get_orchestrator_task,
    execute_orchestrator_task,
    pause_orchestrator_task,
    cancel_orchestrator_task
)

router = APIRouter(prefix="/api/orchestrator", tags=["AMOJA AI Central Agent Orchestrator"])


# =============================================================================
# AUTHENTICATION DEPENDENCY
# =============================================================================

def require_orchestrator_operator(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer)
) -> Dict[str, Any]:
    """Enforces strict Bearer token authentication for orchestrator endpoints."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required. Please provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"}
        )
    try:
        payload = decode_access_token(credentials.credentials)
        role = payload.get("role", "operator")
        username = str(payload.get("sub") or payload.get("username", ""))
        if role == "agent" or "agent" in username.lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Zero-Trust Enforced: Autonomous AI agents are strictly forbidden from accessing control plane orchestrator operations."
            )
        return payload
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"}
        )


# =============================================================================
# PYDANTIC SCHEMAS
# =============================================================================

class PlanTaskRequest(BaseModel):
    objective: str = Field(..., min_length=3, description="High-level user goal in natural language")


class CreateTaskRequest(BaseModel):
    objective: str = Field(..., min_length=3, description="High-level user goal in natural language")
    auto_execute: bool = Field(True, description="Whether to begin execution immediately")


class UpdateAgentStatusRequest(BaseModel):
    enabled: Optional[bool] = Field(None, description="Toggle agent operational availability")
    health_status: Optional[str] = Field(None, description="HEALTHY, DEGRADED, OFFLINE, QUARANTINED")


class CancelTaskRequest(BaseModel):
    reason: Optional[str] = Field("Cancelled by operator", description="Operator reason for task cancellation")


class RegisterAgentRequest(BaseModel):
    agent_id: str = Field(..., min_length=3, description="Controlled agent ID matching ^agent-[a-z0-9-]+$")
    name: str = Field(..., min_length=2)
    role: str = Field(..., min_length=2)
    capabilities: List[str] = Field(default_factory=list)
    permissions: Optional[Dict[str, Any]] = None
    version: str = Field("1.0.0")
    description: str = Field("")
    execution_limits: Optional[Dict[str, Any]] = None


# =============================================================================
# 1. AGENT REGISTRY ENDPOINTS
# =============================================================================

@router.get("/agents")
def list_orchestrator_agents_endpoint(
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Lists all registered specialized agents with health, status, capabilities, and permissions."""
    with connect() as db:
        agents = get_orchestrator_agents(db=db)
        return agents


@router.get("/agents/health")
def get_orchestrator_fleet_health_endpoint(
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Returns fleet-wide agent availability and health summary."""
    with connect() as db:
        return get_orchestrator_fleet_health(db=db)


@router.post("/agents/register", status_code=status.HTTP_201_CREATED)
def register_orchestrator_agent_endpoint(
    body: RegisterAgentRequest,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Controlled interface for registering or updating a specialized agent."""
    try:
        with connect() as db:
            agent = register_orchestrator_agent(
                agent_id=body.agent_id,
                name=body.name,
                role=body.role,
                capabilities=body.capabilities,
                permissions=body.permissions,
                version=body.version,
                description=body.description,
                execution_limits=body.execution_limits,
                actor=user.get("username", "operator"),
                db=db,
            )
            return {"message": f"Agent '{body.agent_id}' registered.", "agent": agent}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/agents/{agent_id}")
def get_orchestrator_agent_endpoint(
    agent_id: str,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Retrieves full details and permissions of a single specialized agent."""
    with connect() as db:
        agent = get_orchestrator_agent(agent_id, db=db)
        if not agent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Agent '{agent_id}' not found.")
        return agent


@router.put("/agents/{agent_id}/status")
def update_orchestrator_agent_endpoint(
    agent_id: str,
    body: UpdateAgentStatusRequest,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Enables/disables an agent or updates its health status."""
    with connect() as db:
        updated = update_orchestrator_agent_status(
            agent_id=agent_id,
            enabled=body.enabled,
            health_status=body.health_status,
            db=db
        )
        if not updated:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Agent '{agent_id}' not found.")
        return {
            "message": f"Agent '{agent_id}' status updated successfully.",
            "agent": updated
        }


# =============================================================================
# 2. INTELLIGENT TASK PLANNING & CREATION
# =============================================================================

@router.post("/tasks/plan")
def plan_orchestrator_task_endpoint(
    body: PlanTaskRequest,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """
    Decomposes a user goal into a structured multi-agent execution plan without
    executing it immediately. Allows previewing steps, dependencies, and sensitive actions.
    """
    with connect() as db:
        plan = generate_task_plan(body.objective, user=user, db=db)
        return plan


@router.post("/tasks", status_code=status.HTTP_201_CREATED)
def create_orchestrator_task_endpoint(
    body: CreateTaskRequest,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """
    Creates a new multi-agent task. If auto_execute is True, immediately starts execution
    resolving dependencies and pausing if Human Approval is required.
    """
    operator_name = user.get("username", "secops-operator")

    with connect() as db:
        plan = generate_task_plan(body.objective, user=user, db=db)
        task = create_orchestrator_task(
            user_objective=body.objective,
            plan_steps=plan["plan_steps"],
            created_by=operator_name,
            db=db
        )

        if body.auto_execute:
            task = execute_orchestrator_task(task["id"], user=user, db=db)

        return task


# =============================================================================
# 3. TASK LIFECYCLE MANAGEMENT ENDPOINTS
# =============================================================================

@router.get("/tasks")
def list_orchestrator_tasks_endpoint(
    status_filter: Optional[str] = Query(None, description="Optional filter by status"),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Lists recent orchestrator tasks with pagination and status filters."""
    with connect() as db:
        if status_filter:
            rows = db.execute(
                """SELECT id, user_objective, status, total_steps, current_step_index,
                          required_agents_json, created_by, created_at, updated_at, completed_at
                   FROM orchestrator_tasks
                   WHERE status = ?
                   ORDER BY id DESC
                   LIMIT ? OFFSET ?""",
                (status_filter.upper(), limit, offset)
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM orchestrator_tasks WHERE status = ?", (status_filter.upper(),)).fetchone()[0]
        else:
            rows = db.execute(
                """SELECT id, user_objective, status, total_steps, current_step_index,
                          required_agents_json, created_by, created_at, updated_at, completed_at
                   FROM orchestrator_tasks
                   ORDER BY id DESC
                   LIMIT ? OFFSET ?""",
                (limit, offset)
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM orchestrator_tasks").fetchone()[0]

        tasks = []
        for r in rows:
            td = dict(r)
            td["required_agents"] = json.loads(td.get("required_agents_json") or "[]")
            tasks.append(td)

        return tasks


@router.get("/tasks/{task_id}")
def get_orchestrator_task_endpoint(
    task_id: str,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Retrieves full details of a task, including step statuses and execution results."""
    with connect() as db:
        task = get_orchestrator_task(task_id, db=db)
        if not task:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Task '{task_id}' not found.")
        return task


@router.post("/tasks/{task_id}/execute")
def execute_orchestrator_task_endpoint(
    task_id: str,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Triggers or resumes execution of an existing task."""
    with connect() as db:
        task = execute_orchestrator_task(task_id, user=user, db=db)
        return {
            "message": f"Task '{task_id}' execution processed. Status: {task['status']}",
            "task": task
        }


@router.get("/tasks/{task_id}/results")
def get_orchestrator_task_results_endpoint(
    task_id: str,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Retrieves aggregated results, evidence sources, and per-step outputs for a task."""
    with connect() as db:
        task = get_orchestrator_task(task_id, db=db)
        if not task:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Task '{task_id}' not found.")
        return {
            "task_id": task_id,
            "status": task["status"],
            "lifecycle_state": task.get("lifecycle_state", task["status"]),
            "aggregated_result": task.get("aggregated_result", {}),
            "results": task.get("results", {}),
            "steps": task.get("steps", []),
        }


@router.post("/tasks/{task_id}/pause")
def pause_orchestrator_task_endpoint(
    task_id: str,
    body: Optional[CancelTaskRequest] = None,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Pauses an active or pending task so it can be resumed later."""
    with connect() as db:
        task = pause_orchestrator_task(
            task_id,
            reason=body.reason if body else "Paused by operator",
            db=db,
        )
        if not task:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Task '{task_id}' not found.")
        return {
            "message": f"Task '{task_id}' paused.",
            "task": task,
            "status": task["status"],
            "task_id": task_id,
        }


@router.post("/tasks/{task_id}/cancel")
def cancel_orchestrator_task_endpoint(
    task_id: str,
    body: Optional[CancelTaskRequest] = None,
    user: Dict[str, Any] = Depends(require_orchestrator_operator)
):
    """Cancels an active or paused task, skipping remaining steps."""
    with connect() as db:
        task = cancel_orchestrator_task(
            task_id,
            reason=body.reason if body else "Cancelled by operator",
            db=db
        )
        if not task:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Task '{task_id}' not found.")
        return {
            "message": f"Task '{task_id}' cancelled.",
            "task": task,
            "status": task["status"],
            "task_id": task_id
        }
