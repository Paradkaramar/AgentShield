"""backend/app/api/autonomous_routes.py
Stage 15 REST API Router for Advanced Personalization & Autonomous AI Agents:
- User Personalization Engine (GET/PUT/POST reset, master toggle, quiet hours, goals)
- Long-Running Autonomous Tasks (create, schedule, run, pause, resume, cancel, collaborate)
- Proactive Intelligence (opt-in rules, pause/resume, evaluate, alert feed & acknowledge)
- Autonomous Workflow Builder (templates, custom workflows, activation toggle, execution & run history)
- Unified Automation Dashboard Snapshot & Audit History
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..services.personalization_service import (
    get_personalization_profile,
    update_personalization_profile,
    reset_personalization_profile
)
from ..services.proactive_engine import (
    create_or_update_monitor_rule,
    toggle_monitor_rule,
    list_monitor_rules,
    evaluate_proactive_rules,
    list_proactive_alerts,
    acknowledge_proactive_alert
)
from ..services.autonomous_manager import (
    create_autonomous_task,
    get_autonomous_task,
    list_autonomous_tasks,
    execute_autonomous_task,
    pause_autonomous_task,
    resume_autonomous_task,
    cancel_autonomous_task,
    run_collaborative_security_report,
    WORKFLOW_TEMPLATES,
    create_autonomous_workflow,
    list_autonomous_workflows,
    toggle_autonomous_workflow,
    execute_autonomous_workflow,
    get_autonomous_dashboard_summary
)

router = APIRouter(prefix="/api/autonomous", tags=["Stage 15 Autonomous Agents & Personalization"])


def require_human_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """Blocks autonomous AI agent tokens from modifying preferences or self-approving/controlling tasks."""
    role = str(current_user.get("role", "operator")).lower()
    uname = str(current_user.get("username") or current_user.get("sub") or "")
    if role == "agent" or "agent" in uname.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Violation: AI agent tokens cannot access user control-plane automation endpoints."
        )
    return current_user


# ==========================================
# Pydantic Schemas
# ==========================================

class PersonalizationUpdateRequest(BaseModel):
    personalization_enabled: Optional[bool] = None
    preferred_language: Optional[str] = None
    response_style: Optional[str] = None
    preferred_ai_provider: Optional[str] = None
    preferred_model: Optional[str] = None
    enabled_agents: Optional[List[str]] = None
    notification_prefs: Optional[Dict[str, Any]] = None
    quiet_hours_start: Optional[str] = None
    quiet_hours_end: Optional[str] = None
    automation_prefs: Optional[Dict[str, Any]] = None
    user_goals: Optional[List[str]] = None


class AutonomousTaskCreateRequest(BaseModel):
    objective: str = Field(..., min_length=3)
    selected_agent_id: str = "agent-windows-laptop"
    plan_steps: Optional[List[Dict[str, Any]]] = None
    schedule_interval_minutes: int = 0
    user_consent: bool = False
    idempotency_key: Optional[str] = None


class TaskCancelRequest(BaseModel):
    reason: str = "Cancelled by user"


class CollaborateRequest(BaseModel):
    target_label: str = "Local Windows Laptop"


class MonitorRuleCreateRequest(BaseModel):
    category: str
    title: str
    frequency_minutes: int = 30
    target_config: Dict[str, Any] = Field(default_factory=dict)
    user_consent: bool = False


class ToggleStateRequest(BaseModel):
    enabled: Optional[bool] = None
    paused: Optional[bool] = None
    user_consent: Optional[bool] = None


class EvaluateProactiveRequest(BaseModel):
    check_time_hhmm: Optional[str] = None
    bypass_frequency_window: bool = False


class WorkflowCreateRequest(BaseModel):
    name: str
    steps: Optional[List[Dict[str, Any]]] = None
    template_key: Optional[str] = None
    trigger_type: str = "MANUAL"
    trigger_config: Dict[str, Any] = Field(default_factory=dict)
    condition: Dict[str, Any] = Field(default_factory=dict)
    user_consent: bool = False


# ==========================================
# 1. Dashboard & Personalization Endpoints
# ==========================================

@router.get("/dashboard")
def api_autonomous_dashboard(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return get_autonomous_dashboard_summary(user_id)


@router.get("/personalization")
def api_get_personalization(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return get_personalization_profile(user_id)


@router.put("/personalization")
def api_update_personalization(payload: PersonalizationUpdateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    updates = payload.model_dump(exclude_none=True)
    res = update_personalization_profile(user_id, updates)
    if res.get("status") == "BLOCKED":
        raise HTTPException(status_code=400, detail=res.get("message"))
    return res


@router.post("/personalization/reset")
def api_reset_personalization(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return reset_personalization_profile(user_id)


# ==========================================
# 2. Autonomous Tasks & Collaboration
# ==========================================

@router.get("/tasks")
def api_list_autonomous_tasks(
    status_filter: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_human_operator)
):
    user_id = current_user.get("username", "admin")
    tasks = list_autonomous_tasks(user_id, status_filter=status_filter)
    return {"count": len(tasks), "tasks": tasks}


@router.post("/tasks")
def api_create_autonomous_task(payload: AutonomousTaskCreateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    res = create_autonomous_task(
        user=current_user,
        objective=payload.objective,
        selected_agent_id=payload.selected_agent_id,
        plan_steps=payload.plan_steps,
        schedule_interval_minutes=payload.schedule_interval_minutes,
        user_consent=payload.user_consent,
        idempotency_key=payload.idempotency_key
    )
    if res.get("status") == "DENIED":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.post("/tasks/{task_id}/run")
def api_run_autonomous_task(task_id: str, current_user: Dict[str, Any] = Depends(require_human_operator)):
    res = execute_autonomous_task(task_id, current_user)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Task not found")
    if res.get("status") == "BLOCKED":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.post("/tasks/{task_id}/pause")
def api_pause_autonomous_task(task_id: str, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    res = pause_autonomous_task(task_id, user_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Task not found")
    return res


@router.post("/tasks/{task_id}/resume")
def api_resume_autonomous_task(task_id: str, current_user: Dict[str, Any] = Depends(require_human_operator)):
    res = resume_autonomous_task(task_id, current_user)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Task not found")
    return res


@router.post("/tasks/{task_id}/cancel")
def api_cancel_autonomous_task(task_id: str, payload: TaskCancelRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    res = cancel_autonomous_task(task_id, user_id, reason=payload.reason)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Task not found")
    return res


@router.post("/tasks/collaborate")
def api_collaborative_report(payload: CollaborateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    return run_collaborative_security_report(current_user, target_label=payload.target_label)


# ==========================================
# 3. Proactive Intelligence Rules & Alerts
# ==========================================

@router.get("/proactive/rules")
def api_list_proactive_rules(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    rules = list_monitor_rules(user_id)
    return {"count": len(rules), "rules": rules}


@router.post("/proactive/rules")
def api_create_proactive_rule(payload: MonitorRuleCreateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return create_or_update_monitor_rule(
        user_id=user_id,
        category=payload.category,
        title=payload.title,
        frequency_minutes=payload.frequency_minutes,
        target_config=payload.target_config,
        user_consent=payload.user_consent
    )


@router.post("/proactive/rules/{rule_id}/toggle")
def api_toggle_proactive_rule(rule_id: str, payload: ToggleStateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    res = toggle_monitor_rule(rule_id, user_id, paused=payload.paused, enabled=payload.enabled, user_consent=payload.user_consent)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Monitor rule not found")
    return res


@router.post("/proactive/evaluate")
def api_evaluate_proactive_rules(payload: EvaluateProactiveRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return evaluate_proactive_rules(user_id, check_time_hhmm=payload.check_time_hhmm, bypass_frequency_window=payload.bypass_frequency_window)


@router.get("/proactive/alerts")
def api_list_proactive_alerts(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    alerts = list_proactive_alerts(user_id)
    return {"count": len(alerts), "alerts": alerts}


@router.post("/proactive/alerts/{alert_id}/ack")
def api_ack_proactive_alert(alert_id: str, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    res = acknowledge_proactive_alert(alert_id, user_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Alert not found")
    return res


# ==========================================
# 4. Autonomous Workflows
# ==========================================

@router.get("/workflows/templates")
def api_workflow_templates(current_user: Dict[str, Any] = Depends(require_human_operator)):
    return {"templates": [{"template_key": k, **v} for k, v in WORKFLOW_TEMPLATES.items()]}


@router.get("/workflows")
def api_list_workflows(current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    wfs = list_autonomous_workflows(user_id)
    return {"count": len(wfs), "workflows": wfs}


@router.post("/workflows")
def api_create_workflow(payload: WorkflowCreateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    return create_autonomous_workflow(
        user_id=user_id,
        name=payload.name,
        steps=payload.steps,
        template_key=payload.template_key,
        trigger_type=payload.trigger_type,
        trigger_config=payload.trigger_config,
        condition=payload.condition,
        user_consent=payload.user_consent
    )


@router.post("/workflows/{workflow_id}/toggle")
def api_toggle_workflow(workflow_id: str, payload: ToggleStateRequest, current_user: Dict[str, Any] = Depends(require_human_operator)):
    user_id = current_user.get("username", "admin")
    res = toggle_autonomous_workflow(workflow_id, user_id, enabled=payload.enabled, paused=payload.paused, user_consent=payload.user_consent)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Workflow not found")
    return res


@router.post("/workflows/{workflow_id}/run")
def api_run_workflow(workflow_id: str, current_user: Dict[str, Any] = Depends(require_human_operator)):
    res = execute_autonomous_workflow(workflow_id, current_user)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Workflow not found")
    return res
