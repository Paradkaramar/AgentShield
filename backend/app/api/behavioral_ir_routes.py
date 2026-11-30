"""backend/app/api/behavioral_ir_routes.py
Stage 17 Behavioral Threat Detection & Automated Incident Response REST API Router (`/api/ir/*`).
Operator RBAC enforced; AI agent tokens (`role == "agent"`) strictly rejected with HTTP 403.
"""

from typing import Dict, Any, List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..engines.behavioral_threat_engine import (
    build_or_update_baseline,
    get_device_baseline,
    reset_device_baseline,
    detect_behavioral_anomalies,
    list_behavioral_anomalies,
    dismiss_behavioral_anomaly,
)
from ..engines.attack_chain_engine import (
    correlate_attack_chains,
    list_attack_chains,
    get_attack_chain,
    get_incident_investigation_bundle,
)
from ..services.ir_playbook_service import (
    list_ir_playbooks,
    create_ir_playbook,
    update_ir_playbook,
    trigger_ir_playbook,
    finalize_playbook_execution,
    list_playbook_executions,
)

router = APIRouter(prefix="/api/ir", tags=["Stage 17 Behavioral Threat Detection & Automated IR"])


def require_ir_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    role = str(current_user.get("role", "operator")).lower()
    uname = str(current_user.get("username") or current_user.get("sub") or "")
    if role == "agent" or "agent" in uname.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Violation: Autonomous AI agents cannot access Behavioral IR control endpoints."
        )
    return current_user


class DeviceActionRequest(BaseModel):
    device_id: Optional[str] = None


class PlaybookCreateRequest(BaseModel):
    name: str = Field(..., min_length=3)
    trigger_event: str = Field(..., min_length=2)
    condition: Dict[str, Any] = Field(default_factory=dict)
    actions: List[str] = Field(..., min_length=1)
    enabled: bool = True


class PlaybookUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    condition: Optional[Dict[str, Any]] = None
    actions: Optional[List[str]] = None


class PlaybookTriggerRequest(BaseModel):
    device_id: Optional[str] = None
    incident_id: Optional[int] = None
    chain_id: Optional[str] = None
    target_indicator: Optional[str] = None


class AnomalyDismissRequest(BaseModel):
    notes: str = Field(default="Verified benign by operator")
    add_to_baseline: bool = False


@router.get("/dashboard")
def api_ir_dashboard(
    device_id: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_ir_operator)
):
    anomalies = list_behavioral_anomalies(device_id=device_id, limit=40)
    chains = list_attack_chains(device_id=device_id, limit=25)
    playbooks = list_ir_playbooks()
    executions = list_playbook_executions(limit=25)
    baseline = get_device_baseline(device_id) if device_id else None
    return {
        "anomalies": anomalies,
        "attack_chains": chains,
        "playbooks": playbooks,
        "playbook_executions": executions,
        "baseline": baseline
    }


@router.post("/baselines/build")
def api_build_baseline(payload: DeviceActionRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    uname = str(current_user.get("username") or "secops-operator")
    res = build_or_update_baseline(device_id=payload.device_id, user_id=uname)
    if res.get("status") == "UNAUTHORIZED_DEVICE":
        raise HTTPException(status_code=403, detail=res.get("message"))
    if res.get("status") == "NO_AUTHORIZED_DEVICE":
        raise HTTPException(status_code=404, detail=res.get("message"))
    return res


@router.get("/baselines/{device_id}")
def api_get_baseline(device_id: str, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    b = get_device_baseline(device_id)
    if not b:
        raise HTTPException(status_code=404, detail="Behavioral baseline not initialized for device")
    return b


@router.delete("/baselines/{device_id}")
def api_reset_baseline(device_id: str, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    return reset_device_baseline(device_id, user_id=str(current_user.get("username") or "operator"))


@router.post("/detect")
def api_detect_anomalies(payload: DeviceActionRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = detect_behavioral_anomalies(device_id=payload.device_id, user_id=str(current_user.get("username") or "operator"))
    if res.get("status") == "UNAUTHORIZED_DEVICE":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.get("/anomalies")
def api_list_anomalies(
    device_id: Optional[str] = Query(default=None),
    include_dismissed: bool = Query(default=False),
    current_user: Dict[str, Any] = Depends(require_ir_operator)
):
    items = list_behavioral_anomalies(device_id=device_id, include_dismissed=include_dismissed)
    return {"count": len(items), "anomalies": items}


@router.post("/anomalies/{anomaly_id}/dismiss")
def api_dismiss_anomaly(
    anomaly_id: str,
    payload: AnomalyDismissRequest,
    current_user: Dict[str, Any] = Depends(require_ir_operator)
):
    res = dismiss_behavioral_anomaly(
        anomaly_id=anomaly_id,
        notes=payload.notes,
        add_to_baseline=payload.add_to_baseline,
        user_id=str(current_user.get("username") or "operator")
    )
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Behavioral anomaly not found")
    return res


@router.post("/attack-chains/correlate")
def api_correlate_chains(payload: DeviceActionRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = correlate_attack_chains(device_id=payload.device_id, user_id=str(current_user.get("username") or "operator"))
    if res.get("status") == "UNAUTHORIZED_DEVICE":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.get("/attack-chains")
def api_list_chains(
    device_id: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_ir_operator)
):
    items = list_attack_chains(device_id=device_id)
    return {"count": len(items), "attack_chains": items}


@router.get("/attack-chains/{chain_id}")
def api_get_chain(chain_id: str, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    ch = get_attack_chain(chain_id)
    if not ch:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    return ch


@router.get("/incidents/{incident_id}/investigation")
def api_incident_investigation(incident_id: int, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = get_incident_investigation_bundle(incident_id)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Incident not found")
    return res


@router.get("/playbooks")
def api_list_playbooks(current_user: Dict[str, Any] = Depends(require_ir_operator)):
    items = list_ir_playbooks()
    return {"count": len(items), "playbooks": items}


@router.post("/playbooks")
def api_create_playbook(payload: PlaybookCreateRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = create_ir_playbook(payload.name, payload.trigger_event, payload.condition, payload.actions, payload.enabled, actor=str(current_user.get("username") or "operator"))
    if res.get("status") == "ERROR":
        raise HTTPException(status_code=400, detail=res.get("message"))
    return res


@router.patch("/playbooks/{playbook_id}")
def api_update_playbook(playbook_id: int, payload: PlaybookUpdateRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = update_ir_playbook(playbook_id, enabled=payload.enabled, condition=payload.condition, actions=payload.actions, actor=str(current_user.get("username") or "operator"))
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Playbook not found")
    return res


@router.post("/playbooks/{playbook_id}/trigger")
def api_trigger_playbook(playbook_id: int, payload: PlaybookTriggerRequest, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = trigger_ir_playbook(
        playbook_id=playbook_id,
        user=current_user,
        device_id=payload.device_id,
        incident_id=payload.incident_id,
        chain_id=payload.chain_id,
        target_indicator=payload.target_indicator
    )
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Playbook not found")
    if res.get("status") == "BLOCKED":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.get("/executions")
def api_list_executions(limit: int = Query(default=30, ge=1, le=200), current_user: Dict[str, Any] = Depends(require_ir_operator)):
    items = list_playbook_executions(limit=limit)
    return {"count": len(items), "executions": items}


@router.post("/executions/{execution_id}/execute-approved")
def api_finalize_execution(execution_id: str, current_user: Dict[str, Any] = Depends(require_ir_operator)):
    res = finalize_playbook_execution(execution_id, current_user)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Playbook execution record not found")
    if res.get("status") == "BLOCKED":
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res
