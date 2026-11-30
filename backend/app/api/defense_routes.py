"""backend/app/api/defense_routes.py
Stage 16 Advanced AI Defense Center REST API Router:
- Unified Security Overview & Real Telemetry Monitoring (`GET /overview`, `POST /scan`)
- Threat Correlations & Forensic Evidence (`GET /correlations`, `GET /correlations/{id}`)
- Controlled Defense Recommendations & HITL Approval Execution (`GET /recommendations`, `GET /mitigations`, `POST /mitigations/stage`, `POST /mitigations/{id}/execute`)
Zero-Trust Enforcement: AI agents (`role == "agent"`) are strictly rejected (`403`).
"""

from typing import Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, status
from pydantic import BaseModel, Field

from ..core.auth import get_current_user
from ..db.database import connect
from ..engines.defense_center import (
    collect_unified_security_telemetry,
    run_defense_center_scan,
    list_defense_correlations,
    get_defense_correlation,
)
from ..services.defense_response import (
    generate_controlled_recommendations,
    stage_defensive_mitigation,
    execute_approved_mitigation,
    list_mitigation_actions,
)

router = APIRouter(prefix="/api/defense", tags=["Stage 16 Advanced AI Defense Center"])


def require_defense_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    role = str(current_user.get("role", "operator")).lower()
    uname = str(current_user.get("username") or current_user.get("sub") or "")
    if role == "agent" or "agent" in uname.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Violation: Autonomous AI agents cannot access Defense Center response APIs."
        )
    return current_user


class DefenseScanRequest(BaseModel):
    device_id: Optional[str] = None


class StageMitigationRequest(BaseModel):
    action_type: str = Field(..., description="STAGE_PROCESS_TERMINATE, STAGE_FILE_QUARANTINE, STAGE_FIREWALL_RULE, STAGE_DEVICE_ISOLATION, STAGE_AGENT_CONTAINMENT, BLOCK_MALICIOUS_INDICATOR, ISOLATE_SUSPICIOUS_FILE")
    target: str = Field(..., min_length=1)
    reason: str = Field(default="Operator triage defensive staging")
    correlation_id: Optional[str] = None
    device_id: Optional[str] = None


@router.get("/overview")
def api_defense_overview(
    device_id: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    telemetry = collect_unified_security_telemetry(device_id)
    resolved_dev = telemetry.get("device_id") if telemetry.get("status") == "OK" else device_id
    correlations = list_defense_correlations(device_id=resolved_dev, limit=25)
    mitigations = list_mitigation_actions(limit=25)
    recommendations = generate_controlled_recommendations(device_id=resolved_dev)

    with connect() as db:
        snapshots = [dict(r) for r in db.execute("SELECT snapshot_id, device_id, risk_score, posture_level, summary_json, created_at FROM defense_telemetry_snapshots ORDER BY id DESC LIMIT 10").fetchall()]
        open_incidents = db.execute("SELECT COUNT(*) FROM incidents WHERE status IN ('OPEN', 'INVESTIGATING')").fetchone()[0]
        critical_incidents = db.execute("SELECT COUNT(*) FROM incidents WHERE severity = 'CRITICAL' AND status IN ('OPEN', 'INVESTIGATING')").fetchone()[0]
        pending_approvals = db.execute("SELECT COUNT(*) FROM approvals WHERE status = 'PENDING'").fetchone()[0]
        monitored_endpoints = [dict(r) for r in db.execute("SELECT id, device_name, hostname, os_type, monitoring_status, last_heartbeat FROM enrolled_devices WHERE is_revoked = 0").fetchall()]
        recent_events = [dict(r) for r in db.execute("SELECT id, actor, action, resource, timestamp FROM audit_log ORDER BY id DESC LIMIT 15").fetchall()]

    latest_score = snapshots[0]["risk_score"] if snapshots else (correlations[0]["risk_score"] if correlations else 5)
    posture = snapshots[0]["posture_level"] if snapshots else ("HIGH" if latest_score >= 55 else "LOW")

    return {
        "telemetry_status": telemetry.get("status"),
        "device_id": resolved_dev,
        "host_risk_score": latest_score,
        "posture_level": posture,
        "is_ai_risk_estimate": True,
        "process_count": len(telemetry.get("processes", [])),
        "connection_count": len(telemetry.get("connections", [])),
        "listening_port_count": len(telemetry.get("listening_ports", [])),
        "firewall": telemetry.get("firewall"),
        "file_scans_count": len(telemetry.get("file_scans", [])),
        "auth_events_count": len(telemetry.get("auth_events", [])),
        "open_incidents_count": open_incidents,
        "critical_incidents_count": critical_incidents,
        "pending_approvals_count": pending_approvals,
        "monitored_endpoints": monitored_endpoints,
        "recent_events": recent_events,
        "correlations": correlations,
        "recommendations": recommendations,
        "mitigations": mitigations,
        "recent_snapshots": snapshots
    }


@router.post("/scan")
def api_run_defense_scan(
    payload: DefenseScanRequest,
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    uname = str(current_user.get("username") or "secops-operator")
    res = run_defense_center_scan(device_id=payload.device_id, user_id=uname)
    if res.get("status") == "UNAUTHORIZED_DEVICE":
        raise HTTPException(status_code=403, detail=res.get("message"))
    if res.get("status") == "NO_AUTHORIZED_DEVICE":
        raise HTTPException(status_code=404, detail=res.get("message"))
    return res


@router.get("/correlations")
def api_list_correlations(
    device_id: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    corrs = list_defense_correlations(device_id=device_id)
    return {"count": len(corrs), "correlations": corrs}


@router.get("/correlations/{correlation_id}")
def api_get_correlation(
    correlation_id: str,
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    corr = get_defense_correlation(correlation_id)
    if not corr:
        raise HTTPException(status_code=404, detail="Correlation case not found")
    return corr


@router.get("/recommendations")
def api_get_recommendations(
    device_id: Optional[str] = Query(default=None),
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    recs = generate_controlled_recommendations(device_id=device_id)
    return {"count": len(recs), "recommendations": recs}


@router.get("/mitigations")
def api_list_mitigations(current_user: Dict[str, Any] = Depends(require_defense_operator)):
    items = list_mitigation_actions()
    return {"count": len(items), "mitigations": items}


@router.post("/mitigations/stage")
def api_stage_mitigation(
    payload: StageMitigationRequest,
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    res = stage_defensive_mitigation(
        user=current_user,
        action_type=payload.action_type,
        target=payload.target,
        reason=payload.reason,
        correlation_id=payload.correlation_id,
        device_id=payload.device_id
    )
    if res.get("status") in {"BLOCKED", "ACCESS_DENIED"}:
        raise HTTPException(status_code=403, detail=res.get("message"))
    if res.get("status") == "ERROR":
        raise HTTPException(status_code=400, detail=res.get("message"))
    return res


@router.post("/mitigations/{action_id}/execute")
def api_execute_mitigation(
    action_id: str,
    current_user: Dict[str, Any] = Depends(require_defense_operator)
):
    res = execute_approved_mitigation(action_id, current_user)
    if res.get("status") == "NOT_FOUND":
        raise HTTPException(status_code=404, detail=res.get("message"))
    if res.get("status") in {"BLOCKED", "PERMISSION_DENIED", "PERMISSION_REVOKED"}:
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res
