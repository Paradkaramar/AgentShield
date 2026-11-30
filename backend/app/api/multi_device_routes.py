"""
AgentShield Multi-Device Management & Secure Remote Access REST API Routes
Provides endpoints for fleet inventory, automated posture evaluation, Zero Trust policy
enforcement, secure remote command dispatch, lifecycle controls, and cross-device correlations.
"""

import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, HTTPException, Depends, Query, status
from pydantic import BaseModel, Field

from ..db.database import connect, now_iso
from ..core.auth import get_current_user
from ..services.device_auth_service import (
    authenticate_device_secret,
    create_device_session,
    validate_device_session,
    revoke_device_sessions,
    generate_reenrollment_challenge,
    complete_reenrollment
)
from ..engines.device_posture_engine import (
    calculate_device_posture,
    evaluate_zero_trust_access,
    list_zero_trust_policies
)
from ..services.remote_command_gateway import (
    stage_remote_command,
    execute_approved_remote_command,
    list_remote_commands,
    WHITELISTED_REMOTE_COMMANDS
)
from ..engines.cross_device_correlation_engine import (
    correlate_cross_device_threats,
    list_cross_device_correlations
)

router = APIRouter(prefix="/api/devices", tags=["Multi-Device Management"])


# ============================================================================
# Request / Response Schemas
# ============================================================================

class ZeroTrustAccessRequest(BaseModel):
    resource_name: str
    client_ip: Optional[str] = None


class RemoteCommandStageRequest(BaseModel):
    device_id: str
    command_type: str
    parameters: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ReenrollChallengeRequest(BaseModel):
    requested_by: Optional[str] = "admin"


class ReenrollCompleteRequest(BaseModel):
    reenroll_token: str
    updated_meta: Optional[Dict[str, Any]] = Field(default_factory=dict)


class ZeroTrustPolicyCreate(BaseModel):
    policy_name: str
    resource_name: str
    min_posture_score: int = 75
    allowed_groups: List[str] = Field(default_factory=lambda: ["*"])
    allowed_cidrs: List[str] = Field(default_factory=lambda: ["*"])
    require_mfa: bool = False
    require_operator_approval: bool = False
    enabled: bool = True


# ============================================================================
# 1. Fleet Inventory & Fleet Health Summary
# ============================================================================

@router.get("/fleet")
def get_fleet_inventory(
    group: Optional[str] = None,
    compliance_status: Optional[str] = None,
    is_revoked: Optional[bool] = None,
    search: Optional[str] = None
):
    """
    Retrieve fleet inventory with computed online status, posture badges, and fleet statistics.
    """
    now_dt = datetime.now(timezone.utc)
    with connect() as db:
        sql = """SELECT id, device_name, hostname, os_type, os_release, os_version,
                        agent_version, enrolled_at, last_heartbeat, monitoring_status,
                        is_revoked, revocation_reason, ip_address, mac_address,
                        cpu_cores, total_memory_mb, device_group, tags_json,
                        posture_score, compliance_status
                 FROM enrolled_devices"""
        params = []
        clauses = []

        if group:
            clauses.append("device_group = ?")
            params.append(group)
        if compliance_status:
            clauses.append("compliance_status = ?")
            params.append(compliance_status)
        if is_revoked is not None:
            clauses.append("is_revoked = ?")
            params.append(1 if is_revoked else 0)
        if search:
            clauses.append("(device_name LIKE ? OR hostname LIKE ? OR ip_address LIKE ?)")
            term = f"%{search}%"
            params.extend([term, term, term])

        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY enrolled_at DESC"

        rows = db.execute(sql, tuple(params)).fetchall()
        devices = []
        total_posture = 0
        online_count = 0
        non_compliant_count = 0

        for r in rows:
            d = dict(r)
            d["tags"] = json.loads(d.get("tags_json") or "[]")

            # Calculate online status (< 3 minutes heartbeat and not revoked)
            is_online = False
            if d.get("last_heartbeat"):
                try:
                    hb_dt = datetime.fromisoformat(d["last_heartbeat"])
                    if (now_dt - hb_dt).total_seconds() < 180 and not d["is_revoked"]:
                        is_online = True
                except Exception:
                    pass

            d["is_online"] = is_online
            if is_online:
                online_count += 1

            p_score = d.get("posture_score", 100)
            total_posture += p_score

            if d.get("compliance_status") == "NON_COMPLIANT":
                non_compliant_count += 1

            devices.append(d)

        count = len(devices)
        avg_posture = round(total_posture / count, 1) if count > 0 else 100.0

        return {
            "fleet_metrics": {
                "total_devices": count,
                "online_devices": online_count,
                "average_posture_score": avg_posture,
                "non_compliant_devices": non_compliant_count
            },
            "devices": devices
        }


# ============================================================================
# 2. Device Posture & Zero Trust Evaluation
# ============================================================================

@router.get("/{device_id}/posture")
def get_device_posture(device_id: str):
    """
    Get detailed security posture breakdown (0-100) and evaluation factors for an endpoint.
    """
    try:
        return calculate_device_posture(device_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/{device_id}/evaluate-access")
def evaluate_device_access(device_id: str, req: ZeroTrustAccessRequest):
    """
    Evaluate Zero Trust resource access for a device against active policies.
    """
    res = evaluate_zero_trust_access(device_id, req.resource_name, req.client_ip)
    return res


@router.get("/zero-trust-policies")
def get_zero_trust_policies():
    """List all configured Zero Trust device policies."""
    return list_zero_trust_policies()


@router.post("/zero-trust-policies")
def create_zero_trust_policy(req: ZeroTrustPolicyCreate):
    """Create or update a Zero Trust device policy."""
    now = now_iso()
    with connect() as db:
        db.execute(
            """INSERT INTO zero_trust_device_policies (
                policy_name, resource_name, min_posture_score, allowed_groups_json,
                allowed_cidrs_json, require_mfa, require_operator_approval, enabled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                req.policy_name, req.resource_name, req.min_posture_score,
                json.dumps(req.allowed_groups), json.dumps(req.allowed_cidrs),
                1 if req.require_mfa else 0, 1 if req.require_operator_approval else 0,
                1 if req.enabled else 0, now
            )
        )
    return {"status": "CREATED", "policy_name": req.policy_name, "resource_name": req.resource_name}


# ============================================================================
# 3. Secure Remote Commands & Whitelisted Tasks
# ============================================================================

@router.get("/remote-commands/whitelist")
def get_remote_command_whitelist():
    """List authorized whitelisted remote diagnostic commands."""
    return WHITELISTED_REMOTE_COMMANDS


@router.post("/remote-commands/stage")
def stage_remote_task(req: RemoteCommandStageRequest):
    """
    Stage an authorized remote diagnostic or remediation task.
    Sensitive commands automatically create an approval ticket in the operator queue.
    """
    try:
        return stage_remote_command(req.device_id, req.command_type, req.parameters, requested_by="operator")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


@router.get("/remote-commands")
def list_device_remote_commands(device_id: Optional[str] = None, limit: int = 50):
    """List recent remote commands and dispatch statuses."""
    return list_remote_commands(device_id=device_id, limit=limit)


@router.post("/remote-commands/{command_id}/execute")
def execute_approved_task(command_id: str):
    """
    Execute a previously staged remote command once human approval has been granted.
    """
    try:
        return execute_approved_remote_command(command_id, approver="operator")
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


# ============================================================================
# 4. Device Lifecycle & Re-enrollment
# ============================================================================

@router.post("/{device_id}/re-enroll/challenge")
def request_reenrollment_challenge(device_id: str, req: ReenrollChallengeRequest):
    """
    Issue a cryptographic re-enrollment authorization challenge token.
    """
    try:
        return generate_reenrollment_challenge(device_id, requested_by=req.requested_by or "admin")
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.post("/{device_id}/re-enroll/complete")
def finalize_reenrollment(device_id: str, req: ReenrollCompleteRequest):
    """
    Complete re-enrollment, rotate device credentials, and restore active monitoring.
    """
    try:
        return complete_reenrollment(device_id, req.reenroll_token, req.updated_meta)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ============================================================================
# 5. Cross-Device Threat Correlations
# ============================================================================

@router.get("/cross-correlations")
def get_cross_device_correlations(status: Optional[str] = None, limit: int = 50):
    """
    List cross-device threat campaigns and correlations across the fleet.
    """
    return list_cross_device_correlations(status=status, limit=limit)


@router.post("/cross-correlations/run")
def trigger_cross_device_correlation():
    """
    Execute fleet-wide cross-device threat correlation run.
    """
    corrs = correlate_cross_device_threats()
    return {
        "status": "COMPLETED",
        "correlations_detected": len(corrs),
        "correlations": corrs
    }
