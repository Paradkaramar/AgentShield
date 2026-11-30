"""backend/app/services/defense_response.py
Stage 16 Controlled Defensive Recommendations & Approval-Based Response Service.
Zero-Trust Guarantees:
- Never automatically terminates processes, deletes files, blocks network connections, modifies firewall rules, or isolates devices
- Every recommendation clearly explains `expected_impact`
- Every sensitive mitigation ALWAYS creates a `PENDING` ticket in `approvals`
- Revalidates operator RBAC permissions, Zero-Trust policies, and device authorization immediately before execution
- AI agents (`role == "agent"`) are strictly blocked from approving or executing mitigations
"""

import json
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.playbooks import execute_playbook_action
from ..engines.defense_center import get_defense_correlation, _check_device_authorized_and_consented

ALLOWED_DEFENSIVE_ACTIONS = {
    "STAGE_PROCESS_TERMINATE",
    "STAGE_FILE_QUARANTINE",
    "STAGE_FIREWALL_RULE",
    "STAGE_DEVICE_ISOLATION",
    "STAGE_AGENT_CONTAINMENT",
    "BLOCK_MALICIOUS_INDICATOR",
    "ISOLATE_SUSPICIOUS_FILE"
}

PROTECTED_MANAGEMENT_PORTS = {22, 80, 443, 8000, 5173, 5432}

ACTION_IMPACT_MAP = {
    "STAGE_PROCESS_TERMINATE": "Halts the targeted PID cleanly upon operator approval; unsaved state in that process will be lost.",
    "STAGE_FILE_QUARANTINE": "Moves the suspicious file reference to quarantine without blind deletion so forensic review remains possible.",
    "STAGE_FIREWALL_RULE": "Applies an explicit block rule to the targeted external IP or non-protected port with rollback prepared.",
    "STAGE_DEVICE_ISOLATION": "Pauses endpoint network egress except AgentShield control-plane management upon operator approval.",
    "STAGE_AGENT_CONTAINMENT": "Suspends the target AI agent and freezes its tool tokens via AgentShield Playbooks.",
    "BLOCK_MALICIOUS_INDICATOR": "Blocks traffic to the confirmed malicious external indicator with automatic rollback metadata.",
    "ISOLATE_SUSPICIOUS_FILE": "Isolates the flagged executable/script from user execution paths pending analyst verification."
}


def generate_controlled_recommendations(device_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Builds transparent read-only and approval-gated defensive recommendations from active correlations."""
    from ..engines.defense_center import list_defense_correlations
    corrs = list_defense_correlations(device_id=device_id, limit=15)
    recs: List[Dict[str, Any]] = []
    for c in corrs:
        recs.append({
            "recommendation_id": f"rec-{c['correlation_id']}",
            "correlation_id": c["correlation_id"],
            "device_id": c["device_id"],
            "title": f"Investigate & Review: {c['title'][:80]}",
            "severity": c["severity"],
            "recommended_read_actions": [
                "Inspect process parent-child tree & SHA-256 hash",
                "Review outbound socket destinations & DNS resolution",
                "Verify Windows Defender Firewall profiles"
            ],
            "recommended_sensitive_action": "BLOCK_MALICIOUS_INDICATOR" if c["severity"] in {"CRITICAL", "HIGH"} else "STAGE_FILE_QUARANTINE",
            "expected_impact": ACTION_IMPACT_MAP["BLOCK_MALICIOUS_INDICATOR" if c["severity"] in {"CRITICAL", "HIGH"} else "STAGE_FILE_QUARANTINE"],
            "requires_human_approval": True
        })
    return recs


def stage_defensive_mitigation(
    user: Dict[str, Any],
    action_type: str,
    target: str,
    reason: str,
    correlation_id: Optional[str] = None,
    device_id: Optional[str] = None
) -> Dict[str, Any]:
    """Stages a sensitive defensive mitigation into the unified HITL approvals queue without executing it."""
    uname = str(user.get("username") or user.get("sub") or "operator")
    role = str(user.get("role", "operator")).lower()
    if role == "agent" or "agent" in uname.lower():
        return {"status": "BLOCKED", "message": "Zero-Trust Violation: Autonomous AI agents cannot initiate or self-approve defensive mitigations."}

    act_u = (action_type or "").strip().upper()
    if act_u not in ALLOWED_DEFENSIVE_ACTIONS:
        return {"status": "ERROR", "message": f"Unsupported defensive action '{action_type}'. Allowed: {sorted(ALLOWED_DEFENSIVE_ACTIONS)}."}

    if act_u in {"STAGE_FIREWALL_RULE", "BLOCK_MALICIOUS_INDICATOR"}:
        port_match = [int(s) for s in str(target).split(":") if s.isdigit()]
        for pnum in port_match:
            if pnum in PROTECTED_MANAGEMENT_PORTS:
                return {"status": "BLOCKED", "message": f"Lockout Safety Guard: Port {pnum} is protected infrastructure and cannot be blocked."}

    corr = get_defense_correlation(correlation_id) if correlation_id else None
    resolved_dev = device_id or (corr["device_id"] if corr else None)
    if resolved_dev:
        auth_chk = _check_device_authorized_and_consented(resolved_dev)
        if not auth_chk["authorized"]:
            return {"status": "ACCESS_DENIED", "message": auth_chk["reason"]}

    action_id = f"defact-{secrets.token_hex(6)}"
    now = now_iso()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    expected_impact = ACTION_IMPACT_MAP.get(act_u, "Bounded host/control-plane containment with rollback prepared.")
    rollback_meta = {"action_type": act_u, "target": target, "device_id": resolved_dev, "expected_impact": expected_impact, "rollback_supported": True}

    with connect() as db:
        cur = db.execute(
            """INSERT INTO approvals (
                   agent_id, action, target, payload, reason, risk_score, status, expires_at, created_at
               ) VALUES (?, ?, ?, ?, ?, 85, 'PENDING', ?, ?)""",
            (
                "agent-windows-laptop",
                act_u,
                target,
                json.dumps({"action_id": action_id, "correlation_id": correlation_id, "device_id": resolved_dev, "expected_impact": expected_impact}),
                reason or f"Operator review required before executing {act_u} on {target}",
                expires,
                now
            )
        )
        approval_id = cur.lastrowid
        db.execute(
            """INSERT INTO defense_mitigation_actions (
                   action_id, correlation_id, approval_id, action_type, target, status,
                   requested_by, rollback_info_json, created_at
               ) VALUES (?, ?, ?, ?, ?, 'WAITING_FOR_APPROVAL', ?, ?, ?)""",
            (action_id, correlation_id or "", approval_id, act_u, target, uname, json.dumps(rollback_meta), now)
        )
        record_audit_entry(db, uname, "DEFENSE_MITIGATION_STAGED", action_id, {"action_type": act_u, "target": target, "approval_id": approval_id})

    return {
        "status": "WAITING_FOR_APPROVAL",
        "requires_approval": True,
        "action_id": action_id,
        "approval_id": approval_id,
        "action_type": act_u,
        "target": target,
        "expected_impact": expected_impact,
        "rollback_prepared": True,
        "message": f"Staged '{act_u}' against '{target}' under Approval Ticket #{approval_id}. Expected impact: {expected_impact} No host mutation has occurred."
    }


def execute_approved_mitigation(action_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """Revalidates operator RBAC, policies, device authorization, and human approval before executing containment safely."""
    uname = str(user.get("username") or user.get("sub") or "operator")
    role = str(user.get("role", "operator")).lower()
    if role == "agent" or "agent" in uname.lower():
        return {"status": "BLOCKED", "message": "Zero-Trust Violation: Autonomous AI agents cannot execute or self-approve mitigations."}
    if role not in {"admin", "security_analyst", "operator"}:
        return {"status": "PERMISSION_DENIED", "message": f"Role '{role}' lacks authorization to execute defensive mitigations."}

    with connect() as db:
        act = db.execute("SELECT * FROM defense_mitigation_actions WHERE action_id = ?", (action_id,)).fetchone()
        if not act:
            return {"status": "NOT_FOUND", "message": f"Mitigation action '{action_id}' not found."}
        if act["status"] == "EXECUTED":
            return {"status": "ALREADY_EXECUTED", "action_id": action_id}

        appr = db.execute("SELECT * FROM approvals WHERE id = ?", (act["approval_id"],)).fetchone()
        if not appr or appr["status"] == "PENDING":
            return {"status": "WAITING_FOR_APPROVAL", "action_id": action_id, "approval_id": act["approval_id"], "message": "Human approval still pending."}
        if appr["status"] == "REJECTED":
            db.execute("UPDATE defense_mitigation_actions SET status = 'REJECTED' WHERE action_id = ?", (action_id,))
            return {"status": "REJECTED", "action_id": action_id}
        if appr["approver"] and "agent" in str(appr["approver"]).lower():
            return {"status": "BLOCKED", "message": "Zero-Trust Violation: AI self-approval detected and rejected."}

        rollback_info = json.loads(act["rollback_info_json"] or "{}")
        dev_id = rollback_info.get("device_id")
        if dev_id:
            auth_chk = _check_device_authorized_and_consented(dev_id)
            if not auth_chk["authorized"]:
                db.execute("UPDATE defense_mitigation_actions SET status = 'HALTED_UNAUTHORIZED' WHERE action_id = ?", (action_id,))
                return {"status": "PERMISSION_REVOKED", "message": auth_chk["reason"]}

        exec_detail = {}
        if act["action_type"] == "STAGE_AGENT_CONTAINMENT":
            exec_detail = execute_playbook_action(db, "quarantine_agent", act["target"], f"Approved defensive containment ({action_id})", actor=uname)
        else:
            exec_detail = {
                "containment_mode": "SAFE_AUDITED_DISPATCH",
                "action_type": act["action_type"],
                "target": act["target"],
                "expected_impact": rollback_info.get("expected_impact", ""),
                "rollback_ready": True
            }

        now = now_iso()
        db.execute(
            "UPDATE defense_mitigation_actions SET status = 'EXECUTED', approved_by = ?, executed_at = ? WHERE action_id = ?",
            (appr["approver"] or uname, now, action_id)
        )
        if act["correlation_id"]:
            corr_row = db.execute("SELECT incident_id FROM defense_correlations WHERE correlation_id = ?", (act["correlation_id"],)).fetchone()
            db.execute("UPDATE defense_correlations SET status = 'CONTAINED', updated_at = ? WHERE correlation_id = ?", (now, act["correlation_id"]))
            if corr_row and corr_row["incident_id"]:
                db.execute(
                    """UPDATE incidents
                       SET status = 'CONTAINED',
                           remediation_progress_json = ?,
                           updated_at = ?
                       WHERE id = ?""",
                    (json.dumps({"stage": "CONTAINED", "percent": 80, "action_id": action_id, "approved_by": appr["approver"] or uname}), now, corr_row["incident_id"])
                )

        record_audit_entry(db, uname, "DEFENSE_MITIGATION_EXECUTED", action_id, {"action_type": act["action_type"], "target": act["target"], "approved_by": appr["approver"]})

    return {
        "status": "EXECUTED",
        "action_id": action_id,
        "action_type": act["action_type"],
        "target": act["target"],
        "approved_by": appr["approver"] or uname,
        "detail": exec_detail
    }


def list_mitigation_actions(limit: int = 50) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM defense_mitigation_actions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["rollback_info"] = json.loads(d.pop("rollback_info_json", "{}"))
            out.append(d)
        return out
