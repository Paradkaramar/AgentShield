"""backend/app/services/ir_playbook_service.py
Stage 17 Configurable Response Playbooks & Approval-Gated Incident Response Engine.
Zero-Trust Enforcement:
- Reads and extends existing `playbooks` table cleanly without duplicating playbook systems.
- Safe non-destructive steps (`collect_evidence_snapshot`, `notify_secops`, `link_incident_timeline`, `degrade_trust_score`) execute directly.
- ALL sensitive actions (`terminate_process`, `quarantine_file`, `delete_file`, `block_connection`, `block_malicious_indicator`,
  `modify_firewall`, `isolate_device`, `suspend_agent`, `quarantine_agent`) NEVER auto-execute; they delegate to
  `stage_defensive_mitigation()` inside `approvals` and require explicit human approval + permission revalidation before execution.
"""

import json
import hashlib
import secrets
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .defense_response import stage_defensive_mitigation, execute_approved_mitigation

SAFE_PLAYBOOK_ACTIONS = {
    "collect_evidence_snapshot",
    "notify_secops",
    "link_incident_timeline",
    "degrade_trust_score"
}

SENSITIVE_ACTION_MAPPING = {
    "terminate_process": "STAGE_PROCESS_TERMINATE",
    "quarantine_file": "STAGE_FILE_QUARANTINE",
    "delete_file": "STAGE_FILE_QUARANTINE",
    "block_connection": "BLOCK_MALICIOUS_INDICATOR",
    "block_malicious_indicator": "BLOCK_MALICIOUS_INDICATOR",
    "modify_firewall": "STAGE_FIREWALL_RULE",
    "isolate_device": "STAGE_DEVICE_ISOLATION",
    "suspend_agent": "STAGE_AGENT_CONTAINMENT",
    "quarantine_agent": "STAGE_AGENT_CONTAINMENT"
}


def list_ir_playbooks() -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM playbooks ORDER BY id ASC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["condition"] = json.loads(d.pop("condition_json", "{}"))
            d["actions"] = json.loads(d.pop("actions_json", "[]"))
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out


def create_ir_playbook(name: str, trigger_event: str, condition: Dict[str, Any], actions: List[str], enabled: bool = True, actor: str = "secops-operator") -> Dict[str, Any]:
    if not actions:
        return {"status": "ERROR", "message": "Playbook must contain at least one action."}
    with connect() as db:
        cur = db.execute(
            "INSERT INTO playbooks (name, trigger_event, condition_json, actions_json, enabled) VALUES (?, ?, ?, ?, ?)",
            (name.strip(), trigger_event.strip().upper(), json.dumps(condition or {}), json.dumps(actions), 1 if enabled else 0)
        )
        pb_id = cur.lastrowid
        record_audit_entry(db, actor, "IR_PLAYBOOK_CREATED", f"playbook:{pb_id}", {"name": name, "actions": actions})
    return {"status": "CREATED", "id": pb_id, "name": name, "enabled": enabled}


def update_ir_playbook(playbook_id: int, enabled: Optional[bool] = None, condition: Optional[Dict[str, Any]] = None, actions: Optional[List[str]] = None, actor: str = "secops-operator") -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        new_en = int(enabled) if enabled is not None else row["enabled"]
        new_cond = json.dumps(condition) if condition is not None else row["condition_json"]
        new_acts = json.dumps(actions) if actions is not None else row["actions_json"]
        db.execute("UPDATE playbooks SET enabled = ?, condition_json = ?, actions_json = ? WHERE id = ?", (new_en, new_cond, new_acts, playbook_id))
        record_audit_entry(db, actor, "IR_PLAYBOOK_UPDATED", f"playbook:{playbook_id}", {"enabled": bool(new_en)})
    return {"status": "UPDATED", "id": playbook_id, "enabled": bool(new_en)}


def evaluate_playbook_conditions(condition: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluates structured playbook condition_json predicates against live threat/chain telemetry."""
    if not condition:
        return {"matched": True, "reasons": []}

    reasons: List[str] = []
    min_conf = condition.get("min_confidence")
    if min_conf is not None and float(context.get("confidence", 0.0)) < float(min_conf):
        reasons.append(f"confidence {context.get('confidence', 0.0)} < min_confidence {min_conf}")

    min_score = condition.get("min_anomaly_score")
    if min_score is not None and int(context.get("anomaly_score", 0)) < int(min_score):
        reasons.append(f"anomaly_score {context.get('anomaly_score', 0)} < min_anomaly_score {min_score}")

    if condition.get("firewall_disabled") is True and not bool(context.get("firewall_disabled", False)):
        reasons.append("firewall_disabled condition not met (host firewall currently enabled)")

    req_tactics = condition.get("mitre_tactics")
    if isinstance(req_tactics, list) and req_tactics:
        obs_tactics = {str(t).upper() for t in (context.get("mitre_tactics") or [])}
        if not any(str(rt).upper() in obs_tactics for rt in req_tactics):
            reasons.append(f"none of required mitre_tactics {req_tactics} present in {list(obs_tactics)}")

    return {"matched": len(reasons) == 0, "reasons": reasons}


def trigger_ir_playbook(
    playbook_id: int,
    user: Dict[str, Any],
    device_id: Optional[str] = None,
    incident_id: Optional[int] = None,
    chain_id: Optional[str] = None,
    target_indicator: Optional[str] = None,
    condition_context: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Evaluates conditions (if context/chain provided), persists safe steps cleanly, and stages sensitive steps behind human approval."""
    uname = str(user.get("username") or user.get("sub") or "operator")
    role = str(user.get("role", "operator")).lower()
    if role == "agent" or "agent" in uname.lower():
        return {"status": "BLOCKED", "message": "Zero-Trust Violation: AI agents cannot self-trigger or approve IR playbooks."}

    with connect() as db:
        row = db.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        if not row["enabled"]:
            return {"status": "DISABLED", "message": f"Playbook '{row['name']}' is currently disabled."}
        condition = json.loads(row["condition_json"] or "{}")
        actions = json.loads(row["actions_json"] or "[]")
        pb_name = row["name"]
        trig = row["trigger_event"]

        eval_ctx = dict(condition_context) if condition_context else None
        if eval_ctx is None and (chain_id or incident_id):
            ch_row = (
                db.execute("SELECT * FROM attack_chains WHERE chain_id = ?", (chain_id,)).fetchone()
                if chain_id else
                db.execute("SELECT * FROM attack_chains WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (incident_id,)).fetchone()
            )
            fw_row = db.execute("SELECT is_enabled FROM device_firewall_status WHERE device_id = ?", (device_id,)).fetchone() if device_id else None
            anom_row = db.execute("SELECT MAX(anomaly_score) as mx FROM behavioral_anomalies WHERE device_id = ?", (device_id,)).fetchone() if device_id else None
            if ch_row or fw_row or anom_row:
                stages = json.loads(ch_row["stages_json"] or "[]") if ch_row else []
                eval_ctx = {
                    "confidence": float(ch_row["overall_confidence"]) if ch_row else 0.0,
                    "anomaly_score": int(anom_row["mx"] or 0) if anom_row else 0,
                    "firewall_disabled": bool(fw_row and int(fw_row["is_enabled"]) == 0),
                    "mitre_tactics": stages,
                }

        if eval_ctx is not None and condition:
            cond_res = evaluate_playbook_conditions(condition, eval_ctx)
            if not cond_res["matched"]:
                record_audit_entry(db, uname, "IR_PLAYBOOK_CONDITION_SKIPPED", f"playbook:{playbook_id}", {"reasons": cond_res["reasons"]})
                return {
                    "status": "CONDITIONS_NOT_MET",
                    "playbook_id": playbook_id,
                    "playbook_name": pb_name,
                    "reasons": cond_res["reasons"],
                }

    safe_logs: List[Dict[str, Any]] = []
    staged_actions: List[Dict[str, Any]] = []
    now = now_iso()

    for act in actions:
        act_l = str(act).strip().lower()
        if act_l in SAFE_PLAYBOOK_ACTIONS:
            detail = f"Executed safe IR action '{act_l}'"
            with connect() as db:
                if act_l == "collect_evidence_snapshot":
                    snap_payload = {"playbook_id": playbook_id, "device_id": device_id, "chain_id": chain_id, "timestamp": now}
                    sha = hashlib.sha256(json.dumps(snap_payload, sort_keys=True).encode("utf-8")).hexdigest()
                    cur_f = db.execute(
                        """INSERT INTO forensic_reports (incident_id, agent_id, report_title, reconstructed_timeline_json, reverse_engineering_json, sha256_hash, generated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (incident_id, device_id or "host-endpoint", f"Playbook Evidence Snapshot: {pb_name}", json.dumps([snap_payload]), "{}", sha, now)
                    )
                    detail = f"Saved signed evidence snapshot #{cur_f.lastrowid} (SHA-256: {sha[:12]}...)"
                elif act_l == "link_incident_timeline" and incident_id:
                    inc_r = db.execute("SELECT analyst_notes_json FROM incidents WHERE id = ?", (incident_id,)).fetchone()
                    if inc_r:
                        notes = json.loads(inc_r["analyst_notes_json"] or "[]")
                        notes.append({"author": uname, "note": f"[Playbook: {pb_name}] Linked behavioral timeline & chain '{chain_id or 'auto'}'.", "timestamp": now})
                        db.execute("UPDATE incidents SET analyst_notes_json = ?, updated_at = ? WHERE id = ?", (json.dumps(notes), now, incident_id))
                        detail = f"Linked timeline annotation onto Incident #{incident_id}"
                elif act_l == "notify_secops" and device_id:
                    db.execute(
                        """INSERT INTO device_security_alerts (device_id, severity, category, title, description, evidence_json, classification, status, created_at)
                           VALUES (?, 'MEDIUM', 'behavioral_ir', ?, ?, ?, 'ai_assessment', 'OPEN', ?)""",
                        (device_id, f"SecOps Alert: {pb_name}", f"Triggered by playbook '{pb_name}' on device {device_id}.", json.dumps({"chain_id": chain_id, "incident_id": incident_id}), now)
                    )
                    detail = f"Raised SecOps notification alert for device {device_id}"
                elif act_l == "degrade_trust_score":
                    inc_agent = None
                    if incident_id:
                        ir = db.execute("SELECT agent_id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
                        if ir:
                            inc_agent = ir["agent_id"]
                    if inc_agent:
                        db.execute("UPDATE agents SET trust_score = MAX(0, trust_score - 10) WHERE id = ?", (inc_agent,))
                        detail = f"Degraded trust_score by 10 for agent '{inc_agent}'"
            safe_logs.append({"action": act_l, "status": "COMPLETED", "detail": detail, "timestamp": now})
        elif act_l in SENSITIVE_ACTION_MAPPING:
            mapped_type = SENSITIVE_ACTION_MAPPING[act_l]
            tgt = target_indicator or device_id or "host-endpoint"
            res = stage_defensive_mitigation(
                user=user,
                action_type=mapped_type,
                target=tgt,
                reason=f"Staged by configurable playbook '{pb_name}' (#{playbook_id})",
                device_id=device_id
            )
            if res.get("status") in {"BLOCKED", "ACCESS_DENIED", "ERROR"}:
                safe_logs.append({"action": act_l, "status": "BLOCKED", "reason": res.get("message"), "timestamp": now})
            else:
                staged_actions.append({"playbook_action": act_l, "action_id": res["action_id"], "approval_id": res["approval_id"], "expected_impact": res["expected_impact"]})
        else:
            # Unknown custom action defaults fail-closed to human approval staging
            res = stage_defensive_mitigation(
                user=user,
                action_type="STAGE_FIREWALL_RULE",
                target=target_indicator or device_id or "custom",
                reason=f"Review custom playbook step '{act_l}' from '{pb_name}'",
                device_id=device_id
            )
            if res.get("action_id"):
                staged_actions.append({"playbook_action": act_l, "action_id": res["action_id"], "approval_id": res["approval_id"]})

    exec_status = "WAITING_FOR_APPROVAL" if staged_actions else "COMPLETED_SAFE_STEPS"
    execution_id = f"pbexec-{secrets.token_hex(6)}"

    with connect() as db:
        db.execute(
            """INSERT INTO playbook_executions (
                   execution_id, playbook_id, playbook_name, incident_id, chain_id, device_id,
                   trigger_event, status, safe_actions_log_json, staged_action_ids_json,
                   requested_by, created_at, completed_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                execution_id, playbook_id, pb_name, incident_id, chain_id or "", device_id or "",
                trig, exec_status, json.dumps(safe_logs), json.dumps(staged_actions),
                uname, now, None if staged_actions else now
            )
        )
        record_audit_entry(db, uname, "IR_PLAYBOOK_TRIGGERED", execution_id, {"playbook_id": playbook_id, "status": exec_status, "staged_count": len(staged_actions)})

    return {
        "status": exec_status,
        "execution_id": execution_id,
        "playbook_id": playbook_id,
        "playbook_name": pb_name,
        "safe_actions_log": safe_logs,
        "staged_approvals": staged_actions
    }


def finalize_playbook_execution(execution_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """Executes all staged approval actions inside a playbook run ONLY after human approval & permission revalidation."""
    uname = str(user.get("username") or user.get("sub") or "operator")
    role = str(user.get("role", "operator")).lower()
    if role == "agent" or "agent" in uname.lower():
        return {"status": "BLOCKED", "message": "Zero-Trust Violation: AI agents cannot approve or finalize IR playbooks."}

    with connect() as db:
        row = db.execute("SELECT * FROM playbook_executions WHERE execution_id = ?", (execution_id,)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        staged = json.loads(row["staged_action_ids_json"] or "[]")

    results = []
    any_blocked_or_waiting = False
    final_state = "EXECUTED"

    for item in staged:
        res = execute_approved_mitigation(item["action_id"], user)
        results.append(res)
        if res.get("status") != "EXECUTED":
            any_blocked_or_waiting = True
            final_state = res.get("status", "WAITING_FOR_APPROVAL")

    now = now_iso()
    with connect() as db:
        db.execute(
            "UPDATE playbook_executions SET status = ?, approved_by = ?, completed_at = ? WHERE execution_id = ?",
            (final_state, uname if not any_blocked_or_waiting else None, now if not any_blocked_or_waiting else None, execution_id)
        )
    return {"status": final_state, "execution_id": execution_id, "step_results": results}


def list_playbook_executions(limit: int = 30) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM playbook_executions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["safe_actions_log"] = json.loads(d.pop("safe_actions_log_json", "[]"))
            d["staged_approvals"] = json.loads(d.pop("staged_action_ids_json", "[]"))
            out.append(d)
        return out
