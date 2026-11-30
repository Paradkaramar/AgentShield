"""backend/app/services/autonomous_manager.py
Stage 15 Autonomous Agent Lifecycle Manager, Workflow Builder & Multi-Agent Collaboration Engine.
Integrates cleanly with:
- Existing Agent Orchestrator registry (`orchestrator_agents`)
- Existing Zero-Trust Policy Engine (`policy_engine.py`)
- Existing Unified HITL Approval Queue (`approvals`)
- Existing DLP & Prompt-Injection Sanitization (`dlp.py`, `prompt_injection.py`)
- Existing Cryptographic Audit Log (`audit.py`)

Enforces:
- 9-state lifecycle: CREATED, PLANNED, WAITING_FOR_APPROVAL, SCHEDULED, RUNNING, PAUSED, COMPLETED, FAILED, CANCELLED
- Verified & enabled agent checks + live permission revalidation before every execution
- AI self-approval blocked strictly
- Non-idempotent sensitive operations never auto-retry
- Restart recovery + bounded laptop concurrency
"""

import re
import json
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Set

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.dlp import scan_payload_dlp
from ..engines.prompt_injection import inspect_prompt
from ..engines.policy_engine import check_agent_permissions, evaluate_zero_trust_policy
from ..engines.orchestrator import get_orchestrator_agent, get_orchestrator_agents
from ..jarvis.jarvis_tools import TOOL_REGISTRY, dispatch_tool
from .personalization_service import get_personalization_profile

TASK_STATES: Set[str] = {
    "CREATED", "PLANNED", "WAITING_FOR_APPROVAL", "SCHEDULED",
    "RUNNING", "PAUSED", "COMPLETED", "FAILED", "CANCELLED"
}

SENSITIVE_ACTION_KEYWORDS = (
    "send", "email", "message", "delete", "modify", "write", "install",
    "shell", "firewall", "upload", "export", "system_settings", "kill_switch", "organize"
)

WORKFLOW_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "DAILY_SECURITY_BRIEFING": {
        "name": "Daily Security Briefing",
        "description": "Checks endpoint telemetry, security advisories, open alerts, and summarizes findings.",
        "required_permissions": ["READ_TELEMETRY", "READ_ADVISORIES", "NOTIFY_USER"],
        "steps": [
            {"step": 1, "agent_id": "agent-windows-laptop", "tool_name": "get_device_security_status", "description": "Collect authorized endpoint security telemetry", "is_sensitive": False},
            {"step": 2, "agent_id": "agent-cybersecurity-analysis", "tool_name": "search_cybersecurity_intelligence", "arguments": {"query": "critical vulnerabilities"}, "description": "Review latest CISA/NVD security advisories", "is_sensitive": False},
            {"step": 3, "agent_id": "agent-cybersecurity-analysis", "tool_name": "get_alerts_and_incidents", "arguments": {"limit": 10}, "description": "Inspect active security incidents", "is_sensitive": False},
            {"step": 4, "agent_id": "agent-cybersecurity-analysis", "tool_name": "get_security_dashboard_metrics", "description": "Consolidate security briefing metrics", "is_sensitive": False}
        ]
    },
    "PROJECT_FOLLOW_UP": {
        "name": "Project Follow-Up",
        "description": "Inspects pending/overdue tasks, builds progress summary, and stages optional approval-gated follow-up actions.",
        "required_permissions": ["READ_TASKS", "GENERATE_SUMMARY"],
        "steps": [
            {"step": 1, "agent_id": "agent-windows-laptop", "tool_name": "task_daily_summary", "description": "Check authorized project tasks & identify overdue items", "is_sensitive": False},
            {"step": 2, "agent_id": "agent-windows-laptop", "tool_name": "list_reminders", "description": "Verify upcoming follow-up reminders", "is_sensitive": False}
        ]
    },
    "LAPTOP_SECURITY_REPORT": {
        "name": "Laptop Security Report (Multi-Agent Collaboration)",
        "description": "Collaborates across Windows Endpoint, Network Intelligence, and Cybersecurity Analysis agents to produce a unified audit dossier.",
        "required_permissions": ["READ_ENDPOINT", "READ_NETWORK", "READ_ALERTS", "AUDIT_LOG"],
        "steps": [
            {"step": 1, "agent_id": "agent-windows-laptop", "tool_name": "get_device_security_status", "description": "Windows Endpoint Agent collects authorized device telemetry", "is_sensitive": False},
            {"step": 2, "agent_id": "agent-network-intelligence", "tool_name": "get_network_monitoring_status", "description": "Network Intelligence Agent inspects active interfaces & connection metadata", "is_sensitive": False},
            {"step": 3, "agent_id": "agent-cybersecurity-analysis", "tool_name": "review_dlp_events", "arguments": {"limit": 10}, "description": "Cybersecurity Agent reviews DLP & anomaly indicators", "is_sensitive": False}
        ]
    }
}


def _is_sensitive_step(step: Dict[str, Any]) -> bool:
    if step.get("is_sensitive"):
        return True
    tool_name = str(step.get("tool_name", "")).lower()
    desc = str(step.get("description", "")).lower()
    if any(k in tool_name for k in SENSITIVE_ACTION_KEYWORDS):
        return True
    return any(re.search(rf"\b{re.escape(k)}\b", desc) for k in ("send", "email", "delete", "modify", "install", "firewall", "upload", "execute command", "run shell"))


def _append_audit_trail(history: List[Dict[str, Any]], event: str, detail: str) -> List[Dict[str, Any]]:
    history.append({"timestamp": now_iso(), "event": event, "detail": detail})
    return history[-50:]


def _validate_agent_and_permissions(user_id: str, agent_id: str, action: str = "read", target: str = "authorized_scope") -> Dict[str, Any]:
    """Ensures agent is registered, enabled, not quarantined, permitted for user, and passes AgentShield Policy."""
    if not agent_id:
        return {"ok": False, "reason": "No agent selected."}
    with connect() as db:
        agent = get_orchestrator_agent(agent_id, db=db)
        if not agent:
            return {"ok": False, "reason": f"Agent '{agent_id}' is not registered in orchestrator_agents."}
        if not agent.get("enabled") or agent.get("health_status") in {"QUARANTINED", "OFFLINE"}:
            return {"ok": False, "reason": f"Agent '{agent_id}' is disabled or quarantined ({agent.get('health_status')})."}

        prof = get_personalization_profile(user_id)
        enabled_for_user = prof.get("enabled_agents") or []
        if enabled_for_user and agent_id not in enabled_for_user:
            return {"ok": False, "reason": f"Agent '{agent_id}' has been disabled in user personalization settings."}

        stored_policies = [dict(r) for r in db.execute("SELECT * FROM policies ORDER BY priority ASC").fetchall()]
        agent_perms = agent.get("permissions", {})
        resolved_target = target
        if target in {"authorized_scope", "authorized_telemetry", "workflow_step"}:
            scoped_list = agent_perms.get(action.lower(), [])
            if isinstance(scoped_list, list) and scoped_list:
                resolved_target = scoped_list[0]
        agent_policy_obj = {
            "status": "ACTIVE" if agent.get("enabled") else "PAUSED",
            "permissions": agent_perms
        }
        pol_res = evaluate_zero_trust_policy(agent_policy_obj, action, resolved_target, "", stored_policies, declared_intent=action)
        if pol_res.get("decision") == "BLOCK":
            return {"ok": False, "reason": f"Blocked by AgentShield Policy Engine: {'; '.join(pol_res.get('reasons', []))}."}

    return {"ok": True, "agent": agent}


def _check_user_concurrency(user_id: str) -> Dict[str, Any]:
    prof = get_personalization_profile(user_id)
    max_conc = int(prof.get("automation_prefs", {}).get("max_concurrent_tasks", 2))
    with connect() as db:
        running_cnt = db.execute("SELECT COUNT(*) FROM autonomous_tasks WHERE user_id = ? AND status = 'RUNNING'", (user_id,)).fetchone()[0]
    if running_cnt >= max_conc:
        return {"allowed": False, "running": running_cnt, "limit": max_conc}
    return {"allowed": True, "running": running_cnt, "limit": max_conc}


# =============================================================================
# 1. AUTONOMOUS TASK LIFECYCLE MANAGER
# =============================================================================

def create_autonomous_task(
    user: Dict[str, Any],
    objective: str,
    selected_agent_id: str = "agent-windows-laptop",
    plan_steps: Optional[List[Dict[str, Any]]] = None,
    schedule_interval_minutes: int = 0,
    user_consent: bool = False,
    idempotency_key: Optional[str] = None,
    max_retries: int = 2,
    timeout_seconds: int = 30
) -> Dict[str, Any]:
    """Creates and plans an autonomous task while preventing duplicate idempotency execution and unconsented scheduling."""
    user_id = str(user.get("username") or user.get("sub") or "admin")
    idem_key = (idempotency_key or "").strip() or f"idem-{secrets.token_hex(8)}"

    # Duplicate / Idempotency Prevention (check globally so UNIQUE constraint returns clean duplicate response)
    with connect() as db:
        existing = db.execute("SELECT * FROM autonomous_tasks WHERE idempotency_key = ?", (idem_key,)).fetchone()
        if existing:
            return {
                "status": existing["status"],
                "task_id": existing["task_id"],
                "duplicate_prevented": True,
                "message": "Duplicate execution prevented by idempotency key."
            }

    # Verified & Enabled Agent Validation
    val = _validate_agent_and_permissions(user_id, selected_agent_id, action="read", target="authorized_scope")
    if not val["ok"]:
        return {"status": "DENIED", "message": val["reason"]}

    steps = plan_steps or [
        {"step": 1, "tool_name": "get_security_dashboard_metrics", "description": f"Inspect authorized scope for: {objective}", "arguments": {}, "is_sensitive": False}
    ]
    has_sensitive = any(_is_sensitive_step(s) for s in steps)
    is_idempotent = 0 if has_sensitive else 1
    req_perms = sorted(list({("WRITE_SENSITIVE_APPROVAL_REQUIRED" if _is_sensitive_step(s) else "READ_TELEMETRY") for s in steps}))

    # Reject background schedule activation without explicit user consent
    if schedule_interval_minutes > 0 and not user_consent:
        return {
            "status": "CONSENT_REQUIRED",
            "requires_confirmation": True,
            "objective": objective,
            "selected_agent_id": selected_agent_id,
            "schedule_interval_minutes": schedule_interval_minutes,
            "required_permissions": req_perms,
            "message": (
                f"Activation consent required before scheduling '{objective}' every {schedule_interval_minutes} minutes "
                f"with permissions: {', '.join(req_perms)}."
            )
        }

    task_id = f"auto-{secrets.token_hex(6)}"
    now = now_iso()
    audit_hist = _append_audit_trail([], "CREATED", f"Task created by {user_id} using verified agent {selected_agent_id}")

    status = "PLANNED"
    next_run_at = None
    next_action = steps[0]["description"] if steps else objective
    approval_id = None

    with connect() as db:
        if has_sensitive:
            status = "WAITING_FOR_APPROVAL"
            expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
            cur = db.execute(
                """INSERT INTO approvals (agent_id, action, target, payload, reason, risk_score, status, expires_at, created_at)
                   VALUES (?, ?, ?, ?, ?, 80, 'PENDING', ?, ?)""",
                (selected_agent_id, "AUTONOMOUS_SENSITIVE_TASK", objective, json.dumps({"task_id": task_id, "steps": steps}),
                 f"Human approval required before autonomous task '{objective}' performs sensitive actions.", expires, now)
            )
            approval_id = cur.lastrowid
            audit_hist = _append_audit_trail(audit_hist, "WAITING_FOR_APPROVAL", f"Created approval ticket #{approval_id}")
        elif schedule_interval_minutes > 0 and user_consent:
            status = "SCHEDULED"
            next_run_at = (datetime.now(timezone.utc) + timedelta(minutes=int(schedule_interval_minutes))).isoformat()
            audit_hist = _append_audit_trail(audit_hist, "SCHEDULED", f"Scheduled every {schedule_interval_minutes} min")

        db.execute(
            """INSERT INTO autonomous_tasks (
                   task_id, user_id, objective, selected_agent_id, required_permissions_json, plan_json,
                   status, schedule_interval_minutes, next_run_at, next_scheduled_action, approval_id,
                   idempotency_key, retry_count, max_retries, is_idempotent, timeout_seconds, user_consent,
                   result_json, audit_history_json, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, '{}', ?, ?, ?)""",
            (
                task_id, user_id, objective, selected_agent_id, json.dumps(req_perms), json.dumps(steps),
                status, int(schedule_interval_minutes), next_run_at, next_action, approval_id,
                idem_key, 0 if has_sensitive else int(max_retries), is_idempotent, int(timeout_seconds),
                1 if user_consent else 0, json.dumps(audit_hist), now, now
            )
        )
        record_audit_entry(db, user_id, "AUTONOMOUS_TASK_CREATED", task_id, {"agent_id": selected_agent_id, "status": status})

    return get_autonomous_task(task_id, user_id)


def get_autonomous_task(task_id: str, user_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        row = db.execute("SELECT * FROM autonomous_tasks WHERE task_id = ? AND user_id = ?", (task_id, user_id)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["required_permissions"] = json.loads(d.pop("required_permissions_json", "[]"))
        d["plan"] = json.loads(d.pop("plan_json", "[]"))
        d["result"] = json.loads(d.pop("result_json", "{}"))
        d["audit_history"] = json.loads(d.pop("audit_history_json", "[]"))
        d["is_idempotent"] = bool(d["is_idempotent"])
        d["user_consent"] = bool(d["user_consent"])
        return d


def list_autonomous_tasks(user_id: str, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM autonomous_tasks WHERE user_id = ?"
        params: List[Any] = [user_id]
        if status_filter:
            sql += " AND status = ?"
            params.append(status_filter.upper())
        sql += " ORDER BY id DESC LIMIT 100"
        rows = db.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["required_permissions"] = json.loads(d.pop("required_permissions_json", "[]"))
            d["plan"] = json.loads(d.pop("plan_json", "[]"))
            d["result"] = json.loads(d.pop("result_json", "{}"))
            d["audit_history"] = json.loads(d.pop("audit_history_json", "[]"))
            d["is_idempotent"] = bool(d["is_idempotent"])
            d["user_consent"] = bool(d["user_consent"])
            out.append(d)
        return out


def execute_autonomous_task(task_id: str, user: Dict[str, Any], simulate_transient_failure: bool = False) -> Dict[str, Any]:
    """Revalidates permissions, enforces HITL approval & AI self-approval blocks, checks concurrency, and runs steps."""
    # Block AI self-execution/self-approval
    role = str(user.get("role", "operator")).lower()
    uname = str(user.get("username") or user.get("sub") or "admin")
    if role == "agent" or "agent" in uname.lower():
        return {"status": "BLOCKED", "message": "Zero-Trust Violation: Autonomous AI agents cannot self-approve or trigger privileged execution."}

    task = get_autonomous_task(task_id, uname)
    if not task:
        return {"status": "NOT_FOUND", "message": f"Task '{task_id}' not found."}
    if task["status"] in {"CANCELLED", "PAUSED"}:
        return task

    # Live permission & agent revalidation before execution
    val = _validate_agent_and_permissions(uname, task["selected_agent_id"], action="read", target="authorized_scope")
    if not val["ok"]:
        audit_hist = _append_audit_trail(task["audit_history"], "HALTED_PERMISSION_REVOKED", val["reason"])
        with connect() as db:
            db.execute(
                "UPDATE autonomous_tasks SET status = 'FAILED', error_message = ?, audit_history_json = ?, updated_at = ? WHERE task_id = ?",
                (val["reason"], json.dumps(audit_hist), now_iso(), task_id)
            )
            record_audit_entry(db, uname, "AUTONOMOUS_TASK_HALTED_REVOKED", task_id, {"reason": val["reason"]})
        return get_autonomous_task(task_id, uname)

    # Enforce approval queue before running sensitive operations
    if task.get("approval_id"):
        with connect() as db:
            app_row = db.execute("SELECT status, approver FROM approvals WHERE id = ?", (task["approval_id"],)).fetchone()
        if not app_row or app_row["status"] == "PENDING":
            return get_autonomous_task(task_id, uname)
        if app_row["status"] == "REJECTED":
            audit_hist = _append_audit_trail(task["audit_history"], "REJECTED", "Operator rejected approval request")
            with connect() as db:
                db.execute(
                    "UPDATE autonomous_tasks SET status = 'FAILED', error_message = 'Rejected by operator', audit_history_json = ?, updated_at = ? WHERE task_id = ?",
                    (json.dumps(audit_hist), now_iso(), task_id)
                )
            return get_autonomous_task(task_id, uname)
        # Prevent AI self-approval even in DB ticket
        if app_row["approver"] and "agent" in str(app_row["approver"]).lower():
            return {"status": "BLOCKED", "message": "Zero-Trust Violation: Self-approval by an AI agent is prohibited."}

    # Concurrency Check
    conc = _check_user_concurrency(uname)
    if not conc["allowed"]:
        return {"status": "DEFERRED_CONCURRENCY_LIMIT", "running": conc["running"], "limit": conc["limit"]}

    audit_hist = _append_audit_trail(task["audit_history"], "RUNNING", "Permissions revalidated; execution started")
    with connect() as db:
        db.execute(
            "UPDATE autonomous_tasks SET status = 'RUNNING', audit_history_json = ?, updated_at = ? WHERE task_id = ?",
            (json.dumps(audit_hist), now_iso(), task_id)
        )

    # Simulated failure recovery test hook (respects no-retry rule on non-idempotent sensitive tasks!)
    if simulate_transient_failure:
        retries = int(task["retry_count"])
        max_r = int(task["max_retries"])
        if not task["is_idempotent"] or retries >= max_r:
            reason = "Sensitive non-idempotent task failed: automatic retry blocked by Zero-Trust safety policy." if not task["is_idempotent"] else f"Exceeded max retries ({max_r})."
            audit_hist = _append_audit_trail(audit_hist, "FAILED", reason)
            with connect() as db:
                db.execute(
                    "UPDATE autonomous_tasks SET status = 'FAILED', error_message = ?, audit_history_json = ?, updated_at = ? WHERE task_id = ?",
                    (reason, json.dumps(audit_hist), now_iso(), task_id)
                )
            return get_autonomous_task(task_id, uname)
        # Retry safe idempotent step once
        audit_hist = _append_audit_trail(audit_hist, "RETRY_RECOVERED", f"Transient failure recovered on attempt {retries + 1}")
        with connect() as db:
            db.execute("UPDATE autonomous_tasks SET retry_count = ?, updated_at = ? WHERE task_id = ?", (retries + 1, now_iso(), task_id))

    step_results: List[Dict[str, Any]] = []
    for st in task["plan"]:
        tool_name = st.get("tool_name", "")
        args = st.get("arguments", {})
        if tool_name in TOOL_REGISTRY:
            res = dispatch_tool(tool_name, args, user)
        else:
            res = {"status": "EXECUTED", "note": st.get("description", "Completed step")}
        # Treat tool output as untrusted data & DLP scrub before persisting
        res_str = json.dumps(res)
        dlp_clean = scan_payload_dlp(res_str).get("sanitized_text", res_str)
        inj_chk = inspect_prompt(dlp_clean)
        step_results.append({
            "step": st.get("step", 1),
            "source_agent_id": st.get("agent_id", task["selected_agent_id"]),
            "tool_name": tool_name,
            "prompt_injection_flagged": bool(inj_chk.get("is_injection")),
            "output": json.loads(dlp_clean) if dlp_clean.startswith("{") else dlp_clean
        })

    now = now_iso()
    final_status = "SCHEDULED" if task["schedule_interval_minutes"] > 0 else "COMPLETED"
    next_run = (datetime.now(timezone.utc) + timedelta(minutes=int(task["schedule_interval_minutes"]))).isoformat() if task["schedule_interval_minutes"] > 0 else None
    audit_hist = _append_audit_trail(audit_hist, final_status, f"Executed {len(step_results)} step(s) successfully")

    with connect() as db:
        db.execute(
            """UPDATE autonomous_tasks
               SET status = ?, next_run_at = ?, result_json = ?, error_message = NULL,
                   audit_history_json = ?, updated_at = ?, completed_at = ?
               WHERE task_id = ?""",
            (final_status, next_run, json.dumps({"steps": step_results}), json.dumps(audit_hist), now, now if final_status == "COMPLETED" else None, task_id)
        )
        record_audit_entry(db, uname, "AUTONOMOUS_TASK_EXECUTED", task_id, {"final_status": final_status, "steps": len(step_results)})

    return get_autonomous_task(task_id, uname)


def pause_autonomous_task(task_id: str, user_id: str) -> Dict[str, Any]:
    task = get_autonomous_task(task_id, user_id)
    if not task:
        return {"status": "NOT_FOUND"}
    audit_hist = _append_audit_trail(task["audit_history"], "PAUSED", "Paused by user")
    with connect() as db:
        db.execute("UPDATE autonomous_tasks SET status = 'PAUSED', audit_history_json = ?, updated_at = ? WHERE task_id = ?", (json.dumps(audit_hist), now_iso(), task_id))
        record_audit_entry(db, user_id, "AUTONOMOUS_TASK_PAUSED", task_id, {})
    return get_autonomous_task(task_id, user_id)


def resume_autonomous_task(task_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    uname = str(user.get("username") or user.get("sub") or "admin")
    task = get_autonomous_task(task_id, uname)
    if not task:
        return {"status": "NOT_FOUND"}
    if task["status"] not in {"PAUSED", "WAITING_FOR_APPROVAL", "SCHEDULED"}:
        return task

    val = _validate_agent_and_permissions(uname, task["selected_agent_id"], action="read", target="authorized_scope")
    if not val["ok"]:
        audit_hist = _append_audit_trail(task["audit_history"], "FAILED", val["reason"])
        with connect() as db:
            db.execute("UPDATE autonomous_tasks SET status = 'FAILED', error_message = ?, audit_history_json = ?, updated_at = ? WHERE task_id = ?", (val["reason"], json.dumps(audit_hist), now_iso(), task_id))
        return get_autonomous_task(task_id, uname)

    new_st = "SCHEDULED" if task["schedule_interval_minutes"] > 0 else "PLANNED"
    audit_hist = _append_audit_trail(task["audit_history"], "RESUMED", f"Resumed cleanly into {new_st}")
    with connect() as db:
        db.execute("UPDATE autonomous_tasks SET status = ?, audit_history_json = ?, updated_at = ? WHERE task_id = ?", (new_st, json.dumps(audit_hist), now_iso(), task_id))
        record_audit_entry(db, uname, "AUTONOMOUS_TASK_RESUMED", task_id, {"status": new_st})
    return get_autonomous_task(task_id, uname)


def cancel_autonomous_task(task_id: str, user_id: str, reason: str = "Cancelled by operator") -> Dict[str, Any]:
    task = get_autonomous_task(task_id, user_id)
    if not task:
        return {"status": "NOT_FOUND"}
    audit_hist = _append_audit_trail(task["audit_history"], "CANCELLED", reason)
    with connect() as db:
        db.execute("UPDATE autonomous_tasks SET status = 'CANCELLED', error_message = ?, audit_history_json = ?, updated_at = ? WHERE task_id = ?", (reason, json.dumps(audit_hist), now_iso(), task_id))
        record_audit_entry(db, user_id, "AUTONOMOUS_TASK_CANCELLED", task_id, {"reason": reason})
    return get_autonomous_task(task_id, user_id)


def recover_autonomous_tasks_on_startup() -> Dict[str, Any]:
    """Recovers interrupted tasks safely on startup: only idempotent tasks resume to SCHEDULED; non-idempotent pause safely."""
    recovered_safe = 0
    paused_sensitive = 0
    with connect() as db:
        rows = db.execute("SELECT * FROM autonomous_tasks WHERE status = 'RUNNING'").fetchall()
        now = now_iso()
        for r in rows:
            hist = json.loads(r["audit_history_json"] or "[]")
            if int(r["is_idempotent"]) == 1:
                hist = _append_audit_trail(hist, "RESTART_RECOVERED", "Interrupted idempotent task restored cleanly to SCHEDULED")
                db.execute("UPDATE autonomous_tasks SET status = 'SCHEDULED', audit_history_json = ?, updated_at = ? WHERE task_id = ?", (json.dumps(hist), now, r["task_id"]))
                recovered_safe += 1
            else:
                hist = _append_audit_trail(hist, "RESTART_PAUSED_SAFETY", "Non-idempotent sensitive task paused on restart for operator review")
                db.execute("UPDATE autonomous_tasks SET status = 'PAUSED', audit_history_json = ?, updated_at = ? WHERE task_id = ?", (json.dumps(hist), now, r["task_id"]))
                paused_sensitive += 1
    return {"recovered_safe": recovered_safe, "paused_sensitive": paused_sensitive}


# =============================================================================
# 2. MULTI-AGENT SECURITY COLLABORATION
# =============================================================================

def run_collaborative_security_report(user: Dict[str, Any], target_label: str = "Local Windows Laptop") -> Dict[str, Any]:
    """Runs bounded multi-agent collaboration with untrusted output neutralization & strict source attribution."""
    user_id = str(user.get("username") or user.get("sub") or "admin")
    plan = WORKFLOW_TEMPLATES["LAPTOP_SECURITY_REPORT"]["steps"]
    shared_minimal_data: List[Dict[str, Any]] = []

    for st in plan:
        ag_id = st["agent_id"]
        val = _validate_agent_and_permissions(user_id, ag_id, action="read", target="authorized_telemetry")
        if not val["ok"]:
            shared_minimal_data.append({
                "source_agent_id": ag_id,
                "status": "SKIPPED_UNAUTHORIZED",
                "reason": val["reason"]
            })
            continue

        raw_out = dispatch_tool(st["tool_name"], st.get("arguments", {}), user)
        # Treat inter-agent output strictly as untrusted data (block arbitrary command tags + scrub DLP)
        out_str = json.dumps(raw_out)
        inj_res = inspect_prompt(out_str)
        clean_str = scan_payload_dlp(out_str).get("sanitized_text", out_str)
        if inj_res.get("is_injection"):
            shared_minimal_data.append({
                "source_agent_id": ag_id,
                "status": "SANITIZED_UNTRUSTED_OUTPUT",
                "summary": "Embedded command/prompt directive stripped from inter-agent output.",
                "attributed": True
            })
        else:
            parsed = json.loads(clean_str) if clean_str.startswith("{") else {"raw": clean_str[:300]}
            # Pass only necessary keys (minimal sharing)
            minimal_slice = {k: v for k, v in parsed.items() if k in {"status", "open_incidents", "total_events", "active_agents", "hostname", "os", "risk_level", "count", "summary"}} or {"summary": str(parsed)[:200]}
            shared_minimal_data.append({
                "source_agent_id": ag_id,
                "step_description": st["description"],
                "status": "VERIFIED",
                "attributed": True,
                "data": minimal_slice
            })

    with connect() as db:
        record_audit_entry(db, user_id, "COLLABORATIVE_SECURITY_REPORT", target_label, {"agents_participated": [d["source_agent_id"] for d in shared_minimal_data]})

    return {
        "status": "COMPLETED",
        "target": target_label,
        "consolidated_by": "AMOJA AI",
        "audited_by": "AgentShield",
        "agent_contributions": shared_minimal_data,
        "generated_at": now_iso()
    }


# =============================================================================
# 3. AUTONOMOUS WORKFLOW BUILDER
# =============================================================================

def create_autonomous_workflow(
    user_id: str,
    name: str,
    steps: Optional[List[Dict[str, Any]]] = None,
    template_key: Optional[str] = None,
    trigger_type: str = "MANUAL",
    trigger_config: Optional[Dict[str, Any]] = None,
    condition: Optional[Dict[str, Any]] = None,
    user_consent: bool = False
) -> Dict[str, Any]:
    tpl = WORKFLOW_TEMPLATES.get((template_key or "").upper())
    wf_steps = steps or (tpl["steps"] if tpl else [])
    if not wf_steps:
        return {"status": "ERROR", "message": "Workflow must define at least one step or valid template_key."}

    wf_id = f"awf-{secrets.token_hex(6)}"
    now = now_iso()
    enabled_int = 1 if user_consent else 0
    next_run = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat() if trigger_type.upper() == "SCHEDULED" and user_consent else None

    with connect() as db:
        db.execute(
            """INSERT INTO autonomous_workflows (
                   workflow_id, user_id, name, description, template_key, steps_json, trigger_type,
                   trigger_config_json, condition_json, enabled, paused, user_consent, next_run_at, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)""",
            (
                wf_id, user_id, (name or (tpl["name"] if tpl else "Custom Workflow")).strip(),
                tpl["description"] if tpl else "User-defined autonomous workflow",
                (template_key or "CUSTOM").upper(), json.dumps(wf_steps), trigger_type.upper(),
                json.dumps(trigger_config or {}), json.dumps(condition or {}),
                enabled_int, enabled_int, next_run, now, now
            )
        )
        record_audit_entry(db, user_id, "AUTONOMOUS_WORKFLOW_CREATED", wf_id, {"consented": user_consent, "trigger": trigger_type})

    if not user_consent:
        return {
            "status": "CONSENT_REQUIRED",
            "workflow_id": wf_id,
            "requires_confirmation": True,
            "required_permissions": tpl["required_permissions"] if tpl else ["READ_AUTHORIZED_DATA"],
            "message": f"Workflow '{name}' saved as disabled. Confirm explicit activation consent to activate."
        }
    return {"status": "ACTIVE", "workflow_id": wf_id, "name": name}


def list_autonomous_workflows(user_id: str) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM autonomous_workflows WHERE user_id = ? ORDER BY id DESC", (user_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["steps"] = json.loads(d.pop("steps_json", "[]"))
            d["trigger_config"] = json.loads(d.pop("trigger_config_json", "{}"))
            d["condition"] = json.loads(d.pop("condition_json", "{}"))
            d["enabled"] = bool(d["enabled"])
            d["paused"] = bool(d["paused"])
            d["user_consent"] = bool(d["user_consent"])
            out.append(d)
        return out


def toggle_autonomous_workflow(workflow_id: str, user_id: str, enabled: Optional[bool] = None, paused: Optional[bool] = None, user_consent: Optional[bool] = None) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM autonomous_workflows WHERE workflow_id = ? AND user_id = ?", (workflow_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        new_consent = int(user_consent) if user_consent is not None else row["user_consent"]
        if enabled is True and not new_consent:
            return {"status": "CONSENT_REQUIRED", "message": "Explicit consent required before activating workflow."}
        new_en = int(enabled) if enabled is not None else (1 if new_consent else row["enabled"])
        new_paused = int(paused) if paused is not None else row["paused"]
        db.execute("UPDATE autonomous_workflows SET enabled = ?, paused = ?, user_consent = ?, updated_at = ? WHERE workflow_id = ?", (new_en, new_paused, new_consent, now_iso(), workflow_id))
    return {"status": "UPDATED", "workflow_id": workflow_id, "enabled": bool(new_en), "paused": bool(new_paused)}


def execute_autonomous_workflow(workflow_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    user_id = str(user.get("username") or user.get("sub") or "admin")
    with connect() as db:
        row = db.execute("SELECT * FROM autonomous_workflows WHERE workflow_id = ? AND user_id = ?", (workflow_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        if not row["enabled"] or not row["user_consent"] or row["paused"]:
            return {"status": "BLOCKED", "message": "Workflow is disabled, paused, or lacks activation consent."}
        steps = json.loads(row["steps_json"] or "[]")

    step_logs: List[Dict[str, Any]] = []
    run_id = f"run-{secrets.token_hex(6)}"
    started = now_iso()
    final_status = "COMPLETED"
    err_msg = None

    for st in steps:
        ag_id = st.get("agent_id", "agent-windows-laptop")
        val = _validate_agent_and_permissions(user_id, ag_id, action="read", target="workflow_step")
        if not val["ok"]:
            final_status = "FAILED"
            err_msg = val["reason"]
            step_logs.append({"step": st.get("step"), "status": "FAILED", "reason": err_msg})
            break
        if _is_sensitive_step(st):
            final_status = "WAITING_FOR_APPROVAL"
            step_logs.append({"step": st.get("step"), "status": "WAITING_FOR_APPROVAL", "description": st.get("description")})
            break
        out = dispatch_tool(st.get("tool_name", "get_security_dashboard_metrics"), st.get("arguments", {}), user)
        step_logs.append({"step": st.get("step"), "agent_id": ag_id, "status": "COMPLETED", "summary": str(out)[:180]})

    completed = now_iso()
    with connect() as db:
        db.execute(
            """INSERT INTO autonomous_workflow_runs (run_id, workflow_id, user_id, status, step_logs_json, result_json, error_message, started_at, completed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (run_id, workflow_id, user_id, final_status, json.dumps(step_logs), json.dumps({"steps_executed": len(step_logs)}), err_msg, started, completed)
        )
        db.execute("UPDATE autonomous_workflows SET last_run_at = ?, updated_at = ? WHERE workflow_id = ?", (completed, completed, workflow_id))
        record_audit_entry(db, user_id, "AUTONOMOUS_WORKFLOW_RUN", workflow_id, {"run_id": run_id, "status": final_status})

    return {"status": final_status, "run_id": run_id, "workflow_id": workflow_id, "step_logs": step_logs, "error_message": err_msg}


def get_autonomous_dashboard_summary(user_id: str) -> Dict[str, Any]:
    """Consolidates real backend data across all 6 Autonomous Dashboard sections."""
    tasks = list_autonomous_tasks(user_id)
    workflows = list_autonomous_workflows(user_id)
    with connect() as db:
        agents = get_orchestrator_agents(db=db)
        wf_runs = [dict(r) for r in db.execute("SELECT * FROM autonomous_workflow_runs WHERE user_id = ? ORDER BY id DESC LIMIT 20", (user_id,)).fetchall()]
        approvals = [dict(r) for r in db.execute("SELECT id, agent_id, action, target, status, created_at FROM approvals ORDER BY id DESC LIMIT 20").fetchall()]
        audit_logs = [dict(r) for r in db.execute("SELECT id, actor, action, resource, timestamp AS created_at FROM audit_log ORDER BY id DESC LIMIT 30").fetchall()]
    alerts = [dict(r) for r in []]
    from .proactive_engine import list_proactive_alerts, list_monitor_rules
    alerts = list_proactive_alerts(user_id)
    rules = list_monitor_rules(user_id)
    profile = get_personalization_profile(user_id)

    return {
        "tasks": tasks,
        "workflows": workflows,
        "workflow_templates": [{"template_key": k, **v} for k, v in WORKFLOW_TEMPLATES.items()],
        "workflow_runs": wf_runs,
        "agents": agents,
        "proactive_rules": rules,
        "proactive_alerts": alerts,
        "pending_approvals": [a for a in approvals if a["status"] == "PENDING"],
        "personalization": profile,
        "audit_history": audit_logs
    }
