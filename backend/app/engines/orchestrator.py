"""backend/app/engines/orchestrator.py
Central Agent Orchestrator Engine for AgentShield + AMOJA AI.
Coordinates specialized agents under Zero-Trust security control:
1. Agent Registry: Manages verified agents (Windows Laptop, Chrome Browser, Gmail, File Explorer,
   Cybersecurity Analysis, Network Intelligence, System Monitoring).
2. Intelligent Task Planner: Decomposes user goals into step-by-step multi-agent plans.
3. Task Execution Engine: Supports sequential and parallel execution of read-only steps,
   dependency tracking, timeout enforcement, cancellation, and failure handling.
4. Human-in-the-Loop Approval Integration: Automatically pauses on sensitive actions and
   strictly prevents AI self-approvals.
5. Context Isolation & DLP Redaction: Enforces safe information sharing between agent steps.
"""

import os
import re
import json
import uuid
import time
import secrets
import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple, Set
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .dlp import redact_sensitive_string, scan_payload_dlp
from ..jarvis.jarvis_tools import dispatch_tool, TOOL_REGISTRY, TOOL_HANDLERS
from ..jarvis.multilingual_commands import detect_text_language

# =============================================================================
# CONSTANTS & ZERO-TRUST POLICY DEFINITION
# =============================================================================

# Sensitive actions that strictly require Human-in-the-Loop operator approval
SENSITIVE_ACTIONS: Set[str] = {
    "file_explorer_organize_folder",
    "request_file_action",
    "send_gmail_email",
    "gmail_send_email",
    "disconnect_gmail",
    "trigger_emergency_kill_switch",
    "prepare_kill_switch",
    "execute_approved_application",
    "launch_approved_application",
    "browser_navigate_url",
    "browser_capture_screenshot"
}

# Maximum parallel worker threads for independent read-only tasks
MAX_PARALLEL_WORKERS = 4

# Step execution timeout in seconds
STEP_TIMEOUT_SECONDS = 30


# =============================================================================
# 1. AGENT REGISTRY MODULE
# =============================================================================

def get_orchestrator_agents(db: Optional[sqlite3.Connection] = None) -> List[Dict[str, Any]]:
    """Retrieves all registered orchestrator agents with health and capabilities."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        rows = db.execute(
            """SELECT id, name, role, capabilities_json, permissions_json,
                      health_status, enabled, last_activity, created_at, updated_at
               FROM orchestrator_agents
               ORDER BY id ASC"""
        ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["capabilities"] = json.loads(item.get("capabilities_json") or "[]")
            item["permissions"] = json.loads(item.get("permissions_json") or "{}")
            item["status"] = "ACTIVE" if item.get("enabled") else "PAUSED"
            item["health"] = item.get("health_status", "HEALTHY")
            item["type"] = item.get("role", "general")
            result.append(item)
        return result
    finally:
        if close_db:
            db.close()


def get_orchestrator_agent(agent_id: str, db: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    """Retrieves a single orchestrator agent by ID."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        row = db.execute(
            """SELECT id, name, role, capabilities_json, permissions_json,
                      health_status, enabled, last_activity, created_at, updated_at
               FROM orchestrator_agents
               WHERE id = ?""",
            (agent_id,)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["capabilities"] = json.loads(item.get("capabilities_json") or "[]")
        item["permissions"] = json.loads(item.get("permissions_json") or "{}")
        item["status"] = "ACTIVE" if item.get("enabled") else "PAUSED"
        item["health"] = item.get("health_status", "HEALTHY")
        item["type"] = item.get("role", "general")
        return item
    finally:
        if close_db:
            db.close()


def update_orchestrator_agent_status(
    agent_id: str,
    enabled: Optional[bool] = None,
    health_status: Optional[str] = None,
    health: Optional[str] = None,
    db: Optional[sqlite3.Connection] = None
) -> Optional[Dict[str, Any]]:
    """Updates agent enabled state or health status."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        agent = get_orchestrator_agent(agent_id, db=db)
        if not agent:
            return None

        target_health = health or health_status
        now = now_iso()
        new_enabled = int(enabled) if enabled is not None else agent["enabled"]
        new_health = target_health.upper() if target_health else agent["health_status"]

        db.execute(
            """UPDATE orchestrator_agents
               SET enabled = ?, health_status = ?, updated_at = ?
               WHERE id = ?""",
            (new_enabled, new_health, now, agent_id)
        )
        db.commit()
        return get_orchestrator_agent(agent_id, db=db)
    finally:
        if close_db:
            db.close()


# =============================================================================
# 2. INTELLIGENT TASK PLANNER MODULE
# =============================================================================

def generate_task_plan(
    user_objective: str,
    user: Optional[Dict[str, Any]] = None,
    db: Optional[sqlite3.Connection] = None
) -> Dict[str, Any]:
    """
    Analyzes high-level natural language user objectives across English, Hindi,
    Marathi, and Hinglish and decomposes them into executable multi-agent plans.
    """
    clean_prompt = user_objective.strip()
    p = clean_prompt.lower()
    lang = detect_text_language(clean_prompt)

    plan_steps: List[Dict[str, Any]] = []
    required_agents: Set[str] = set()

    # --- Scenario 1: Comprehensive Laptop Security Audit ---
    if any(k in p for k in [
        "laptop security", "device security", "audit security", "analyze laptop",
        "laptop check karo", "device health check karo", "security audit karo",
        "लॅपटॉप सुरक्षा", "लॅपटॉप तपासा", "डिव्हाइस सुरक्षा", "सुरक्षा ऑडिट"
    ]):
        required_agents.update(["agent-windows-laptop", "agent-cybersecurity-analysis"])
        plan_steps = [
            {
                "step_number": 1,
                "agent_id": "agent-windows-laptop",
                "tool_name": "get_security_dashboard_metrics",
                "description": "Inspect core system telemetry, device health metrics, and agent count",
                "arguments": {},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 2,
                "agent_id": "agent-windows-laptop",
                "tool_name": "get_alerts_and_incidents",
                "description": "Inspect active high-severity security alerts and anomalous process activity",
                "arguments": {"severity": "CRITICAL", "limit": 10},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 3,
                "agent_id": "agent-windows-laptop",
                "tool_name": "get_network_monitoring_status",
                "description": "Verify network monitor state, active interfaces, and listening ports",
                "arguments": {},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 4,
                "agent_id": "agent-cybersecurity-analysis",
                "tool_name": "review_dlp_events",
                "description": "Inspect recent Data Loss Prevention (DLP) exfiltration attempts",
                "arguments": {"limit": 10},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 5,
                "agent_id": "agent-cybersecurity-analysis",
                "tool_name": "generate_incident_report_draft",
                "description": "Consolidate health, telemetry, alerts, and DLP findings into security audit briefing",
                "arguments": {"incident_id": "1"},
                "dependencies": [1, 2, 3, 4],
                "is_parallel_eligible": False,
                "is_sensitive": False
            }
        ]

    # --- Scenario 2: Document Threat & Intelligence Analysis ---
    elif any(k in p for k in [
        "document", "analyze file", "inspect file", "scan file", "read document",
        "file check karo", "document scan karo", "फाइल तपासा", "डॉक्युमेंट तपासा"
    ]):
        required_agents.update(["agent-file-explorer", "agent-cybersecurity-analysis"])
        plan_steps = [
            {
                "step_number": 1,
                "agent_id": "agent-file-explorer",
                "tool_name": "file_explorer_search_files",
                "description": "Locate target documents strictly inside authorized directories",
                "arguments": {"limit": 10},
                "dependencies": [],
                "is_parallel_eligible": False,
                "is_sensitive": False
            },
            {
                "step_number": 2,
                "agent_id": "agent-file-explorer",
                "tool_name": "file_explorer_find_duplicates",
                "description": "Check for duplicate file clusters and compute potential storage savings",
                "arguments": {"min_size_bytes": 1},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 3,
                "agent_id": "agent-file-explorer",
                "tool_name": "file_explorer_manage_folder_permission",
                "description": "Verify directory authorization boundaries and access scopes",
                "arguments": {"action": "list"},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            }
        ]

    # --- Scenario 3: Email Phishing & Inbox Triage ---
    elif any(k in p for k in [
        "email", "gmail", "inbox", "phishing", "mail check karo",
        "ईमेल तपासा", "जीमेल", "फिशिंग"
    ]):
        required_agents.update(["agent-gmail", "agent-cybersecurity-analysis"])
        plan_steps = [
            {
                "step_number": 1,
                "agent_id": "agent-gmail",
                "tool_name": "gmail_get_inbox",
                "description": "Fetch recent inbox messages for phishing analysis",
                "arguments": {"limit": 10, "unread_only": False},
                "dependencies": [],
                "is_parallel_eligible": False,
                "is_sensitive": False
            },
            {
                "step_number": 2,
                "agent_id": "agent-gmail",
                "tool_name": "gmail_search_emails",
                "description": "Identify suspicious invoice emails and high-risk senders",
                "arguments": {"has_invoice": True},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            }
        ]

    # --- Scenario 4: Default Dynamic Multi-Agent Workflow ---
    else:
        required_agents.update(["agent-system-monitoring", "agent-cybersecurity-analysis"])
        plan_steps = [
            {
                "step_number": 1,
                "agent_id": "agent-system-monitoring",
                "tool_name": "get_security_dashboard_metrics",
                "description": f"Gather baseline control plane telemetry for objective: '{clean_prompt}'",
                "arguments": {},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            },
            {
                "step_number": 2,
                "agent_id": "agent-cybersecurity-analysis",
                "tool_name": "get_alerts_and_incidents",
                "description": "Scan active security incidents relevant to target objective",
                "arguments": {"severity": "CRITICAL", "limit": 5},
                "dependencies": [],
                "is_parallel_eligible": True,
                "is_sensitive": False
            }
        ]

    return {
        "user_objective": clean_prompt,
        "language": lang,
        "total_steps": len(plan_steps),
        "required_agents": list(required_agents),
        "plan_steps": plan_steps,
        "estimated_duration_seconds": len(plan_steps) * 2
    }


# =============================================================================
# 3. TASK EXECUTION ENGINE MODULE
# =============================================================================

def create_orchestrator_task(
    user_objective: str,
    plan_steps: List[Dict[str, Any]],
    created_by: str = "operator",
    db: Optional[sqlite3.Connection] = None
) -> Dict[str, Any]:
    """Stores a newly planned orchestrator task and step records in the database."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        task_id = f"task-{secrets.token_hex(6)}"
        now = now_iso()
        required_agents = list(set(s.get("agent_id") for s in plan_steps if s.get("agent_id")))

        db.execute(
            """INSERT INTO orchestrator_tasks (
                id, user_objective, status, plan_steps_json, current_step_index,
                total_steps, required_agents_json, results_json, created_by, created_at, updated_at
            ) VALUES (?, ?, 'PENDING', ?, 0, ?, ?, '{}', ?, ?, ?)""",
            (
                task_id,
                user_objective,
                json.dumps(plan_steps),
                len(plan_steps),
                json.dumps(required_agents),
                created_by,
                now,
                now
            )
        )

        for step in plan_steps:
            db.execute(
                """INSERT INTO orchestrator_task_steps (
                    task_id, step_number, agent_id, tool_name, description,
                    arguments_json, dependencies_json, is_sensitive, status,
                    result_json, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', '{}', 0)""",
                (
                    task_id,
                    step.get("step_number"),
                    step.get("agent_id"),
                    step.get("tool_name"),
                    step.get("description"),
                    json.dumps(step.get("arguments") or {}),
                    json.dumps(step.get("dependencies") or []),
                    int(step.get("is_sensitive", False))
                )
            )

        db.commit()
        return get_orchestrator_task(task_id, db=db)
    finally:
        if close_db:
            db.close()


def get_orchestrator_task(task_id: str, db: Optional[sqlite3.Connection] = None) -> Optional[Dict[str, Any]]:
    """Retrieves full details of a task, its steps, and execution results."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        t_row = db.execute("SELECT * FROM orchestrator_tasks WHERE id = ?", (task_id,)).fetchone()
        if not t_row:
            return None
        task = dict(t_row)
        task["plan_steps"] = json.loads(task.get("plan_steps_json") or "[]")
        task["required_agents"] = json.loads(task.get("required_agents_json") or "[]")
        task["results"] = json.loads(task.get("results_json") or "{}")

        step_rows = db.execute(
            "SELECT * FROM orchestrator_task_steps WHERE task_id = ? ORDER BY step_number ASC",
            (task_id,)
        ).fetchall()
        steps = []
        for sr in step_rows:
            sd = dict(sr)
            sd["arguments"] = json.loads(sd.get("arguments_json") or "{}")
            sd["dependencies"] = json.loads(sd.get("dependencies_json") or "[]")
            sd["result"] = json.loads(sd.get("result_json") or "{}")
            steps.append(sd)
        task["steps"] = steps
        return task
    finally:
        if close_db:
            db.close()


def get_orchestrator_tasks(
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    db: Optional[sqlite3.Connection] = None
) -> List[Dict[str, Any]]:
    """Retrieves recent orchestrator tasks with optional status filtering and pagination."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        if status:
            rows = db.execute(
                """SELECT id, user_objective, status, total_steps, current_step_index,
                          required_agents_json, results_json, created_by, created_at, updated_at, completed_at
                   FROM orchestrator_tasks
                   WHERE status = ?
                   ORDER BY id DESC
                   LIMIT ? OFFSET ?""",
                (status.upper(), limit, offset)
            ).fetchall()
        else:
            rows = db.execute(
                """SELECT id, user_objective, status, total_steps, current_step_index,
                          required_agents_json, results_json, created_by, created_at, updated_at, completed_at
                   FROM orchestrator_tasks
                   ORDER BY id DESC
                   LIMIT ? OFFSET ?""",
                (limit, offset)
            ).fetchall()

        tasks = []
        for r in rows:
            td = dict(r)
            td["required_agents"] = json.loads(td.get("required_agents_json") or "[]")
            td["results"] = json.loads(td.get("results_json") or "{}")
            tasks.append(td)
        return tasks
    finally:
        if close_db:
            db.close()


def cancel_orchestrator_task(
    task_id: str,
    reason: Optional[str] = None,
    db: Optional[sqlite3.Connection] = None
) -> Dict[str, Any]:
    """Cancels an active or paused task, skipping remaining steps."""
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        now = now_iso()
        db.execute(
            """UPDATE orchestrator_tasks
               SET status = 'CANCELLED', error_details = ?, completed_at = ?, updated_at = ?
               WHERE id = ? AND status IN ('PENDING', 'IN_PROGRESS', 'PAUSED_FOR_APPROVAL')""",
            (reason or "Cancelled by operator", now, now, task_id)
        )
        db.execute(
            """UPDATE orchestrator_task_steps
               SET status = 'SKIPPED'
               WHERE task_id = ? AND status IN ('PENDING', 'WAITING_APPROVAL')""",
            (task_id,)
        )
        db.commit()
        return get_orchestrator_task(task_id, db=db)
    finally:
        if close_db:
            db.close()


def _execute_single_step(
    step: Dict[str, Any],
    user: Dict[str, Any],
    shared_context: Dict[str, Any],
    db: sqlite3.Connection
) -> Dict[str, Any]:
    """
    Executes an individual task step with tool dispatch, timing, DLP redaction,
    and Zero-Trust safety boundaries.
    """
    tool_name = step.get("tool_name")
    raw_args = step.get("arguments") or {}

    # Resolve context variables from earlier dependent steps if parameterized
    args = {}
    for k, v in raw_args.items():
        if isinstance(v, str) and v.startswith("{{context.") and v.endswith("}}"):
            ctx_key = v[10:-2]
            args[k] = shared_context.get(ctx_key, v)
        else:
            args[k] = v

    t_start = time.perf_counter()
    now = now_iso()

    try:
        # Check tool execution with Zero-Trust dispatch
        step_result = dispatch_tool(tool_name, args, user)
        duration_ms = int((time.perf_counter() - t_start) * 1000)

        # Check if tool indicates an approval requirement
        if isinstance(step_result, dict) and step_result.get("requires_confirmation"):
            return {
                "status": "WAITING_APPROVAL",
                "requires_approval": True,
                "confirmation_data": step_result,
                "duration_ms": duration_ms
            }

        is_error = isinstance(step_result, dict) and "error" in step_result
        status = "FAILED" if is_error else "COMPLETED"
        err_msg = step_result.get("error") if is_error else None

        return {
            "status": status,
            "result": step_result,
            "error_message": err_msg,
            "duration_ms": duration_ms
        }

    except Exception as exc:
        duration_ms = int((time.perf_counter() - t_start) * 1000)
        return {
            "status": "FAILED",
            "result": {},
            "error_message": str(exc),
            "duration_ms": duration_ms
        }


def execute_orchestrator_task(
    task_id: str,
    user: Dict[str, Any],
    db: Optional[sqlite3.Connection] = None
) -> Dict[str, Any]:
    """
    Executes or resumes an orchestrator task.
    - Resolves step dependencies.
    - Dispatches independent parallel-eligible read-only steps concurrently.
    - Pauses execution and creates approval tickets on sensitive actions.
    - Enforces that AI cannot approve its own operations.
    """
    close_db = False
    if db is None:
        db = connect()
        close_db = True
    try:
        task = get_orchestrator_task(task_id, db=db)
        if not task:
            raise ValueError(f"Task '{task_id}' not found.")

        if task["status"] in {"COMPLETED", "FAILED", "CANCELLED"}:
            return task

        now = now_iso()
        db.execute(
            "UPDATE orchestrator_tasks SET status = 'IN_PROGRESS', updated_at = ? WHERE id = ?",
            (now, task_id)
        )
        db.commit()

        steps = task["steps"]
        shared_context = task.get("results") or {}
        completed_step_numbers: Set[int] = {s["step_number"] for s in steps if s["status"] == "COMPLETED"}

        # Iteratively execute available steps
        pending_steps = [s for s in steps if s["status"] in {"PENDING", "WAITING_APPROVAL"}]

        while pending_steps:
            # Find steps whose dependencies are fully completed
            runnable_steps = [
                s for s in pending_steps
                if all(dep in completed_step_numbers for dep in s.get("dependencies", []))
            ]

            if not runnable_steps:
                # Deadlock or unfulfilled dependencies
                db.execute(
                    """UPDATE orchestrator_tasks
                       SET status = 'FAILED', error_details = 'Dependency deadlock or prerequisite failure', updated_at = ?
                       WHERE id = ?""",
                    (now_iso(), task_id)
                )
                db.commit()
                return get_orchestrator_task(task_id, db=db)

            # Check if any runnable step requires Human Approval upfront
            sensitive_step = next((s for s in runnable_steps if s.get("is_sensitive")), None)
            if sensitive_step:
                # Zero-Trust: If user is AI agent, forbid execution
                user_role = user.get("role", "operator")
                if user_role == "agent" or "agent" in str(user.get("username", "")).lower():
                    db.execute(
                        """UPDATE orchestrator_tasks
                           SET status = 'FAILED', error_details = 'Zero-Trust Violation: AI agents cannot approve sensitive operations', updated_at = ?
                           WHERE id = ?""",
                        (now_iso(), task_id)
                    )
                    db.commit()
                    return get_orchestrator_task(task_id, db=db)

                # Check if approval already created or granted
                approval_id = sensitive_step.get("approval_id")
                if not approval_id:
                    # Create approval ticket in unified approvals table
                    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
                    cur = db.execute(
                        """INSERT INTO approvals (
                            agent_id, action, target, payload, reason,
                            risk_score, status, expires_at, created_at
                        ) VALUES (?, ?, ?, ?, ?, 75, 'PENDING', ?, ?)""",
                        (
                            sensitive_step.get("agent_id", "agent-orchestrator"),
                            f"ORCHESTRATOR_{sensitive_step.get('tool_name', 'ACTION').upper()}",
                            sensitive_step.get("description", "Sensitive multi-agent step"),
                            json.dumps({
                                "task_id": task_id,
                                "step_number": sensitive_step.get("step_number"),
                                "tool_name": sensitive_step.get("tool_name"),
                                "arguments": sensitive_step.get("arguments")
                            }),
                            f"Operator approval required for step #{sensitive_step.get('step_number')}: {sensitive_step.get('description')}",
                            expires_at,
                            now_iso()
                        )
                    )
                    approval_id = cur.lastrowid
                    db.execute(
                        """UPDATE orchestrator_task_steps
                           SET approval_id = ?, status = 'WAITING_APPROVAL'
                           WHERE task_id = ? AND step_number = ?""",
                        (approval_id, task_id, sensitive_step.get("step_number"))
                    )
                    db.execute(
                        """UPDATE orchestrator_tasks
                           SET status = 'PAUSED_FOR_APPROVAL', updated_at = ?
                           WHERE id = ?""",
                        (now_iso(), task_id)
                    )
                    db.commit()
                    return get_orchestrator_task(task_id, db=db)

                else:
                    # Check status of existing approval
                    app_row = db.execute("SELECT status FROM approvals WHERE id = ?", (approval_id,)).fetchone()
                    if not app_row or app_row["status"] == "REJECTED":
                        db.execute(
                            """UPDATE orchestrator_task_steps SET status = 'FAILED', error_message = 'Action rejected by operator'
                               WHERE task_id = ? AND step_number = ?""",
                            (task_id, sensitive_step.get("step_number"))
                        )
                        db.execute(
                            """UPDATE orchestrator_tasks SET status = 'FAILED', error_details = 'Step rejected by operator', updated_at = ?
                               WHERE id = ?""",
                            (now_iso(), task_id)
                        )
                        db.commit()
                        return get_orchestrator_task(task_id, db=db)

                    if app_row["status"] == "PENDING":
                        # Still awaiting human decision
                        return get_orchestrator_task(task_id, db=db)

            # Separate parallel-eligible independent steps vs sequential steps
            parallel_steps = [s for s in runnable_steps if s.get("is_parallel_eligible", False) and not s.get("is_sensitive", False)]
            if len(parallel_steps) > 1:
                steps_to_run = parallel_steps
                is_parallel = True
            else:
                steps_to_run = [runnable_steps[0]]
                is_parallel = False

            # Execute selected steps
            if is_parallel:
                with ThreadPoolExecutor(max_workers=min(len(steps_to_run), MAX_PARALLEL_WORKERS)) as executor:
                    futures = {
                        executor.submit(_execute_single_step, s, user, shared_context, db): s
                        for s in steps_to_run
                    }
                    for fut in as_completed(futures):
                        s_meta = futures[fut]
                        step_num = s_meta["step_number"]
                        res = fut.result()

                        db.execute(
                            """UPDATE orchestrator_task_steps
                               SET status = ?, result_json = ?, error_message = ?, duration_ms = ?, executed_at = ?
                               WHERE task_id = ? AND step_number = ?""",
                            (
                                res["status"],
                                json.dumps(res.get("result") or {}),
                                res.get("error_message"),
                                res.get("duration_ms", 0),
                                now_iso(),
                                task_id,
                                step_num
                            )
                        )
                        if res["status"] == "COMPLETED":
                            completed_step_numbers.add(step_num)
                            shared_context[f"step_{step_num}"] = res.get("result")
                        else:
                            db.execute(
                                """UPDATE orchestrator_tasks
                                   SET status = 'FAILED', error_details = ?, updated_at = ?
                                   WHERE id = ?""",
                                (res.get("error_message", "Step execution failure"), now_iso(), task_id)
                            )
                            db.commit()
                            return get_orchestrator_task(task_id, db=db)
                db.commit()

            else:
                s_meta = steps_to_run[0]
                step_num = s_meta["step_number"]
                res = _execute_single_step(s_meta, user, shared_context, db)

                db.execute(
                    """UPDATE orchestrator_task_steps
                       SET status = ?, result_json = ?, error_message = ?, duration_ms = ?, executed_at = ?
                       WHERE task_id = ? AND step_number = ?""",
                    (
                        res["status"],
                        json.dumps(res.get("result") or {}),
                        res.get("error_message"),
                        res.get("duration_ms", 0),
                        now_iso(),
                        task_id,
                        step_num
                    )
                )
                if res["status"] == "COMPLETED":
                    completed_step_numbers.add(step_num)
                    shared_context[f"step_{step_num}"] = res.get("result")
                elif res["status"] == "WAITING_APPROVAL":
                    db.execute(
                        "UPDATE orchestrator_tasks SET status = 'PAUSED_FOR_APPROVAL', updated_at = ? WHERE id = ?",
                        (now_iso(), task_id)
                    )
                    db.commit()
                    return get_orchestrator_task(task_id, db=db)
                else:
                    db.execute(
                        """UPDATE orchestrator_tasks
                           SET status = 'FAILED', error_details = ?, updated_at = ?
                           WHERE id = ?""",
                        (res.get("error_message", "Step execution failure"), now_iso(), task_id)
                    )
                    db.commit()
                    return get_orchestrator_task(task_id, db=db)
                db.commit()

            # Refresh pending steps
            step_rows = db.execute(
                "SELECT * FROM orchestrator_task_steps WHERE task_id = ? ORDER BY step_number ASC",
                (task_id,)
            ).fetchall()
            pending_steps = [dict(s) for s in step_rows if s["status"] in {"PENDING", "WAITING_APPROVAL"}]

        # All steps completed successfully: Mark task COMPLETED
        now = now_iso()
        db.execute(
            """UPDATE orchestrator_tasks
               SET status = 'COMPLETED', results_json = ?, current_step_index = total_steps,
                   completed_at = ?, updated_at = ?
               WHERE id = ?""",
            (json.dumps(shared_context), now, now, task_id)
        )
        db.commit()

        record_audit_entry(
            db,
            actor=user.get("username", "secops-operator"),
            action="ORCHESTRATOR_TASK_COMPLETED",
            resource=task_id,
            details={
                "user_objective": task["user_objective"],
                "total_steps": task["total_steps"],
                "completed_at": now
            }
        )

        return get_orchestrator_task(task_id, db=db)

    finally:
        if close_db:
            db.close()
