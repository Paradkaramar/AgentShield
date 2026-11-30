"""backend/app/services/workflow_automation.py
Reusable Workflow Automation Engine for Stage 13 Productivity & Governance.
Supported Workflows:
1. DAILY_MORNING_BRIEFING: Calendar + Pending/Overdue Tasks + Unread Emails + Security Alerts -> Daily Priority Plan.
2. MEETING_PREP: Calendar Event + Related Authorized Emails + Agenda + Discussion Questions.
3. FOLLOW_UP_WORKFLOW: Meeting Notes + Explicit Action Items + Follow-Up Reminders + Approval-Gated Email Draft.

Zero-Trust Controls:
- Explicit user consent required before execution (never runs silently).
- Approval gates on any outbound email or external mutation.
- Cancellation, audit logging, and failure recovery.
"""

import json
import secrets
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .calendar_service import get_today_events
from .productivity_service import (
    get_daily_task_summary,
    summarize_unread_emails,
    prepare_meeting_brief,
    _extract_explicit_action_items,
    create_smart_reminder,
    prepare_follow_up_email_approval
)

SUPPORTED_WORKFLOW_TYPES = {
    "DAILY_MORNING_BRIEFING",
    "MEETING_PREP",
    "FOLLOW_UP_WORKFLOW"
}


def run_productivity_workflow(
    user_id: str,
    workflow_type: str,
    params: Optional[Dict[str, Any]] = None,
    user_consent: bool = False,
    trigger_type: str = "MANUAL",
    workflow_id_override: Optional[str] = None
) -> Dict[str, Any]:
    """Executes or stages a productivity workflow with explicit user consent and approval gates."""
    wf_type = (workflow_type or "").strip().upper()
    if wf_type not in SUPPORTED_WORKFLOW_TYPES:
        return {"status": "ERROR", "message": f"Unsupported workflow type '{workflow_type}'."}

    cfg = params or {}
    wf_id = workflow_id_override or f"wf-{secrets.token_hex(6)}"
    now = now_iso()
    title_map = {
        "DAILY_MORNING_BRIEFING": "Daily Morning Briefing",
        "MEETING_PREP": f"Meeting Preparation ({cfg.get('title') or cfg.get('event_id') or 'Upcoming'})",
        "FOLLOW_UP_WORKFLOW": f"Post-Meeting Follow-Up ({cfg.get('recipient') or 'Team'})"
    }
    wf_title = title_map[wf_type]

    if not user_consent:
        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO productivity_workflows (
                       workflow_id, user_id, workflow_type, title, status, user_consent, trigger_type,
                       trigger_config_json, steps_json, result_json, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, 'PENDING_CONSENT', 0, ?, ?, '[]', '{}', ?, ?)""",
                (wf_id, user_id, wf_type, wf_title, trigger_type, json.dumps(cfg), now, now)
            )
        return {
            "status": "CONSENT_REQUIRED",
            "workflow_id": wf_id,
            "workflow_type": wf_type,
            "title": wf_title,
            "message": f"Explicit user consent is required to execute workflow '{wf_title}'."
        }

    # Check if already cancelled
    with connect() as db:
        existing = db.execute("SELECT status FROM productivity_workflows WHERE workflow_id = ? AND user_id = ?", (wf_id, user_id)).fetchone()
        if existing and existing["status"] == "CANCELLED":
            return {"status": "CANCELLED", "workflow_id": wf_id, "message": "Workflow was cancelled."}

        db.execute(
            """INSERT OR REPLACE INTO productivity_workflows (
                   workflow_id, user_id, workflow_type, title, status, user_consent, trigger_type,
                   trigger_config_json, steps_json, result_json, created_at, updated_at
               ) VALUES (?, ?, ?, ?, 'RUNNING', 1, ?, ?, '[]', '{}', ?, ?)""",
            (wf_id, user_id, wf_type, wf_title, trigger_type, json.dumps(cfg), now, now)
        )

    steps_log: List[Dict[str, Any]] = []
    result_payload: Dict[str, Any] = {}
    final_status = "COMPLETED"
    approval_id: Optional[int] = None

    try:
        if wf_type == "DAILY_MORNING_BRIEFING":
            # Step 1: Calendar
            cal_res = get_today_events(user_id, tz_name=cfg.get("timezone", "Asia/Kolkata"))
            steps_log.append({"step": 1, "name": "Summarize Today's Calendar", "status": cal_res.get("status"), "count": cal_res.get("count", 0)})

            # Step 2: Pending & Overdue Tasks
            task_sum = get_daily_task_summary(user_id)
            steps_log.append({"step": 2, "name": "Inspect Pending & Overdue Tasks", "status": "SUCCESS", "pending": task_sum["pending_count"], "overdue": task_sum["overdue_count"]})

            # Step 3: Important Emails
            email_sum = summarize_unread_emails(user_id)
            steps_log.append({"step": 3, "name": "Identify Important Emails", "status": email_sum.get("status"), "unread": email_sum.get("unread_count", 0)})

            # Step 4: Active Cybersecurity Alerts
            with connect() as db:
                open_incs = db.execute("SELECT COUNT(*) FROM incidents WHERE status = 'OPEN'").fetchone()[0]
                pend_apprs = db.execute("SELECT COUNT(*) FROM approvals WHERE status = 'PENDING'").fetchone()[0]
            steps_log.append({"step": 4, "name": "Check AgentShield Security Alerts", "status": "SUCCESS", "open_incidents": open_incs, "pending_approvals": pend_apprs})

            # Step 5: Daily Priority List
            priorities = []
            for t in task_sum.get("overdue_tasks", [])[:3]:
                priorities.append(f"[OVERDUE] {t['task']} ({t['priority']})")
            for t in task_sum.get("pending_tasks", [])[:4]:
                if t["priority"] in {"CRITICAL", "HIGH"}:
                    priorities.append(f"[{t['priority']}] {t['task']}")
            if open_incs > 0:
                priorities.append(f"[SECURITY] Review {open_incs} open AgentShield security incident(s)")

            steps_log.append({"step": 5, "name": "Generate Daily Priority Plan", "status": "SUCCESS", "items": len(priorities)})
            result_payload = {
                "calendar": cal_res,
                "tasks": task_sum,
                "emails": email_sum,
                "security": {"open_incidents": open_incs, "pending_approvals": pend_apprs},
                "daily_priorities": priorities
            }

        elif wf_type == "MEETING_PREP":
            brief = prepare_meeting_brief(user_id, event_id=cfg.get("event_id"), title=cfg.get("title"))
            steps_log.append({"step": 1, "name": "Locate Calendar Event & Related Emails", "status": brief.get("status")})
            steps_log.append({"step": 2, "name": "Generate Agenda & Discussion Questions", "status": "SUCCESS", "meeting_id": brief.get("meeting_id")})
            result_payload = brief

        elif wf_type == "FOLLOW_UP_WORKFLOW":
            meeting_id = cfg.get("meeting_id")
            notes_text = cfg.get("notes", "")
            if meeting_id and not notes_text:
                with connect() as db:
                    m_row = db.execute("SELECT notes, title FROM meeting_records WHERE meeting_id = ? AND user_id = ?", (meeting_id, user_id)).fetchone()
                    if m_row:
                        notes_text = m_row["notes"] or ""
                        if not cfg.get("title"):
                            cfg["title"] = m_row["title"]

            # Step 1: Extract explicit action items
            actions = _extract_explicit_action_items(notes_text)
            steps_log.append({"step": 1, "name": "Extract Explicit Action Items", "status": "SUCCESS", "count": len(actions)})

            # Step 2: Create Follow-Up Reminders
            created_reminders = []
            for act in actions[:5]:
                r_res = create_smart_reminder(user_id, title=f"Follow-up: {act}", due_time="Tomorrow", category="follow_up", priority="HIGH")
                created_reminders.append(r_res)
            steps_log.append({"step": 2, "name": "Create Follow-Up Reminders", "status": "SUCCESS", "count": len(created_reminders)})

            # Step 3: Queue Approval-Gated Follow-Up Email Draft if recipient provided
            recipient = cfg.get("recipient")
            email_appr = None
            if recipient:
                subj = cfg.get("subject") or f"Follow-up: {cfg.get('title', 'Recent Meeting')}"
                body_lines = [f"Hi,\n\nThank you for joining {cfg.get('title', 'our meeting')}. Here are the action items captured:"]
                for idx, a in enumerate(actions, 1):
                    body_lines.append(f"{idx}. {a}")
                if not actions:
                    body_lines.append("- Please let us know if there are additional notes to share.")
                body_lines.append("\nBest regards,\nAgentShield Operator")
                email_appr = prepare_follow_up_email_approval(user_id, recipient, subj, "\n".join(body_lines))
                approval_id = email_appr.get("approval_id")
                final_status = "WAITING_APPROVAL"
                steps_log.append({"step": 3, "name": "Queue Follow-Up Email for Approval", "status": "WAITING_APPROVAL", "approval_id": approval_id})
            else:
                steps_log.append({"step": 3, "name": "Skip Email Dispatch (No Recipient)", "status": "SKIPPED"})

            result_payload = {
                "extracted_action_items": actions,
                "reminders_created": created_reminders,
                "email_approval": email_appr
            }

        done_at = now_iso() if final_status == "COMPLETED" else None
        with connect() as db:
            # Ensure it wasn't cancelled concurrently
            cur_row = db.execute("SELECT status FROM productivity_workflows WHERE workflow_id = ?", (wf_id,)).fetchone()
            if cur_row and cur_row["status"] == "CANCELLED":
                return {"status": "CANCELLED", "workflow_id": wf_id}

            db.execute(
                """UPDATE productivity_workflows
                   SET status = ?, steps_json = ?, result_json = ?, approval_id = ?, updated_at = ?, completed_at = ?
                   WHERE workflow_id = ?""",
                (final_status, json.dumps(steps_log), json.dumps(result_payload), approval_id, now_iso(), done_at, wf_id)
            )
            record_audit_entry(db, user_id, "PRODUCTIVITY_WORKFLOW_EXECUTED", f"workflow:{wf_id}", {"type": wf_type, "status": final_status})

    except Exception as exc:
        with connect() as db:
            db.execute(
                "UPDATE productivity_workflows SET status = 'FAILED', error_message = ?, updated_at = ? WHERE workflow_id = ?",
                (str(exc), now_iso(), wf_id)
            )
        return {"status": "FAILED", "workflow_id": wf_id, "error": str(exc)}

    return {
        "status": final_status,
        "workflow_id": wf_id,
        "workflow_type": wf_type,
        "title": wf_title,
        "steps": steps_log,
        "approval_id": approval_id,
        "result": result_payload
    }


def cancel_productivity_workflow(workflow_id: str, user_id: str) -> Dict[str, Any]:
    """Cancels a pending, staged, or waiting productivity workflow."""
    with connect() as db:
        row = db.execute("SELECT * FROM productivity_workflows WHERE workflow_id = ? AND user_id = ?", (workflow_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND", "error": f"Workflow '{workflow_id}' not found."}
        if row["status"] in {"COMPLETED", "CANCELLED"}:
            return {"status": row["status"], "workflow_id": workflow_id, "message": f"Workflow is already {row['status']}."}

        db.execute(
            "UPDATE productivity_workflows SET status = 'CANCELLED', updated_at = ? WHERE workflow_id = ? AND user_id = ?",
            (now_iso(), workflow_id, user_id)
        )
        record_audit_entry(db, user_id, "PRODUCTIVITY_WORKFLOW_CANCELLED", f"workflow:{workflow_id}", {})

    return {"status": "CANCELLED", "workflow_id": workflow_id, "message": f"Workflow '{workflow_id}' cancelled."}


def list_productivity_workflows(user_id: str, limit: int = 25) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM productivity_workflows WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["steps"] = json.loads(d.pop("steps_json", "[]"))
            d["result"] = json.loads(d.pop("result_json", "{}"))
            d["trigger_config"] = json.loads(d.pop("trigger_config_json", "{}"))
            d["user_consent"] = bool(d["user_consent"])
            out.append(d)
        return out
