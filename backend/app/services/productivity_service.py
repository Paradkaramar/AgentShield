"""backend/app/services/productivity_service.py
Stage 13 Productivity Engine:
- Smart Timezone-Aware & Recurring Reminders with Duplicate Prevention & Notification History
- Enhanced Personal Task Management (Critical/High/Medium/Low, Deadlines, Progress, Confirm-Delete)
- Meeting Intelligence (Briefings from Calendar + Authorized Emails, Notes, Action Item Extraction)
- Email Productivity Layer (Reusing AgentShield Gmail Service & Approvals)
"""

import re
import json
import hashlib
import secrets
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .calendar_service import get_schedule_range, search_calendar_events, _resolve_tz

VALID_PRIORITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_RECURRENCES = {"NONE", "DAILY", "WEEKLY", "MONTHLY"}


def _normalize_priority(priority: Optional[str]) -> str:
    p = (priority or "MEDIUM").strip().upper()
    if p == "NORMAL":
        return "MEDIUM"
    return p if p in VALID_PRIORITIES else "MEDIUM"


def _compute_reminder_dedup_hash(user_id: str, title: str, due_time: str) -> str:
    norm = f"{user_id.strip().lower()}::{title.strip().lower()}::{(due_time or '').strip().lower()}"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:24]


def _parse_due_to_utc_iso(due_time: Optional[str], tz_name: str = "Asia/Kolkata", remind_before_minutes: int = 0) -> Optional[str]:
    """Converts a due_time string (ISO or HH:MM) to timezone-aware UTC ISO string."""
    if not due_time:
        return None
    clean = due_time.strip()
    tz = _resolve_tz(tz_name)
    now_local = datetime.now(tz)

    dt: Optional[datetime] = None
    # Try ISO format
    try:
        parsed = datetime.fromisoformat(clean.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        dt = parsed
    except Exception:
        # Try HH:MM or "7 PM" / "19:00"
        m24 = re.match(r"^(\d{1,2}):(\d{2})$", clean)
        m12 = re.match(r"^(\d{1,2})(?::(\d{2}))?\s*(am|pm)$", clean, re.IGNORECASE)
        if m24:
            hr, mn = int(m24.group(1)), int(m24.group(2))
            dt = now_local.replace(hour=min(23, hr), minute=min(59, mn), second=0, microsecond=0)
            if dt <= now_local:
                dt += timedelta(days=1)
        elif m12:
            hr = int(m12.group(1))
            mn = int(m12.group(2) or 0)
            ampm = m12.group(3).lower()
            if ampm == "pm" and hr < 12:
                hr += 12
            elif ampm == "am" and hr == 12:
                hr = 0
            dt = now_local.replace(hour=hr, minute=mn, second=0, microsecond=0)
            if dt <= now_local:
                dt += timedelta(days=1)

    if dt is None:
        return None

    if remind_before_minutes and remind_before_minutes > 0:
        dt = dt - timedelta(minutes=remind_before_minutes)

    return dt.astimezone(timezone.utc).isoformat()


# ==========================================
# 1. Smart Reminder System & Notifications
# ==========================================

def create_smart_reminder(
    user_id: str,
    title: str,
    due_time: Optional[str] = None,
    timezone_name: str = "Asia/Kolkata",
    recurrence_rule: str = "NONE",
    category: str = "general",
    remind_before_minutes: int = 0,
    priority: str = "MEDIUM"
) -> Dict[str, Any]:
    """Creates a persistent, timezone-aware reminder with duplicate prevention."""
    clean_title = (title or "").strip()
    if not clean_title:
        return {"error": "Reminder title cannot be empty."}

    rec = (recurrence_rule or "NONE").strip().upper()
    if rec not in VALID_RECURRENCES:
        rec = "NONE"

    prio = _normalize_priority(priority)
    due_label = (due_time or "Soon").strip()
    dedup_hash = _compute_reminder_dedup_hash(user_id, clean_title, due_label)
    next_trigger_iso = _parse_due_to_utc_iso(due_time, timezone_name, remind_before_minutes)
    now = now_iso()

    with connect() as db:
        # Duplicate prevention check among active reminders
        existing = db.execute(
            "SELECT * FROM jarvis_reminders WHERE user_id = ? AND dedup_hash = ? AND completed = 0 AND status != 'CANCELLED'",
            (user_id, dedup_hash)
        ).fetchone()
        if existing:
            d = dict(existing)
            return {
                "status": "DUPLICATE_PREVENTED",
                "duplicate": True,
                "id": d["id"],
                "title": d["title"],
                "due_time": d["due_time"],
                "message": f"Active reminder '{clean_title}' for '{due_label}' already exists (#{d['id']})."
            }

        cursor = db.execute(
            """INSERT INTO jarvis_reminders (
                   user_id, title, due_time, priority, completed, created_at,
                   recurrence_rule, timezone, category, remind_before_minutes, next_trigger_at, dedup_hash, status
               ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE')""",
            (
                user_id, clean_title, due_label, prio, now,
                rec, timezone_name, category, remind_before_minutes, next_trigger_iso, dedup_hash
            )
        )
        rem_id = cursor.lastrowid
        record_audit_entry(db, user_id, "SMART_REMINDER_CREATED", f"reminder:{rem_id}", {"title": clean_title, "recurrence": rec, "tz": timezone_name})

    return {
        "status": "CREATED",
        "duplicate": False,
        "id": rem_id,
        "title": clean_title,
        "due_time": due_label,
        "timezone": timezone_name,
        "recurrence_rule": rec,
        "category": category,
        "remind_before_minutes": remind_before_minutes,
        "next_trigger_at": next_trigger_iso,
        "priority": prio,
        "created_at": now
    }


def list_smart_reminders(user_id: str, include_completed: bool = False) -> List[Dict[str, Any]]:
    with connect() as db:
        q = "SELECT * FROM jarvis_reminders WHERE user_id = ? AND status != 'CANCELLED'"
        if not include_completed:
            q += " AND completed = 0"
        q += " ORDER BY id DESC LIMIT 100"
        return [dict(r) for r in db.execute(q, (user_id,)).fetchall()]


def update_smart_reminder(
    reminder_id: int,
    user_id: str,
    title: Optional[str] = None,
    due_time: Optional[str] = None,
    recurrence_rule: Optional[str] = None,
    priority: Optional[str] = None,
    status: Optional[str] = None
) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM jarvis_reminders WHERE id = ? AND user_id = ?", (reminder_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND", "error": f"Reminder #{reminder_id} not found."}
        cur = dict(row)

        new_title = title.strip() if title else cur["title"]
        new_due = due_time.strip() if due_time else cur["due_time"]
        new_rec = recurrence_rule.upper() if recurrence_rule and recurrence_rule.upper() in VALID_RECURRENCES else cur.get("recurrence_rule", "NONE")
        new_prio = _normalize_priority(priority) if priority else cur["priority"]
        new_status = status.upper() if status else cur.get("status", "ACTIVE")
        new_completed = 1 if new_status in {"COMPLETED", "CANCELLED"} else cur["completed"]
        next_trig = _parse_due_to_utc_iso(new_due, cur.get("timezone", "Asia/Kolkata"), cur.get("remind_before_minutes", 0)) if due_time else cur.get("next_trigger_at")

        db.execute(
            """UPDATE jarvis_reminders
               SET title = ?, due_time = ?, recurrence_rule = ?, priority = ?, status = ?, completed = ?, next_trigger_at = ?
               WHERE id = ? AND user_id = ?""",
            (new_title, new_due, new_rec, new_prio, new_status, new_completed, next_trig, reminder_id, user_id)
        )
    return {"status": "UPDATED", "id": reminder_id, "title": new_title, "reminder_status": new_status}


def evaluate_due_reminders(user_id: str, now_utc_iso: Optional[str] = None) -> Dict[str, Any]:
    """Evaluates due reminders safely (restart-safe), creates notification entries, and advances recurring reminders."""
    now_dt = datetime.fromisoformat(now_utc_iso.replace("Z", "+00:00")) if now_utc_iso else datetime.now(timezone.utc)
    now_str = now_dt.isoformat()
    triggered = []

    with connect() as db:
        rows = db.execute(
            """SELECT * FROM jarvis_reminders
               WHERE user_id = ? AND completed = 0 AND status = 'ACTIVE' AND next_trigger_at IS NOT NULL""",
            (user_id,)
        ).fetchall()

        for r in rows:
            try:
                trig_dt = datetime.fromisoformat(r["next_trigger_at"].replace("Z", "+00:00"))
            except Exception:
                continue

            if trig_dt <= now_dt:
                # Prevent duplicate notification for same trigger timestamp
                already = db.execute(
                    "SELECT id FROM reminder_notifications WHERE reminder_id = ? AND user_id = ? AND delivered_at >= ?",
                    (r["id"], user_id, r["next_trigger_at"])
                ).fetchone()
                if already:
                    continue

                msg = f"Reminder Due ({r['priority']}): {r['title']} [Scheduled: {r['due_time']}]"
                cur = db.execute(
                    """INSERT INTO reminder_notifications (reminder_id, user_id, title, message, status, delivered_at)
                       VALUES (?, ?, ?, ?, 'DELIVERED', ?)""",
                    (r["id"], user_id, r["title"], msg, now_str)
                )
                notif_id = cur.lastrowid

                rec = (r["recurrence_rule"] or "NONE").upper()
                if rec == "DAILY":
                    next_dt = (trig_dt + timedelta(days=1)).isoformat()
                    db.execute("UPDATE jarvis_reminders SET next_trigger_at = ?, last_triggered_at = ? WHERE id = ?", (next_dt, now_str, r["id"]))
                elif rec == "WEEKLY":
                    next_dt = (trig_dt + timedelta(weeks=1)).isoformat()
                    db.execute("UPDATE jarvis_reminders SET next_trigger_at = ?, last_triggered_at = ? WHERE id = ?", (next_dt, now_str, r["id"]))
                elif rec == "MONTHLY":
                    next_dt = (trig_dt + timedelta(days=30)).isoformat()
                    db.execute("UPDATE jarvis_reminders SET next_trigger_at = ?, last_triggered_at = ? WHERE id = ?", (next_dt, now_str, r["id"]))
                else:
                    db.execute("UPDATE jarvis_reminders SET completed = 1, status = 'TRIGGERED', last_triggered_at = ? WHERE id = ?", (now_str, r["id"]))

                triggered.append({
                    "notification_id": notif_id,
                    "reminder_id": r["id"],
                    "title": r["title"],
                    "message": msg,
                    "recurrence_rule": rec,
                    "delivered_at": now_str
                })

    return {"status": "SUCCESS", "evaluated_at": now_str, "triggered_count": len(triggered), "notifications": triggered}


def list_reminder_notifications(user_id: str, limit: int = 30) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM reminder_notifications WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit)
        ).fetchall()
        return [dict(r) for r in rows]


def acknowledge_notification(notification_id: int, user_id: str) -> Dict[str, Any]:
    with connect() as db:
        res = db.execute(
            "UPDATE reminder_notifications SET status = 'ACKNOWLEDGED', acknowledged_at = ? WHERE id = ? AND user_id = ?",
            (now_iso(), notification_id, user_id)
        )
        if res.rowcount == 0:
            return {"status": "NOT_FOUND"}
    return {"status": "ACKNOWLEDGED", "id": notification_id}


# ==========================================
# 2. Task Management System
# ==========================================

def create_task(
    user_id: str,
    title: str,
    priority: str = "MEDIUM",
    deadline: Optional[str] = None,
    category: str = "general",
    description: str = ""
) -> Dict[str, Any]:
    clean_task = (title or "").strip()
    if not clean_task:
        return {"error": "Task title cannot be empty."}

    prio = _normalize_priority(priority)
    now = now_iso()

    with connect() as db:
        cur = db.execute(
            """INSERT INTO jarvis_todos (user_id, task, completed, priority, created_at, category, deadline, progress_percent, description, updated_at)
               VALUES (?, ?, 0, ?, ?, ?, ?, 0, ?, ?)""",
            (user_id, clean_task, prio, now, category, deadline, description, now)
        )
        t_id = cur.lastrowid
    return {
        "id": t_id,
        "task": clean_task,
        "priority": prio,
        "category": category,
        "deadline": deadline,
        "progress_percent": 0,
        "description": description,
        "completed": False,
        "created_at": now
    }


def update_task(
    task_id: int,
    user_id: str,
    title: Optional[str] = None,
    priority: Optional[str] = None,
    deadline: Optional[str] = None,
    category: Optional[str] = None,
    progress_percent: Optional[int] = None,
    completed: Optional[bool] = None,
    description: Optional[str] = None
) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM jarvis_todos WHERE id = ? AND user_id = ?", (task_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND", "error": f"Task #{task_id} not found."}
        cur = dict(row)

        new_task = title.strip() if title else cur["task"]
        new_prio = _normalize_priority(priority) if priority else cur["priority"]
        new_deadline = deadline if deadline is not None else cur.get("deadline")
        new_cat = category if category is not None else cur.get("category", "general")
        new_prog = max(0, min(100, int(progress_percent))) if progress_percent is not None else cur.get("progress_percent", 0)
        new_comp = (1 if completed else 0) if completed is not None else cur["completed"]
        if completed is True:
            new_prog = 100
        elif new_prog == 100 and completed is None:
            new_comp = 1
        new_desc = description if description is not None else cur.get("description", "")
        now = now_iso()

        db.execute(
            """UPDATE jarvis_todos
               SET task = ?, priority = ?, deadline = ?, category = ?, progress_percent = ?, completed = ?, description = ?, updated_at = ?
               WHERE id = ? AND user_id = ?""",
            (new_task, new_prio, new_deadline, new_cat, new_prog, new_comp, new_desc, now, task_id, user_id)
        )
    return {
        "status": "UPDATED",
        "id": task_id,
        "task": new_task,
        "priority": new_prio,
        "progress_percent": new_prog,
        "completed": bool(new_comp)
    }


def delete_task(task_id: int, user_id: str, confirmed: bool = False) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM jarvis_todos WHERE id = ? AND user_id = ?", (task_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND", "error": f"Task #{task_id} not found."}
        task_name = row["task"]

    if not confirmed:
        return {
            "status": "CONFIRMATION_REQUIRED",
            "requires_confirmation": True,
            "action_type": "DELETE_TASK",
            "task_id": task_id,
            "message": f"Confirmation required to permanently delete task '{task_name}' (#{task_id})."
        }

    with connect() as db:
        db.execute("DELETE FROM jarvis_todos WHERE id = ? AND user_id = ?", (task_id, user_id))
        record_audit_entry(db, user_id, "PERSONAL_TASK_DELETED", f"task:{task_id}", {"task": task_name})
    return {"status": "DELETED", "id": task_id}


def search_tasks(
    user_id: str,
    query: Optional[str] = None,
    priority: Optional[str] = None,
    category: Optional[str] = None,
    include_completed: bool = True
) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM jarvis_todos WHERE user_id = ?"
        params: List[Any] = [user_id]
        if not include_completed:
            sql += " AND completed = 0"
        if priority and priority.upper() in VALID_PRIORITIES:
            sql += " AND UPPER(priority) = ?"
            params.append(priority.upper())
        if category:
            sql += " AND LOWER(category) = ?"
            params.append(category.lower())
        if query:
            q_like = f"%{query.strip()}%"
            sql += " AND (task LIKE ? OR description LIKE ?)"
            params.extend([q_like, q_like])

        sql += """ ORDER BY completed ASC,
                   CASE UPPER(priority)
                       WHEN 'CRITICAL' THEN 1
                       WHEN 'HIGH' THEN 2
                       WHEN 'MEDIUM' THEN 3
                       WHEN 'NORMAL' THEN 3
                       ELSE 4
                   END, id DESC LIMIT 100"""
        rows = db.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["completed"] = bool(d["completed"])
            out.append(d)
        return out


def get_daily_task_summary(user_id: str) -> Dict[str, Any]:
    tasks = search_tasks(user_id, include_completed=True)
    now_dt = datetime.now(timezone.utc)
    pending = [t for t in tasks if not t["completed"]]
    completed = [t for t in tasks if t["completed"]]
    overdue = []
    for t in pending:
        dl = t.get("deadline")
        if dl:
            try:
                dl_dt = datetime.fromisoformat(dl.replace("Z", "+00:00"))
                if dl_dt.tzinfo is None:
                    dl_dt = dl_dt.replace(tzinfo=timezone.utc)
                if dl_dt < now_dt:
                    overdue.append(t)
            except Exception:
                pass

    return {
        "total_tasks": len(tasks),
        "pending_count": len(pending),
        "completed_count": len(completed),
        "overdue_count": len(overdue),
        "critical_count": sum(1 for t in pending if str(t.get("priority", "")).upper() == "CRITICAL"),
        "high_count": sum(1 for t in pending if str(t.get("priority", "")).upper() == "HIGH"),
        "pending_tasks": pending[:15],
        "overdue_tasks": overdue
    }


# ==========================================
# 3. Meeting Intelligence
# ==========================================

def _extract_explicit_action_items(notes_text: str) -> List[str]:
    """Extracts explicit action items strictly from provided meeting notes without fabrication."""
    if not notes_text:
        return []
    actions = []
    for line in notes_text.splitlines():
        stripped = line.strip()
        if re.match(r"^(?:TODO|ACTION|ACTION ITEM|FOLLOW[- ]?UP|\-\s*\[\s*\])\s*[:\-]?\s*(.+)", stripped, re.IGNORECASE):
            cleaned = re.sub(r"^(?:TODO|ACTION|ACTION ITEM|FOLLOW[- ]?UP|\-\s*\[\s*\])\s*[:\-]?\s*", "", stripped, flags=re.IGNORECASE).strip()
            if cleaned:
                actions.append(cleaned)
    return actions


def prepare_meeting_brief(
    user_id: str,
    event_id: Optional[str] = None,
    title: Optional[str] = None
) -> Dict[str, Any]:
    """Prepares a structured meeting brief from real calendar event + matching authorized Gmail threads."""
    ev_data = None
    if event_id:
        with connect() as db:
            r = db.execute("SELECT * FROM calendar_events WHERE event_id = ? AND user_id = ?", (event_id, user_id)).fetchone()
            if r:
                ev_data = dict(r)
    elif title:
        search_res = search_calendar_events(user_id, title)
        if search_res.get("events"):
            ev_data = search_res["events"][0]

    target_title = ev_data["title"] if ev_data else (title or "Upcoming Meeting")
    keywords = [w for w in re.findall(r"[a-zA-Z0-9]{4,}", target_title.lower()) if w not in {"meeting", "sync", "call", "with"}]

    # Search relevant authorized Gmail emails safely
    related_emails = []
    with connect() as db:
        email_rows = db.execute(
            "SELECT id, sender, sender_name, subject, snippet, internal_date, ai_summary FROM gmail_emails_cache ORDER BY internal_date DESC LIMIT 30"
        ).fetchall()
        for er in email_rows:
            hay = f"{er['subject']} {er['snippet']} {er['sender']}".lower()
            if not keywords or any(kw in hay for kw in keywords):
                related_emails.append(dict(er))
            if len(related_emails) >= 4:
                break

    agenda_lines = [
        f"1. Review objectives for: {target_title}",
        "2. Align on status updates and blockers from recent correspondence",
        "3. Confirm deliverables, owners, and next steps"
    ]
    if related_emails:
        agenda_lines.insert(2, f"   - Context from {len(related_emails)} related email thread(s): '{related_emails[0]['subject']}'")

    brief_id = f"meet-{secrets.token_hex(6)}"
    now = now_iso()
    agenda_text = "\n".join(agenda_lines)
    meeting_time = ev_data["start_time"] if ev_data else now

    with connect() as db:
        db.execute(
            """INSERT INTO meeting_records (
                   meeting_id, user_id, event_id, title, meeting_time, agenda, notes, action_items_json,
                   participant_consent, transcription_enabled, transcription_status, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, '', '[]', 0, 0, 'DISABLED', ?, ?)""",
            (brief_id, user_id, ev_data["event_id"] if ev_data else None, target_title, meeting_time, agenda_text, now, now)
        )

    return {
        "status": "PREPARED",
        "meeting_id": brief_id,
        "title": target_title,
        "event": ev_data,
        "agenda": agenda_text,
        "related_emails": related_emails,
        "suggested_questions": [
            f"What are the primary milestones and risks for {target_title}?",
            "Which action items require immediate ownership this week?"
        ],
        "transcription_status": "DISABLED (Explicit participant consent required before enabling audio capture)"
    }


def save_meeting_notes(
    user_id: str,
    meeting_id: Optional[str] = None,
    title: Optional[str] = None,
    notes: str = "",
    participant_consent: bool = False,
    transcription_enabled: bool = False
) -> Dict[str, Any]:
    """Saves meeting notes, extracts explicit action items only, and enforces audio consent barriers."""
    if transcription_enabled and not participant_consent:
        return {
            "status": "CONSENT_REQUIRED",
            "error": "Audio transcription cannot be enabled without explicit participant consent (participant_consent=True)."
        }

    actions = _extract_explicit_action_items(notes)
    now = now_iso()
    trans_status = "ACTIVE_WITH_CONSENT" if (transcription_enabled and participant_consent) else "DISABLED"

    with connect() as db:
        if meeting_id:
            row = db.execute("SELECT * FROM meeting_records WHERE meeting_id = ? AND user_id = ?", (meeting_id, user_id)).fetchone()
            if not row:
                return {"status": "NOT_FOUND", "error": f"Meeting '{meeting_id}' not found."}
            db.execute(
                """UPDATE meeting_records
                   SET notes = ?, action_items_json = ?, participant_consent = ?, transcription_enabled = ?, transcription_status = ?, updated_at = ?
                   WHERE meeting_id = ? AND user_id = ?""",
                (notes, json.dumps(actions), 1 if participant_consent else 0, 1 if transcription_enabled else 0, trans_status, now, meeting_id, user_id)
            )
            m_id = meeting_id
            m_title = row["title"]
        else:
            m_id = f"meet-{secrets.token_hex(6)}"
            m_title = title or "Recorded Meeting Notes"
            db.execute(
                """INSERT INTO meeting_records (
                       meeting_id, user_id, title, meeting_time, agenda, notes, action_items_json,
                       participant_consent, transcription_enabled, transcription_status, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)""",
                (m_id, user_id, m_title, now, notes, json.dumps(actions), 1 if participant_consent else 0, 1 if transcription_enabled else 0, trans_status, now, now)
            )

    return {
        "status": "SAVED",
        "meeting_id": m_id,
        "title": m_title,
        "extracted_action_items": actions,
        "transcription_status": trans_status
    }


def list_meeting_records(user_id: str, limit: int = 25) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM meeting_records WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?",
            (user_id, limit)
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["action_items"] = json.loads(d.pop("action_items_json", "[]"))
            d["participant_consent"] = bool(d["participant_consent"])
            d["transcription_enabled"] = bool(d["transcription_enabled"])
            out.append(d)
        return out


# ==========================================
# 4. Email Productivity (Reusing Gmail Service)
# ==========================================

def summarize_unread_emails(user_id: str, limit: int = 15) -> Dict[str, Any]:
    """Summarizes and categorizes unread emails from authorized connected Gmail accounts."""
    with connect() as db:
        acc_count = db.execute("SELECT COUNT(*) FROM gmail_accounts WHERE is_connected = 1").fetchone()[0]
        if acc_count == 0:
            return {
                "status": "AUTHORIZATION_REQUIRED",
                "connected": False,
                "message": "No Gmail account connected. Authorize Gmail via OAuth 2.0 in Gmail Security first.",
                "unread_count": 0,
                "emails": []
            }

        rows = db.execute(
            """SELECT id, thread_id, account_email, sender, sender_name, subject, snippet, internal_date,
                      is_important, priority, phishing_verdict, phishing_risk_score, ai_summary, labels_json
               FROM gmail_emails_cache
               WHERE is_unread = 1
               ORDER BY internal_date DESC LIMIT ?""",
            (limit,)
        ).fetchall()

    emails = []
    categories: Dict[str, int] = {"CRITICAL_OR_HIGH": 0, "SECURITY_ALERT": 0, "IMPORTANT": 0, "STANDARD": 0}
    for r in rows:
        d = dict(r)
        verdict = d.get("phishing_verdict", "SAFE")
        prio = str(d.get("priority", "NORMAL")).upper()
        if verdict in {"SUSPICIOUS", "PHISHING"}:
            cat = "SECURITY_ALERT"
        elif prio in {"CRITICAL", "HIGH"}:
            cat = "CRITICAL_OR_HIGH"
        elif d.get("is_important"):
            cat = "IMPORTANT"
        else:
            cat = "STANDARD"
        categories[cat] += 1
        d["category"] = cat
        emails.append(d)

    return {
        "status": "SUCCESS",
        "connected": True,
        "unread_count": len(emails),
        "categories": categories,
        "important_emails": [e for e in emails if e["category"] in {"CRITICAL_OR_HIGH", "IMPORTANT", "SECURITY_ALERT"}],
        "emails": emails
    }


def search_emails_natural_language(query: str, limit: int = 15) -> Dict[str, Any]:
    """Searches cached authorized emails using natural language keywords."""
    tokens = [t.lower() for t in re.findall(r"[a-zA-Z0-9@._-]{3,}", query or "") if t.lower() not in {"find", "show", "emails", "about", "from", "with", "regarding"}]
    with connect() as db:
        rows = db.execute(
            """SELECT id, thread_id, sender, sender_name, subject, snippet, internal_date, priority, phishing_verdict, ai_summary
               FROM gmail_emails_cache ORDER BY internal_date DESC LIMIT 100"""
        ).fetchall()

    matched = []
    for r in rows:
        hay = f"{r['sender']} {r['sender_name'] or ''} {r['subject']} {r['snippet'] or ''}".lower()
        if not tokens or any(tok in hay for tok in tokens):
            matched.append(dict(r))
        if len(matched) >= limit:
            break

    return {"status": "SUCCESS", "query": query, "count": len(matched), "emails": matched}


def prepare_follow_up_email_approval(
    user_id: str,
    recipient: str,
    subject: str,
    body: str,
    account_email: Optional[str] = None
) -> Dict[str, Any]:
    """Prepares a follow-up draft and queues an explicit human-in-the-loop approval before sending."""
    if not recipient or "@" not in recipient:
        return {"status": "ERROR", "message": "Valid recipient email address required."}

    now = now_iso()
    draft_id = f"draft-{secrets.token_hex(6)}"
    action_uuid = f"act-{secrets.token_hex(6)}"

    with connect() as db:
        acc_row = db.execute("SELECT email_address FROM gmail_accounts WHERE is_connected = 1 LIMIT 1").fetchone()
        resolved_account = account_email or (acc_row["email_address"] if acc_row else "authorized_gmail")

        params_payload = {
            "draft_id": draft_id,
            "account_email": resolved_account,
            "recipient": recipient,
            "subject": subject,
            "body": body
        }
        cur = db.execute(
            """INSERT INTO approvals (
                   agent_id, action, target, payload, reason, risk_score, status, created_at
               ) VALUES (?, 'GMAIL_SEND_EMAIL', ?, ?, ?, 70, 'PENDING', ?)""",
            (
                "amoja-gmail-agent",
                recipient,
                json.dumps(params_payload),
                f"Follow-up email draft prepared for '{recipient}' with subject '{subject}'.",
                now
            )
        )
        appr_id = cur.lastrowid

        db.execute(
            """INSERT INTO gmail_actions (
                   action_uuid, action_type, account_email, params_json, requires_approval,
                   approval_id, status, created_at
               ) VALUES (?, 'send_email', ?, ?, 1, ?, 'PENDING_APPROVAL', ?)""",
            (action_uuid, resolved_account, json.dumps(params_payload), appr_id, now)
        )
        record_audit_entry(db, user_id, "EMAIL_FOLLOWUP_APPROVAL_QUEUED", f"approval:{appr_id}", {"recipient": recipient, "subject": subject, "draft_id": draft_id})

    return {
        "status": "APPROVAL_REQUIRED",
        "requires_approval": True,
        "approval_id": appr_id,
        "action_uuid": action_uuid,
        "draft_id": draft_id,
        "recipient": recipient,
        "subject": subject,
        "body_preview": body,
        "message": f"Follow-up email to '{recipient}' saved as draft and queued for Human-in-the-Loop approval (Ticket #{appr_id}). It will NOT be sent automatically."
    }
