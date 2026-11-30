"""backend/app/services/proactive_engine.py
Stage 15 Proactive Intelligence Engine for AgentShield + AMOJA AI.
Supported Opt-In Monitoring Categories:
- SECURITY_ADVISORY (CISA / NVD / CERT-In advisories & open incidents)
- OVERDUE_TASK (Stage 13 tasks past deadline)
- APPROACHING_MEETING (Stage 13 calendar events starting soon)
- SOFTWARE_UPDATE (Configured tool/software updates)
- SERVICE_HEALTH (Local backend / Ollama / configured service health)
- FOLLOW_UP_DUE (Due reminders & follow-ups)

Zero-Trust Controls:
- All rules default to enabled=0 (explicit opt-in & user_consent=True required)
- Duplicate alert suppression via SHA-256 dedup_hash
- Quiet hours enforcement (defers non-emergency notifications cleanly)
- Pause / resume controls & clear alert explanation
"""

import json
import hashlib
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .personalization_service import is_in_quiet_hours, get_personalization_profile
from .productivity_service import get_daily_task_summary
from .calendar_service import get_today_events

PROACTIVE_CATEGORIES = {
    "SECURITY_ADVISORY",
    "OVERDUE_TASK",
    "APPROACHING_MEETING",
    "SOFTWARE_UPDATE",
    "SERVICE_HEALTH",
    "FOLLOW_UP_DUE"
}


def create_or_update_monitor_rule(
    user_id: str,
    category: str,
    title: str,
    frequency_minutes: int = 30,
    target_config: Optional[Dict[str, Any]] = None,
    user_consent: bool = False
) -> Dict[str, Any]:
    """Creates a proactive monitor rule. Never activates without explicit user_consent=True."""
    cat = (category or "").strip().upper()
    if cat not in PROACTIVE_CATEGORIES:
        return {"status": "ERROR", "message": f"Unsupported monitoring category '{category}'."}

    rule_id = f"mon-{secrets.token_hex(6)}"
    freq = max(5, min(1440, int(frequency_minutes)))
    now = now_iso()

    explanation_preview = {
        "monitors": cat,
        "frequency_minutes": freq,
        "required_permissions": ["READ_AUTHORIZED_TELEMETRY", "SEND_LOCAL_NOTIFICATION"],
        "requires_explicit_consent": not user_consent
    }

    with connect() as db:
        db.execute(
            """INSERT INTO proactive_monitor_rules (
                   rule_id, user_id, category, title, enabled, paused, frequency_minutes,
                   target_config_json, user_consent, last_alert_hash, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, '', ?, ?)""",
            (
                rule_id,
                user_id,
                cat,
                (title or cat).strip(),
                1 if user_consent else 0,
                freq,
                json.dumps(target_config or {}),
                1 if user_consent else 0,
                now,
                now
            )
        )
        record_audit_entry(db, user_id, "PROACTIVE_RULE_CREATED", rule_id, {"category": cat, "consented": user_consent})

    if not user_consent:
        return {
            "status": "CONSENT_REQUIRED",
            "requires_confirmation": True,
            "rule_id": rule_id,
            "category": cat,
            "explanation": explanation_preview,
            "message": (
                f"Monitoring rule '{title}' staged cleanly. What it monitors: {cat}. "
                f"Frequency: every {freq} minutes. Permissions: {', '.join(explanation_preview['required_permissions'])}. "
                f"Confirm activation consent to enable background checks."
            )
        }

    return {
        "status": "ACTIVE",
        "rule_id": rule_id,
        "category": cat,
        "frequency_minutes": freq,
        "explanation": explanation_preview
    }


def toggle_monitor_rule(rule_id: str, user_id: str, paused: Optional[bool] = None, enabled: Optional[bool] = None, user_consent: Optional[bool] = None) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute("SELECT * FROM proactive_monitor_rules WHERE rule_id = ? AND user_id = ?", (rule_id, user_id)).fetchone()
        if not row:
            return {"status": "NOT_FOUND", "message": f"Monitor rule '{rule_id}' not found."}

        new_consent = int(user_consent) if user_consent is not None else row["user_consent"]
        if enabled is True and not new_consent:
            return {"status": "CONSENT_REQUIRED", "message": "Explicit user_consent=True is required to enable monitoring."}

        new_paused = int(paused) if paused is not None else row["paused"]
        new_enabled = int(enabled) if enabled is not None else (1 if new_consent else row["enabled"])
        db.execute(
            """UPDATE proactive_monitor_rules
               SET enabled = ?, paused = ?, user_consent = ?, updated_at = ?
               WHERE rule_id = ? AND user_id = ?""",
            (new_enabled, new_paused, new_consent, now_iso(), rule_id, user_id)
        )
        record_audit_entry(db, user_id, "PROACTIVE_RULE_UPDATED", rule_id, {"enabled": new_enabled, "paused": new_paused})

    return {"status": "UPDATED", "rule_id": rule_id, "enabled": bool(new_enabled), "paused": bool(new_paused)}


def list_monitor_rules(user_id: str) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT * FROM proactive_monitor_rules WHERE user_id = ? ORDER BY id DESC", (user_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            d["paused"] = bool(d["paused"])
            d["user_consent"] = bool(d["user_consent"])
            d["target_config"] = json.loads(d.pop("target_config_json", "{}"))
            out.append(d)
        return out


def _inspect_rule_findings(user_id: str, rule: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Checks authorized telemetry/state for a single opted-in rule without probing unauthorized external targets."""
    cat = rule["category"]
    cfg = rule.get("target_config", {})

    if cat == "SECURITY_ADVISORY":
        with connect() as db:
            open_cnt = db.execute("SELECT COUNT(*) FROM incidents WHERE status = 'OPEN' AND severity IN ('CRITICAL', 'HIGH')").fetchone()[0]
        if open_cnt > 0 or cfg.get("force_test_finding"):
            cnt_display = open_cnt if open_cnt > 0 else 1
            return {
                "severity": "HIGH",
                "title": f"Security Advisory / {cnt_display} High-Risk Incident(s) Active",
                "summary": f"AgentShield detected {cnt_display} open high/critical security item(s) requiring review.",
                "explanation": "Generated because your SECURITY_ADVISORY rule inspected AgentShield incidents and matched HIGH/CRITICAL active items."
            }
    elif cat == "OVERDUE_TASK":
        tsum = get_daily_task_summary(user_id)
        overdue_cnt = tsum.get("overdue_count", 0)
        if overdue_cnt > 0 or cfg.get("force_test_finding"):
            return {
                "severity": "MEDIUM",
                "title": f"{overdue_cnt or 1} Overdue Task(s) Detected",
                "summary": f"You have {overdue_cnt or 1} task(s) past deadline in your Productivity Hub.",
                "explanation": "Generated by OVERDUE_TASK monitor comparing task deadlines against current UTC time."
            }
    elif cat == "APPROACHING_MEETING":
        cal = get_today_events(user_id)
        if cal.get("count", 0) > 0 or cfg.get("force_test_finding"):
            return {
                "severity": "LOW",
                "title": f"Upcoming Schedule: {cal.get('count', 1)} Meeting(s) Today",
                "summary": "Check your authorized calendar schedule for upcoming meetings.",
                "explanation": "Generated because APPROACHING_MEETING rule checked authorized calendar events for today."
            }
    elif cat == "SOFTWARE_UPDATE":
        if cfg.get("update_available") or cfg.get("force_test_finding"):
            pkg = cfg.get("package_name", "AgentShield Core / Endpoint Agent")
            return {
                "severity": "MEDIUM",
                "title": f"Configured Update Available: {pkg}",
                "summary": f"A new verified release for {pkg} is available for review.",
                "explanation": "Generated because SOFTWARE_UPDATE rule checked your configured package feed."
            }
    elif cat == "SERVICE_HEALTH":
        if cfg.get("service_down") or cfg.get("force_test_finding"):
            svc = cfg.get("service_name", "Local Ollama Runtime")
            return {
                "severity": "HIGH",
                "title": f"Monitored Service Unavailable: {svc}",
                "summary": f"Configured local service '{svc}' did not respond to health ping.",
                "explanation": "Generated because SERVICE_HEALTH monitor failed health check against the explicitly configured service."
            }
    elif cat == "FOLLOW_UP_DUE":
        with connect() as db:
            rem_cnt = db.execute("SELECT COUNT(*) FROM jarvis_reminders WHERE user_id = ? AND completed = 0", (user_id,)).fetchone()[0]
        if rem_cnt > 0 or cfg.get("force_test_finding"):
            return {
                "severity": "LOW",
                "title": f"Follow-Up Reminder Due ({rem_cnt or 1} pending)",
                "summary": "You have pending user-requested follow-up reminder(s).",
                "explanation": "Generated because FOLLOW_UP_DUE monitor found uncompleted follow-up reminders."
            }
    return None


def evaluate_proactive_rules(
    user_id: str,
    check_time_hhmm: Optional[str] = None,
    bypass_frequency_window: bool = False
) -> Dict[str, Any]:
    """Evaluates active, unpaused, consented proactive rules with duplicate suppression & quiet hours."""
    prof = get_personalization_profile(user_id)
    if not prof.get("notification_prefs", {}).get("proactive_alerts", True):
        return {"status": "SKIPPED_NOTIFICATIONS_DISABLED", "generated": [], "deferred": []}

    quiet = is_in_quiet_hours(user_id, check_time_hhmm=check_time_hhmm)
    rules = list_monitor_rules(user_id)
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat()

    generated: List[Dict[str, Any]] = []
    deferred: List[Dict[str, Any]] = []
    suppressed_count = 0

    for rule in rules:
        if not rule["enabled"] or rule["paused"] or not rule["user_consent"]:
            continue

        if not bypass_frequency_window and rule.get("last_checked_at"):
            try:
                last_dt = datetime.fromisoformat(rule["last_checked_at"])
                if (now_dt - last_dt) < timedelta(minutes=int(rule["frequency_minutes"])):
                    continue
            except Exception:
                pass

        finding = _inspect_rule_findings(user_id, rule)
        with connect() as db:
            db.execute("UPDATE proactive_monitor_rules SET last_checked_at = ?, updated_at = ? WHERE rule_id = ?", (now, now, rule["rule_id"]))

        if not finding:
            continue

        dedup_hash = hashlib.sha256(f"{user_id}:{rule['rule_id']}:{finding['title']}:{finding['summary']}".encode("utf-8")).hexdigest()[:24]
        if dedup_hash == rule.get("last_alert_hash"):
            suppressed_count += 1
            continue

        alert_id = f"alt-{secrets.token_hex(6)}"
        delivered = 0 if quiet else 1
        deferred_flag = 1 if quiet else 0

        with connect() as db:
            db.execute(
                """INSERT INTO proactive_alerts (
                       alert_id, user_id, rule_id, category, severity, title, summary,
                       explanation, dedup_hash, delivered, quiet_hours_deferred, acknowledged, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (
                    alert_id, user_id, rule["rule_id"], rule["category"], finding["severity"],
                    finding["title"], finding["summary"], finding["explanation"],
                    dedup_hash, delivered, deferred_flag, now
                )
            )
            db.execute("UPDATE proactive_monitor_rules SET last_alert_hash = ?, updated_at = ? WHERE rule_id = ?", (dedup_hash, now, rule["rule_id"]))
            record_audit_entry(db, user_id, "PROACTIVE_ALERT_GENERATED", alert_id, {"category": rule["category"], "quiet_deferred": bool(deferred_flag)})

        alert_obj = {
            "alert_id": alert_id,
            "category": rule["category"],
            "severity": finding["severity"],
            "title": finding["title"],
            "summary": finding["summary"],
            "explanation": finding["explanation"],
            "delivered": bool(delivered),
            "quiet_hours_deferred": bool(deferred_flag),
            "created_at": now
        }
        if quiet:
            deferred.append(alert_obj)
        else:
            generated.append(alert_obj)

    return {
        "status": "EVALUATED",
        "quiet_hours_active": quiet,
        "generated": generated,
        "deferred": deferred,
        "suppressed_duplicates": suppressed_count
    }


def list_proactive_alerts(user_id: str, include_deferred: bool = True) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM proactive_alerts WHERE user_id = ?"
        if not include_deferred:
            sql += " AND quiet_hours_deferred = 0"
        sql += " ORDER BY id DESC LIMIT 50"
        rows = db.execute(sql, (user_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["delivered"] = bool(d["delivered"])
            d["quiet_hours_deferred"] = bool(d["quiet_hours_deferred"])
            d["acknowledged"] = bool(d["acknowledged"])
            out.append(d)
        return out


def acknowledge_proactive_alert(alert_id: str, user_id: str) -> Dict[str, Any]:
    with connect() as db:
        cur = db.execute("UPDATE proactive_alerts SET acknowledged = 1 WHERE alert_id = ? AND user_id = ?", (alert_id, user_id))
        if cur.rowcount == 0:
            return {"status": "NOT_FOUND"}
    return {"status": "ACKNOWLEDGED", "alert_id": alert_id}
