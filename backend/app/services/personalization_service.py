"""backend/app/services/personalization_service.py
Stage 15 User-Controlled Personalization Engine for AgentShield + AMOJA AI.
Features:
- Preferred language, response style, AI provider & model, enabled agents
- Notification preferences & quiet hours window
- Automation preferences, user-defined goals & frequently used commands
- Privacy controls: master off-switch, strict credential/DLP block, no sensitive personal attribute inference
"""

import re
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..engines.dlp import scan_payload_dlp
from ..jarvis.jarvis_memory import get_user_preferences, save_user_preferences

FORBIDDEN_PERSONAL_KEYS = {
    "password", "passcode", "pin", "api_key", "apikey", "secret", "token",
    "private_key", "ssn", "aadhaar", "pan_number", "credit_card", "bank_account",
    "religion", "caste", "political_affiliation", "medical_history", "biometric"
}

ALLOWED_RESPONSE_STYLES = {"concise", "balanced", "detailed", "technical"}


def _contains_forbidden_secret_or_pii(data: Any) -> Optional[str]:
    """Ensures no passwords, API keys, private credentials, or sensitive personal traits are saved."""
    if isinstance(data, dict):
        for k, v in data.items():
            kl = str(k).lower().strip()
            if any(fk in kl for fk in FORBIDDEN_PERSONAL_KEYS):
                return f"Privacy Policy Violation: Field '{k}' is forbidden from personalization storage."
            nested = _contains_forbidden_secret_or_pii(v)
            if nested:
                return nested
    elif isinstance(data, list):
        for item in data:
            nested = _contains_forbidden_secret_or_pii(item)
            if nested:
                return nested
    elif isinstance(data, str) and data.strip():
        dlp = scan_payload_dlp(data)
        if dlp.get("has_violations"):
            return "Privacy Policy Violation: Credential, API key, token, or sensitive PII detected and blocked."
        if re.search(r"(password\s*[:=]\s*\S+|sk-[a-zA-Z0-9_-]{12,}|ghp_[a-zA-Z0-9]{15,})", data, re.IGNORECASE):
            return "Privacy Policy Violation: Credential pattern detected and blocked from memory."
    return None


def get_personalization_profile(user_id: str) -> Dict[str, Any]:
    """Retrieves the user's personalization profile, initializing defaults from existing preferences."""
    with connect() as db:
        row = db.execute(
            "SELECT * FROM user_personalization_profiles WHERE user_id = ?",
            (user_id,)
        ).fetchone()
        if row:
            return {
                "user_id": row["user_id"],
                "personalization_enabled": bool(row["personalization_enabled"]),
                "preferred_language": row["preferred_language"],
                "response_style": row["response_style"],
                "preferred_ai_provider": row["preferred_ai_provider"],
                "preferred_model": row["preferred_model"],
                "enabled_agents": json.loads(row["enabled_agents_json"] or "[]"),
                "frequently_used_commands": json.loads(row["frequently_used_commands_json"] or "[]"),
                "notification_prefs": json.loads(row["notification_prefs_json"] or "{}"),
                "quiet_hours_start": row["quiet_hours_start"],
                "quiet_hours_end": row["quiet_hours_end"],
                "automation_prefs": json.loads(row["automation_prefs_json"] or "{}"),
                "user_goals": json.loads(row["user_goals_json"] or "[]"),
                "updated_at": row["updated_at"]
            }

        # Sync baseline defaults cleanly from existing JarvisPreferences & orchestrator_agents
        jprefs = get_user_preferences(user_id)
        agent_rows = db.execute("SELECT id FROM orchestrator_agents WHERE enabled = 1").fetchall()
        default_agents = [r["id"] for r in agent_rows] if agent_rows else ["agent-windows-laptop", "agent-cybersecurity-analysis"]
        now = now_iso()

        profile = {
            "user_id": user_id,
            "personalization_enabled": True,
            "preferred_language": getattr(jprefs.default_language, "value", str(jprefs.default_language)),
            "response_style": "balanced",
            "preferred_ai_provider": jprefs.ai_mode or "auto",
            "preferred_model": jprefs.selected_local_model or "qwen2.5:3b",
            "enabled_agents": default_agents,
            "frequently_used_commands": [],
            "notification_prefs": {
                "proactive_alerts": True,
                "security_advisories": True,
                "task_reminders": True,
                "quiet_hours_enabled": False
            },
            "quiet_hours_start": "22:00",
            "quiet_hours_end": "07:00",
            "automation_prefs": {
                "max_concurrent_tasks": 2,
                "require_explicit_consent": True,
                "auto_pause_on_battery_saver": True
            },
            "user_goals": [],
            "updated_at": now
        }
        db.execute(
            """INSERT INTO user_personalization_profiles (
                   user_id, personalization_enabled, preferred_language, response_style,
                   preferred_ai_provider, preferred_model, enabled_agents_json,
                   frequently_used_commands_json, notification_prefs_json, quiet_hours_start,
                   quiet_hours_end, automation_prefs_json, user_goals_json, updated_at
               ) VALUES (?, 1, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, '[]', ?)""",
            (
                user_id,
                profile["preferred_language"],
                profile["response_style"],
                profile["preferred_ai_provider"],
                profile["preferred_model"],
                json.dumps(profile["enabled_agents"]),
                json.dumps(profile["notification_prefs"]),
                profile["quiet_hours_start"],
                profile["quiet_hours_end"],
                json.dumps(profile["automation_prefs"]),
                now
            )
        )
        return profile


def update_personalization_profile(user_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
    """Updates personalization profile with strict privacy/DLP inspection."""
    violation = _contains_forbidden_secret_or_pii(updates)
    if violation:
        with connect() as db:
            record_audit_entry(db, user_id, "PERSONALIZATION_BLOCKED_SENSITIVE_DATA", "personalization", {"reason": violation})
        return {"status": "BLOCKED", "message": violation}

    current = get_personalization_profile(user_id)

    if "personalization_enabled" in updates:
        current["personalization_enabled"] = bool(updates["personalization_enabled"])
    if "preferred_language" in updates and updates["preferred_language"]:
        current["preferred_language"] = str(updates["preferred_language"]).lower()[:16]
    if "response_style" in updates and updates["response_style"]:
        style = str(updates["response_style"]).lower().strip()
        if style in ALLOWED_RESPONSE_STYLES:
            current["response_style"] = style
    if "preferred_ai_provider" in updates and updates["preferred_ai_provider"]:
        current["preferred_ai_provider"] = str(updates["preferred_ai_provider"]).lower()[:32]
    if "preferred_model" in updates and updates["preferred_model"]:
        current["preferred_model"] = str(updates["preferred_model"])[:64]
    if "enabled_agents" in updates and isinstance(updates["enabled_agents"], list):
        # Validate against verified orchestrator_agents only
        with connect() as db:
            valid_ids = {r["id"] for r in db.execute("SELECT id FROM orchestrator_agents").fetchall()}
        if valid_ids:
            current["enabled_agents"] = [a for a in updates["enabled_agents"] if a in valid_ids]
        else:
            current["enabled_agents"] = [str(a) for a in updates["enabled_agents"]][:20]
    if "notification_prefs" in updates and isinstance(updates["notification_prefs"], dict):
        current["notification_prefs"].update(updates["notification_prefs"])
    if "quiet_hours_start" in updates and re.match(r"^\d{2}:\d{2}$", str(updates["quiet_hours_start"])):
        current["quiet_hours_start"] = str(updates["quiet_hours_start"])
    if "quiet_hours_end" in updates and re.match(r"^\d{2}:\d{2}$", str(updates["quiet_hours_end"])):
        current["quiet_hours_end"] = str(updates["quiet_hours_end"])
    if "automation_prefs" in updates and isinstance(updates["automation_prefs"], dict):
        merged_auto = {**current["automation_prefs"], **updates["automation_prefs"]}
        # Enforce bounded laptop concurrency (1..4) and mandatory consent
        merged_auto["max_concurrent_tasks"] = max(1, min(4, int(merged_auto.get("max_concurrent_tasks", 2))))
        merged_auto["require_explicit_consent"] = True
        current["automation_prefs"] = merged_auto
    if "user_goals" in updates and isinstance(updates["user_goals"], list):
        current["user_goals"] = [str(g)[:140] for g in updates["user_goals"][:15] if str(g).strip()]

    now = now_iso()
    current["updated_at"] = now

    with connect() as db:
        db.execute(
            """INSERT INTO user_personalization_profiles (
                   user_id, personalization_enabled, preferred_language, response_style,
                   preferred_ai_provider, preferred_model, enabled_agents_json,
                   frequently_used_commands_json, notification_prefs_json, quiet_hours_start,
                   quiet_hours_end, automation_prefs_json, user_goals_json, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                   personalization_enabled=excluded.personalization_enabled,
                   preferred_language=excluded.preferred_language,
                   response_style=excluded.response_style,
                   preferred_ai_provider=excluded.preferred_ai_provider,
                   preferred_model=excluded.preferred_model,
                   enabled_agents_json=excluded.enabled_agents_json,
                   frequently_used_commands_json=excluded.frequently_used_commands_json,
                   notification_prefs_json=excluded.notification_prefs_json,
                   quiet_hours_start=excluded.quiet_hours_start,
                   quiet_hours_end=excluded.quiet_hours_end,
                   automation_prefs_json=excluded.automation_prefs_json,
                   user_goals_json=excluded.user_goals_json,
                   updated_at=excluded.updated_at""",
            (
                user_id,
                1 if current["personalization_enabled"] else 0,
                current["preferred_language"],
                current["response_style"],
                current["preferred_ai_provider"],
                current["preferred_model"],
                json.dumps(current["enabled_agents"]),
                json.dumps(current["frequently_used_commands"]),
                json.dumps(current["notification_prefs"]),
                current["quiet_hours_start"],
                current["quiet_hours_end"],
                json.dumps(current["automation_prefs"]),
                json.dumps(current["user_goals"]),
                now
            )
        )
        record_audit_entry(db, user_id, "PERSONALIZATION_UPDATED", "personalization", {"enabled": current["personalization_enabled"]})

    # Keep JarvisPreferences synchronized
    try:
        from ..jarvis.jarvis_schemas import JarvisLanguage
        jprefs = get_user_preferences(user_id)
        if current["preferred_language"] in {"en", "hi", "mr", "hinglish", "auto"}:
            jprefs.default_language = JarvisLanguage(current["preferred_language"])
        if current["preferred_ai_provider"] in {"local", "online", "auto"}:
            jprefs.ai_mode = current["preferred_ai_provider"]
        jprefs.selected_local_model = current["preferred_model"]
        save_user_preferences(user_id, jprefs)
    except Exception:
        pass

    return {"status": "UPDATED", "profile": current}


def reset_personalization_profile(user_id: str) -> Dict[str, Any]:
    """Deletes stored personalization history/goals and resets defaults cleanly."""
    with connect() as db:
        db.execute("DELETE FROM user_personalization_profiles WHERE user_id = ?", (user_id,))
        record_audit_entry(db, user_id, "PERSONALIZATION_RESET", "personalization", {})
    return {"status": "RESET", "profile": get_personalization_profile(user_id)}


def record_command_usage(user_id: str, command_label: str) -> None:
    """Tracks frequently used commands strictly when personalization is enabled."""
    if not command_label or _contains_forbidden_secret_or_pii(command_label):
        return
    prof = get_personalization_profile(user_id)
    if not prof.get("personalization_enabled", True):
        return

    freq: List[Dict[str, Any]] = list(prof.get("frequently_used_commands") or [])
    clean_cmd = command_label.strip()[:80]
    found = next((item for item in freq if item.get("command") == clean_cmd), None)
    if found:
        found["count"] = int(found.get("count", 0)) + 1
        found["last_used"] = now_iso()
    else:
        freq.append({"command": clean_cmd, "count": 1, "last_used": now_iso()})
    freq.sort(key=lambda x: x.get("count", 0), reverse=True)
    freq = freq[:10]

    with connect() as db:
        db.execute(
            "UPDATE user_personalization_profiles SET frequently_used_commands_json = ?, updated_at = ? WHERE user_id = ?",
            (json.dumps(freq), now_iso(), user_id)
        )


def is_in_quiet_hours(user_id: str, check_time_hhmm: Optional[str] = None) -> bool:
    """Checks whether the user has quiet hours enabled and current/given HH:MM falls inside quiet hours."""
    prof = get_personalization_profile(user_id)
    nprefs = prof.get("notification_prefs", {})
    if not nprefs.get("quiet_hours_enabled", False):
        return False

    start_s = prof.get("quiet_hours_start", "22:00")
    end_s = prof.get("quiet_hours_end", "07:00")
    try:
        sh, sm = [int(x) for x in start_s.split(":")]
        eh, em = [int(x) for x in end_s.split(":")]
        if check_time_hhmm:
            ch, cm = [int(x) for x in check_time_hhmm.split(":")]
        else:
            now_dt = datetime.now()
            ch, cm = now_dt.hour, now_dt.minute
    except Exception:
        return False

    cur_mins = ch * 60 + cm
    start_mins = sh * 60 + sm
    end_mins = eh * 60 + em

    if start_mins == end_mins:
        return False
    if start_mins < end_mins:
        return start_mins <= cur_mins < end_mins
    # Overnight window (e.g., 22:00 to 07:00)
    return cur_mins >= start_mins or cur_mins < end_mins
