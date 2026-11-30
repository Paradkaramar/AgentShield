"""backend/app/services/intelligence_center_service.py
Stage 25 AMOJA Proactive AI Intelligence & Personal Assistant Service.
Composes existing AgentShield modules (live_intelligence, proactive_engine,
productivity_service, calendar_service, jarvis_memory, text_to_speech) without duplication.
"""

import base64
import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..jarvis.live_intelligence import (
    defend_untrusted_content,
    fetch_ai_tech_intelligence,
    fetch_categorized_news,
    fetch_cybersecurity_intelligence,
)
from ..jarvis.speech_formatter import format_text_for_natural_speech
from ..jarvis.text_to_speech import local_tts_engine
from .calendar_service import get_today_events
from .productivity_service import get_daily_task_summary, list_smart_reminders
from .proactive_engine import evaluate_proactive_rules, list_proactive_alerts


DEFAULT_INTEL_PREFS: Dict[str, Any] = {
    "briefing_time": "08:30",
    "interests": ["cybersecurity", "ai", "windows"],
    "notification_categories": {
        "CRITICAL_SECURITY": True,
        "RELEVANT_CVE": True,
        "TECH_UPDATES": True,
        "REMINDERS_DEADLINES": True,
        "AGENTSHIELD_INCIDENTS": True,
    },
    "preferred_language": "en",
    "spoken_briefing_enabled": True,
}


def validate_and_normalize_timestamp(raw_ts: Optional[str]) -> Dict[str, Any]:
    """Validates external timestamps; flags malformed or future dates cleanly."""
    if not raw_ts or not str(raw_ts).strip():
        return {"timestamp": None, "valid": False, "status": "MISSING_TIMESTAMP"}
    s = str(raw_ts).strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if (dt - now).total_seconds() > 3600:
            return {"timestamp": dt.isoformat(), "valid": False, "status": "FUTURE_TIMESTAMP_ANOMALY"}
        return {"timestamp": dt.isoformat(), "valid": True, "status": "VALID"}
    except Exception:
        return {"timestamp": None, "valid": False, "status": "INVALID_TIMESTAMP"}


def get_intelligence_preferences(user_id: str) -> Dict[str, Any]:
    with connect() as db:
        row = db.execute(
            "SELECT preferences_json FROM jarvis_preferences WHERE user_id = ?",
            (f"intel::{user_id}",),
        ).fetchone()
    if not row:
        return dict(DEFAULT_INTEL_PREFS)
    try:
        saved = json.loads(row["preferences_json"] or "{}")
        merged = dict(DEFAULT_INTEL_PREFS)
        merged.update(saved)
        return merged
    except Exception:
        return dict(DEFAULT_INTEL_PREFS)


def save_intelligence_preferences(user_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
    current = get_intelligence_preferences(user_id)
    if "briefing_time" in patch and isinstance(patch["briefing_time"], str):
        current["briefing_time"] = patch["briefing_time"].strip()[:10]
    if "interests" in patch and isinstance(patch["interests"], list):
        current["interests"] = [str(x).strip().lower() for x in patch["interests"][:20] if str(x).strip()]
    if "notification_categories" in patch and isinstance(patch["notification_categories"], dict):
        cats = dict(current.get("notification_categories", {}))
        for k, v in patch["notification_categories"].items():
            if k in DEFAULT_INTEL_PREFS["notification_categories"]:
                cats[k] = bool(v)
        current["notification_categories"] = cats
    if "preferred_language" in patch and patch["preferred_language"] in {"en", "hi", "mr", "hinglish"}:
        current["preferred_language"] = patch["preferred_language"]
    if "spoken_briefing_enabled" in patch:
        current["spoken_briefing_enabled"] = bool(patch["spoken_briefing_enabled"])

    now = now_iso()
    with connect() as db:
        db.execute(
            """INSERT INTO jarvis_preferences (user_id, preferences_json, updated_at)
               VALUES (?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET
                 preferences_json = excluded.preferences_json,
                 updated_at = excluded.updated_at""",
            (f"intel::{user_id}", json.dumps(current), now),
        )
        record_audit_entry(
            db,
            actor=user_id,
            action="INTELLIGENCE_PREFS_UPDATED",
            resource=f"intel_prefs:{user_id}",
            details={"briefing_time": current["briefing_time"]},
        )
    return current


def _sanitize_feed_item(item: Dict[str, Any], default_source: str, confidence: float) -> Dict[str, Any]:
    title_raw = str(item.get("title") or item.get("cveID") or item.get("summary") or "Untitled Update")
    desc_raw = str(item.get("description") or item.get("shortDescription") or item.get("snippet") or "")
    clean_title, inj1 = defend_untrusted_content(title_raw)
    clean_desc, inj2 = defend_untrusted_content(desc_raw)
    ts_check = validate_and_normalize_timestamp(item.get("published_at") or item.get("dateAdded") or item.get("timestamp"))
    return {
        "title": clean_title,
        "summary": clean_desc,
        "source": str(item.get("source") or default_source),
        "url": item.get("url") or item.get("link") or "",
        "published_at": ts_check["timestamp"],
        "timestamp_status": ts_check["status"],
        "confidence": round(confidence, 2),
        "sanitized_injection": inj1 or inj2,
    }


def collect_live_intelligence_feed() -> Dict[str, Any]:
    """Aggregates real cybersecurity, CVE, and AI/tech intelligence without fabrication."""
    cyber_items: List[Dict[str, Any]] = []
    news_items: List[Dict[str, Any]] = []
    errors: List[str] = []
    stale_sources: List[str] = []

    try:
        cyber_res = fetch_cybersecurity_intelligence()
        if cyber_res.get("stale") or cyber_res.get("is_stale"):
            stale_sources.append("CISA_KEV_CVE")
        for adv in (cyber_res.get("advisories") or cyber_res.get("vulnerabilities") or [])[:8]:
            cyber_items.append(_sanitize_feed_item(adv, "CISA / NVD", 0.92))
    except Exception as exc:
        errors.append(f"Cyber advisory feed unavailable: {type(exc).__name__}")

    try:
        ai_res = fetch_ai_tech_intelligence()
        if ai_res.get("stale") or ai_res.get("is_stale"):
            stale_sources.append("AI_TECH_FEED")
        for art in (ai_res.get("articles") or ai_res.get("items") or [])[:6]:
            news_items.append(_sanitize_feed_item(art, "AI & Tech RSS", 0.80))
    except Exception as exc:
        errors.append(f"AI/Tech feed unavailable: {type(exc).__name__}")

    try:
        cat_res = fetch_categorized_news(category="technology", freshness="week")
        if cat_res.get("stale") or cat_res.get("is_stale"):
            stale_sources.append("TECH_NEWS")
        for art in (cat_res.get("articles") or [])[:5]:
            news_items.append(_sanitize_feed_item(art, "Technology News", 0.78))
    except Exception as exc:
        errors.append(f"General tech news unavailable: {type(exc).__name__}")

    return {
        "retrieved_at": now_iso(),
        "cybersecurity_alerts": cyber_items,
        "ai_and_tech_news": news_items,
        "stale_sources": stale_sources,
        "source_errors": errors,
        "is_partial": len(errors) > 0,
    }


def generate_personalized_briefing(
    user_id: str,
    language: Optional[str] = None,
    include_audio: bool = False,
) -> Dict[str, Any]:
    prefs = get_intelligence_preferences(user_id)
    lang = language or prefs.get("preferred_language", "en")
    feed = collect_live_intelligence_feed()
    task_summary = get_daily_task_summary(user_id)
    reminders = list_smart_reminders(user_id, include_completed=False)
    raw_cal = get_today_events(user_id)
    calendar_events = raw_cal.get("events", []) if isinstance(raw_cal, dict) else (raw_cal if isinstance(raw_cal, list) else [])

    with connect() as db:
        open_incidents = db.execute(
            "SELECT id, incident_number, title, severity, status, created_at FROM incidents WHERE status != 'CLOSED' ORDER BY id DESC LIMIT 5"
        ).fetchall()
        gmail_connected = db.execute("SELECT COUNT(*) FROM gmail_accounts WHERE is_connected = 1").fetchone()[0] > 0

    inc_list = [dict(r) for r in open_incidents]
    pending_tasks = task_summary.get("pending_count", 0)
    cyber_count = len(feed["cybersecurity_alerts"])
    news_count = len(feed["ai_and_tech_news"])

    if lang == "hi":
        headline = (
            f"दैनिक सुरक्षा और उत्पादकता ब्रीफिंग: {len(inc_list)} सक्रिय घटनाएँ, "
            f"{cyber_count} साइबर सलाह, {pending_tasks} लंबित कार्य, और {len(reminders)} रिमाइंडर।"
        )
    elif lang == "mr":
        headline = (
            f"दैनिक सुरक्षा आणि कार्य ब्रीफिंग: {len(inc_list)} सक्रिय घटना, "
            f"{cyber_count} सायबर सूचना, {pending_tasks} प्रलंबित कामे, आणि {len(reminders)} स्मरणपत्रे."
        )
    elif lang == "hinglish":
        headline = (
            f"Daily Security & Productivity Briefing: {len(inc_list)} open incidents, "
            f"{cyber_count} cyber advisories, {pending_tasks} pending tasks, aur {len(reminders)} reminders."
        )
    else:
        headline = (
            f"Daily Security & Productivity Briefing: {len(inc_list)} open incidents, "
            f"{cyber_count} cybersecurity advisories, {pending_tasks} pending tasks, and {len(reminders)} upcoming reminders."
        )

    audio_payload = None
    if include_audio and prefs.get("spoken_briefing_enabled", True):
        spoken = format_text_for_natural_speech(headline)
        tts_res = local_tts_engine.synthesize_with_metadata(text=spoken, language=lang)
        audio_payload = {
            "audio_base64": base64.b64encode(tts_res["audio_bytes"]).decode("ascii"),
            "format": "wav",
            "provider_used": tts_res["provider_used"],
            "fallback_used": tts_res["fallback_used"],
        }

    return {
        "generated_at": now_iso(),
        "briefing_time": prefs["briefing_time"],
        "language": lang,
        "headline": headline,
        "cybersecurity_updates": feed["cybersecurity_alerts"][:5],
        "ai_and_tech_news": feed["ai_and_tech_news"][:5],
        "system_security_alerts": inc_list,
        "tasks_summary": task_summary,
        "upcoming_reminders": reminders[:5],
        "calendar_events": calendar_events[:5],
        "external_oauth_status": {"gmail_connected": gmail_connected},
        "stale_sources": feed["stale_sources"],
        "source_errors": feed["source_errors"],
        "spoken_audio": audio_payload,
    }


def generate_context_aware_suggestions(user_id: str) -> List[Dict[str, Any]]:
    """Generates non-destructive, approval-aware suggestions from incidents, tasks, and interests."""
    suggestions: List[Dict[str, Any]] = []
    task_summary = get_daily_task_summary(user_id)
    if task_summary.get("overdue_count", 0) > 0:
        suggestions.append({
            "suggestion_id": f"sug-{secrets.token_hex(4)}",
            "category": "PRODUCTIVITY",
            "title": "Review Overdue Personal Tasks",
            "reason": f"You have {task_summary['overdue_count']} overdue task(s) needing prioritization.",
            "recommended_action": "task_daily_summary",
            "requires_approval": False,
        })

    with connect() as db:
        crit = db.execute(
            "SELECT incident_number, title, severity FROM incidents WHERE status != 'CLOSED' AND severity IN ('CRITICAL', 'HIGH') ORDER BY id DESC LIMIT 2"
        ).fetchall()
    for row in crit:
        suggestions.append({
            "suggestion_id": f"sug-{secrets.token_hex(4)}",
            "category": "SECURITY_INCIDENT",
            "title": f"Investigate {row['severity']} Incident {row['incident_number']}",
            "reason": str(row["title"]),
            "recommended_action": "defense_stage_mitigation",
            "requires_approval": True,
        })

    if not suggestions:
        suggestions.append({
            "suggestion_id": f"sug-{secrets.token_hex(4)}",
            "category": "INTELLIGENCE",
            "title": "Review Daily Cybersecurity & AI Briefing",
            "reason": "Keep up to date with verified advisories and scheduled tasks.",
            "recommended_action": "workflow_run_automation",
            "requires_approval": False,
        })
    return suggestions


def evaluate_stage25_notifications(user_id: str, category: str, title: str, message: str, severity: str = "MEDIUM") -> Dict[str, Any]:
    """Dispatches a deduplicated notification only if the user opted in to that category."""
    prefs = get_intelligence_preferences(user_id)
    cat = category.upper()
    cats = prefs.get("notification_categories", {})
    if not cats.get(cat, False):
        return {"status": "SKIPPED_BY_PREFERENCE", "category": cat}

    dedup_hash = hashlib.sha256(f"{user_id}:{cat}:{title.strip().lower()}".encode("utf-8")).hexdigest()[:24]
    with connect() as db:
        existing = db.execute(
            "SELECT alert_id FROM proactive_alerts WHERE user_id = ? AND dedup_hash = ?",
            (user_id, dedup_hash),
        ).fetchone()
        if existing:
            return {"status": "SUPPRESSED_DUPLICATE", "notification_id": existing["alert_id"]}

        nid = f"pnot-{secrets.token_hex(6)}"
        db.execute(
            """INSERT INTO proactive_alerts (
                alert_id, user_id, rule_id, category, severity, title, summary,
                explanation, dedup_hash, delivered, quiet_hours_deferred, acknowledged, created_at
            ) VALUES (?, ?, 'stage25-intel', ?, ?, ?, ?, ?, ?, 1, 0, 0, ?)""",
            (nid, user_id, cat, severity.upper(), title, message, f"Stage 25 {cat} notification", dedup_hash, now_iso()),
        )
    return {"status": "DELIVERED", "notification_id": nid, "category": cat}


def get_intelligence_center_dashboard(user_id: str, language: Optional[str] = None) -> Dict[str, Any]:
    prefs = get_intelligence_preferences(user_id)
    briefing = generate_personalized_briefing(user_id, language=language, include_audio=False)
    suggestions = generate_context_aware_suggestions(user_id)
    evaluate_proactive_rules(user_id)
    notifications = list_proactive_alerts(user_id)
    return {
        "preferences": prefs,
        "briefing": briefing,
        "suggestions": suggestions,
        "notifications": notifications,
    }
