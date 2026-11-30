# backend/tests/test_stage13_productivity_automation.py
"""Comprehensive 16-Point Test Suite for Stage 13 — Personal Productivity & Workflow Automation.

Tests:
1. Calendar OAuth (Google & Outlook PKCE + encrypted token vault storage).
2. Calendar event retrieval & unauthorized access block.
3. Calendar event creation & modification (confirmation-gated).
4. Scheduling conflict detection & free slot suggestion.
5. Reminder persistence.
6. Timezone-aware reminder scheduling.
7. Recurring reminders (DAILY / WEEKLY trigger progression).
8. Task creation, priorities, completion, and confirmation-gated deletion.
9. Email summarization & categorization over authorized Gmail.
10. Email draft generation & follow-up preparation.
11. Zero-Trust approval gate before sending emails.
12. Workflow execution (Morning Briefing, Meeting Prep, Follow-Up).
13. Workflow cancellation & consent enforcement.
14. Duplicate reminder prevention.
15. Multilingual intent handling (English, Hinglish, Hindi, Marathi).
16. Notification delivery & acknowledgement.
"""

import pytest
import asyncio
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token
from app.services.calendar_service import (
    create_calendar_oauth_flow,
    exchange_calendar_oauth_code,
    get_calendar_accounts,
    create_calendar_event,
    update_calendar_event,
    get_today_events,
    get_schedule_range,
    detect_scheduling_conflicts,
    suggest_available_slots
)
from app.services.productivity_service import (
    create_smart_reminder,
    list_smart_reminders,
    evaluate_due_reminders,
    list_reminder_notifications,
    acknowledge_notification,
    create_task,
    update_task,
    delete_task,
    search_tasks,
    get_daily_task_summary,
    save_meeting_notes,
    summarize_unread_emails,
    prepare_follow_up_email_approval
)
from app.services.workflow_automation import (
    run_productivity_workflow,
    cancel_productivity_workflow
)
from app.jarvis.multilingual_commands import parse_multilingual_intent

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_database():
    init_db()


def get_auth_headers(user: str = "stage13_tester", role: str = "admin"):
    tok = create_access_token({"sub": user, "username": user, "role": role})
    return {"Authorization": f"Bearer {tok}"}


class TestStage13ProductivityAutomation:

    # 1. Calendar OAuth & Encrypted Token Storage
    def test_01_calendar_oauth_and_encrypted_storage(self):
        user = "cal_oauth_user"
        with connect() as db:
            db.execute("DELETE FROM calendar_accounts WHERE user_id = ?", (user,))

        # Google Calendar PKCE flow
        g_flow = create_calendar_oauth_flow(user, provider="google")
        assert g_flow["pkce_enabled"] is True
        assert "code_challenge=" in g_flow["auth_url"]
        g_res = asyncio.run(exchange_calendar_oauth_code("mock_google_code", g_flow["state"]))
        assert g_res["status"] == "CONNECTED"
        assert g_res["provider"] == "google"

        # Outlook Calendar PKCE flow
        o_flow = create_calendar_oauth_flow(user, provider="outlook")
        assert o_flow["pkce_enabled"] is True
        o_res = asyncio.run(exchange_calendar_oauth_code("mock_outlook_code", o_flow["state"]))
        assert o_res["status"] == "CONNECTED"
        assert o_res["provider"] == "outlook"

        # Verify zero plaintext tokens stored in DB
        with connect() as db:
            rows = db.execute("SELECT encrypted_access_token, encrypted_refresh_token FROM calendar_accounts WHERE user_id = ?", (user,)).fetchall()
            assert len(rows) == 2
            for r in rows:
                assert not r["encrypted_access_token"].startswith("mock_cal_access_")
                assert (r["encrypted_access_token"].startswith("dpapi:") or r["encrypted_access_token"].startswith("vault-enc:v1:"))

    # 2. Calendar Event Retrieval & Authorization Guardrail
    def test_02_calendar_event_retrieval_and_auth_check(self):
        unauth_user = "unauth_cal_user_999"
        with connect() as db:
            db.execute("DELETE FROM calendar_accounts WHERE user_id = ?", (unauth_user,))
        res_unauth = get_today_events(unauth_user)
        assert res_unauth["authorized"] is False
        assert res_unauth["status"] == "AUTHORIZATION_REQUIRED"

        # Authorized user
        user = "cal_oauth_user"
        sched = get_today_events(user)
        assert sched["authorized"] is True
        assert sched["status"] == "SUCCESS"

    # 3. Calendar Event Creation & Modification (Confirmation-Gated)
    def test_03_calendar_event_creation_and_modification(self):
        user = "cal_oauth_user"
        now = datetime.now(timezone.utc)
        start = (now + timedelta(hours=2)).isoformat()
        end = (now + timedelta(hours=3)).isoformat()

        # Unconfirmed attempt must NOT create event
        unconf = create_calendar_event(user, "Zero-Trust Review", start, end, confirmed=False)
        assert unconf["status"] == "CONFIRMATION_REQUIRED"
        assert unconf["requires_confirmation"] is True

        # Confirmed creation succeeds
        conf = create_calendar_event(user, "Zero-Trust Review", start, end, confirmed=True)
        assert conf["status"] == "CREATED"
        ev_id = conf["event"]["event_id"]

        # Modification requires confirmation
        upd_unconf = update_calendar_event(ev_id, user, title="Zero-Trust Review v2", confirmed=False)
        assert upd_unconf["status"] == "CONFIRMATION_REQUIRED"

        upd_conf = update_calendar_event(ev_id, user, title="Zero-Trust Review v2", confirmed=True)
        assert upd_conf["status"] == "UPDATED"

    # 4. Scheduling Conflict Detection & Free Slot Suggestion
    def test_04_scheduling_conflict_and_free_slots(self):
        user = "cal_conflict_user"
        with connect() as db:
            db.execute("DELETE FROM calendar_accounts WHERE user_id = ?", (user,))
            db.execute("DELETE FROM calendar_events WHERE user_id = ?", (user,))

        flow = create_calendar_oauth_flow(user, provider="google")
        asyncio.run(exchange_calendar_oauth_code("mock_code", flow["state"]))

        # Schedule 10:00 - 11:00 on 2026-12-01 Asia/Kolkata
        create_calendar_event(
            user, "Architecture Sync",
            "2026-12-01T10:00:00+05:30", "2026-12-01T11:00:00+05:30",
            timezone_name="Asia/Kolkata", confirmed=True
        )

        # Overlapping slot 10:30 - 11:30 must trigger conflict
        conflicts = detect_scheduling_conflicts(user, "2026-12-01T10:30:00+05:30", "2026-12-01T11:30:00+05:30")
        assert len(conflicts) == 1
        assert conflicts[0]["title"] == "Architecture Sync"

        # Suggest free slots on 2026-12-01
        slots_res = suggest_available_slots(user, "2026-12-01", duration_minutes=30)
        assert slots_res["status"] == "SUCCESS"
        assert len(slots_res["available_slots"]) >= 2

    # 5. Reminder Persistence
    def test_05_reminder_persistence(self):
        user = "rem_persist_user"
        with connect() as db:
            db.execute("DELETE FROM jarvis_reminders WHERE user_id = ?", (user,))

        r = create_smart_reminder(user, "Rotate API keys", due_time="7 PM", priority="HIGH")
        assert r["status"] == "CREATED"
        items = list_smart_reminders(user)
        assert any(i["id"] == r["id"] and i["title"] == "Rotate API keys" for i in items)

    # 6. Timezone Handling
    def test_06_timezone_handling(self):
        user = "rem_tz_user"
        with connect() as db:
            db.execute("DELETE FROM jarvis_reminders WHERE user_id = ?", (user,))

        r_ist = create_smart_reminder(user, "IST Evening Check", due_time="2026-12-01T19:00:00", timezone_name="Asia/Kolkata")
        r_utc = create_smart_reminder(user, "UTC Evening Check", due_time="2026-12-01T19:00:00", timezone_name="UTC")
        assert r_ist["next_trigger_at"] != r_utc["next_trigger_at"]
        # 19:00 IST == 13:30 UTC
        assert "13:30:00+00:00" in r_ist["next_trigger_at"]

    # 7. Recurring Reminders
    def test_07_recurring_reminders_progression(self):
        user = "rem_rec_user"
        with connect() as db:
            db.execute("DELETE FROM jarvis_reminders WHERE user_id = ?", (user,))
            db.execute("DELETE FROM reminder_notifications WHERE user_id = ?", (user,))

        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        r = create_smart_reminder(user, "Weekly Monday Review", due_time=past_iso, timezone_name="UTC", recurrence_rule="WEEKLY")
        assert r["status"] == "CREATED"

        ev = evaluate_due_reminders(user)
        assert ev["triggered_count"] == 1

        # Verify next_trigger_at advanced by ~7 days and still active
        items = list_smart_reminders(user, include_completed=False)
        assert len(items) == 1
        next_dt = datetime.fromisoformat(items[0]["next_trigger_at"].replace("Z", "+00:00"))
        assert next_dt > datetime.now(timezone.utc) + timedelta(days=6)

    # 8. Task Creation, Completion & Confirmation-Gated Deletion
    def test_08_task_management_lifecycle(self):
        user = "task_user"
        with connect() as db:
            db.execute("DELETE FROM jarvis_todos WHERE user_id = ?", (user,))

        t = create_task(user, "Audit IAM roles", priority="CRITICAL", deadline="2026-12-05T18:00:00Z", category="security")
        assert t["priority"] == "CRITICAL"

        upd = update_task(t["id"], user, progress_percent=50)
        assert upd["progress_percent"] == 50
        assert upd["completed"] is False

        comp = update_task(t["id"], user, completed=True)
        assert comp["completed"] is True
        assert comp["progress_percent"] == 100

        # Unconfirmed delete blocked
        del_unconf = delete_task(t["id"], user, confirmed=False)
        assert del_unconf["requires_confirmation"] is True

        # Confirmed delete succeeds
        del_conf = delete_task(t["id"], user, confirmed=True)
        assert del_conf["status"] == "DELETED"

    # 9. Email Summarization & Categorization
    def test_09_email_summarization_over_authorized_gmail(self):
        user = "email_prod_user"
        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO gmail_accounts (id, email_address, encrypted_access_token, scopes, is_connected, connected_at)
                   VALUES ('gm-test-1', 'secops@example.com', 'enc_tok', '[]', 1, ?)""",
                (now_iso(),)
            )
            db.execute(
                """INSERT OR REPLACE INTO gmail_emails_cache (id, thread_id, account_email, sender, recipient, subject, snippet, internal_date, is_unread, is_important, priority, phishing_verdict, synced_at)
                   VALUES ('em-test-1', 'th-1', 'secops@example.com', 'ciso@example.com', 'secops@example.com', 'Urgent SOC Review', 'Please review findings', ?, 1, 1, 'HIGH', 'SAFE', ?)""",
                (now_iso(), now_iso())
            )
        summary = summarize_unread_emails(user)
        assert summary["connected"] is True
        assert summary["unread_count"] >= 1
        assert summary["categories"]["CRITICAL_OR_HIGH"] >= 1

    # 10 & 11. Email Draft Generation & Approval Before Sending
    def test_10_11_email_draft_and_approval_before_sending(self):
        user = "email_prod_user"
        res = prepare_follow_up_email_approval(user, "partner@example.com", "Meeting Follow-Up", "Action items attached.")
        assert res["status"] == "APPROVAL_REQUIRED"
        assert res["requires_approval"] is True
        assert res["approval_id"] is not None
        assert "will NOT be sent automatically" in res["message"]

    # 12 & 13. Workflow Execution, Consent & Cancellation
    def test_12_13_workflow_execution_and_cancellation(self):
        user = "wf_user"
        # Consent missing -> staged PENDING_CONSENT
        unconsented = run_productivity_workflow(user, "DAILY_MORNING_BRIEFING", user_consent=False)
        assert unconsented["status"] == "CONSENT_REQUIRED"
        wf_id = unconsented["workflow_id"]

        # Cancel staged workflow
        canc = cancel_productivity_workflow(wf_id, user)
        assert canc["status"] == "CANCELLED"

        # Run Morning Briefing with explicit consent
        brief = run_productivity_workflow(user, "DAILY_MORNING_BRIEFING", user_consent=True)
        assert brief["status"] == "COMPLETED"
        assert len(brief["steps"]) == 5

        # Follow-up workflow with recipient -> must pause in WAITING_APPROVAL
        fu = run_productivity_workflow(
            user, "FOLLOW_UP_WORKFLOW",
            params={"notes": "TODO: Update firewall whitelist\nAction: Schedule pen-test", "recipient": "lead@example.com", "title": "SecOps Sync"},
            user_consent=True
        )
        assert fu["status"] == "WAITING_APPROVAL"
        assert fu["approval_id"] is not None
        assert len(fu["result"]["extracted_action_items"]) == 2

    # 14. Duplicate Reminder Prevention
    def test_14_duplicate_reminder_prevention(self):
        user = "rem_dup_user"
        with connect() as db:
            db.execute("DELETE FROM jarvis_reminders WHERE user_id = ?", (user,))

        r1 = create_smart_reminder(user, "Study Zero-Trust", due_time="7 PM")
        assert r1["status"] == "CREATED"
        r2 = create_smart_reminder(user, "  study zero-trust ", due_time="7 pm")
        assert r2["status"] == "DUPLICATE_PREVENTED"
        assert r2["duplicate"] is True

    # 15. Multilingual Intent Handling (EN, Hinglish, HI, MR)
    def test_15_multilingual_intent_handling(self):
        samples = [
            ("Show my schedule for today.", "calendar_get_schedule", "en"),
            ("Aaj ka mera schedule dikhao.", "calendar_get_schedule", "hinglish"),
            ("आज का मेरा शेड्यूल दिखाओ।", "calendar_get_schedule", "hi"),
            ("आजचं माझं schedule दाखव.", "calendar_get_schedule", "mr"),
            ("Create a meeting tomorrow at 3 PM.", "calendar_create_event", "en"),
            ("Kal 3 baje meeting create karo.", "calendar_create_event", "hinglish"),
            ("Mujhe 7 baje study karne ka reminder dena.", "reminder_create_smart", "hinglish"),
            ("मला संध्याकाळी ७ वाजता अभ्यासाची आठवण करून दे.", "reminder_create_smart", "mr"),
            ("Summarize my unread emails.", "email_summarize_unread", "en"),
            ("Show my pending tasks.", "task_daily_summary", "en")
        ]
        for prompt, expected_tool, expected_lang in samples:
            tool, args, nav, lang = parse_multilingual_intent(prompt)
            assert tool == expected_tool, f"Failed for '{prompt}': got {tool}"
            assert lang == expected_lang, f"Lang mismatch for '{prompt}': got {lang}"

    # 16. Notification Delivery & Acknowledgement & REST API Check
    def test_16_notification_delivery_and_rest_api(self):
        user = "notif_user"
        headers = get_auth_headers(user=user)
        with connect() as db:
            db.execute("DELETE FROM jarvis_reminders WHERE user_id = ?", (user,))
            db.execute("DELETE FROM reminder_notifications WHERE user_id = ?", (user,))

        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        r_post = client.post("/api/productivity/reminders", json={
            "title": "Submit daily security brief",
            "due_time": past_iso,
            "timezone": "UTC",
            "priority": "HIGH"
        }, headers=headers)
        assert r_post.status_code == 200

        r_eval = client.post("/api/productivity/reminders/evaluate", headers=headers)
        assert r_eval.status_code == 200
        assert r_eval.json()["triggered_count"] == 1
        notif_id = r_eval.json()["notifications"][0]["notification_id"]

        r_notifs = client.get("/api/productivity/reminders/notifications", headers=headers)
        assert r_notifs.status_code == 200
        assert r_notifs.json()["count"] >= 1

        ack = acknowledge_notification(notif_id, user)
        assert ack["status"] == "ACKNOWLEDGED"
