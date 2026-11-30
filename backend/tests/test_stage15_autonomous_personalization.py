# backend/tests/test_stage15_autonomous_personalization.py
"""Comprehensive 18-Point Test Suite for Stage 15 — Advanced Personalization & Autonomous AI Agents.

Tests:
1. Personalization settings initialization & master disable switch.
2. User preference updates & strict credential/PII storage rejection.
3. Autonomous workflow builder & template creation.
4. Explicit automation consent enforcement (never runs/activates without consent).
5. Task scheduling & next_run_at tracking.
6. Task lifecycle transitions (PLANNED -> WAITING_FOR_APPROVAL -> RUNNING -> SCHEDULED/COMPLETED).
7. Task cancellation.
8. Pause and resume flows.
9. Restart recovery (safe idempotent recovery vs non-idempotent pause).
10. Live permission revocation halting execution.
11. Zero-Trust approval enforcement & AI self-approval block.
12. Multi-agent collaboration with untrusted output sanitization & source attribution.
13. Failure recovery & blocking auto-retry on non-idempotent sensitive operations.
14. Duplicate execution prevention (idempotency_key) & duplicate alert suppression.
15. Proactive notification delivery & clear alert explanation.
16. Quiet hours alert deferral.
17. Immutable cryptographic audit logging & task audit trail.
18. Resource concurrency limits, EN/HI/MR/Hinglish intents & `/api/autonomous/*` endpoints.
"""

import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect
from app.core.auth import create_access_token
from app.services.personalization_service import (
    get_personalization_profile,
    update_personalization_profile,
    reset_personalization_profile,
    record_command_usage,
    is_in_quiet_hours,
)
from app.services.proactive_engine import (
    create_or_update_monitor_rule,
    toggle_monitor_rule,
    evaluate_proactive_rules,
    list_proactive_alerts,
    acknowledge_proactive_alert,
)
from app.services.autonomous_manager import (
    create_autonomous_task,
    get_autonomous_task,
    execute_autonomous_task,
    pause_autonomous_task,
    resume_autonomous_task,
    cancel_autonomous_task,
    recover_autonomous_tasks_on_startup,
    run_collaborative_security_report,
    create_autonomous_workflow,
    toggle_autonomous_workflow,
    execute_autonomous_workflow,
)
from app.engines.orchestrator import update_orchestrator_agent_status
from app.jarvis.multilingual_commands import parse_multilingual_intent

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_database():
    init_db()


def get_auth_headers(user: str = "stage15_tester", role: str = "admin"):
    tok = create_access_token({"sub": user, "username": user, "role": role})
    return {"Authorization": f"Bearer {tok}"}


class TestStage15AutonomousPersonalization:

    # 1. Personalization settings & master off-switch
    def test_01_personalization_init_and_disable_control(self):
        user = f"p_init_{uuid.uuid4().hex[:6]}"
        prof = get_personalization_profile(user)
        assert prof["personalization_enabled"] is True
        assert prof["response_style"] == "balanced"

        # Disable personalization and ensure command usage is NOT recorded
        upd = update_personalization_profile(user, {"personalization_enabled": False})
        assert upd["status"] == "UPDATED"
        record_command_usage(user, "Check firewall")
        after = get_personalization_profile(user)
        assert after["personalization_enabled"] is False
        assert after["frequently_used_commands"] == []

    # 2. Preference updates + strict credential/PII storage rejection
    def test_02_preference_updates_and_secret_block(self):
        user = f"p_upd_{uuid.uuid4().hex[:6]}"
        upd = update_personalization_profile(user, {
            "preferred_language": "mr",
            "response_style": "concise",
            "preferred_ai_provider": "local",
            "preferred_model": "qwen2.5:3b",
            "user_goals": ["Maintain zero critical alerts"]
        })
        assert upd["status"] == "UPDATED"
        assert upd["profile"]["preferred_language"] == "mr"
        assert upd["profile"]["response_style"] == "concise"

        # Reject credentials / API keys / forbidden PII fields
        blocked_key = update_personalization_profile(user, {"user_goals": ["my secret key sk-live-1234567890abcdef123456"]})
        assert blocked_key["status"] == "BLOCKED"

        blocked_field = update_personalization_profile(user, {"automation_prefs": {"api_key": "secret123"}})
        assert blocked_field["status"] == "BLOCKED"

    # 3. Workflow builder & template creation
    def test_03_automation_workflow_creation_and_run(self):
        user = f"wf_user_{uuid.uuid4().hex[:6]}"
        wf = create_autonomous_workflow(
            user_id=user,
            name="Morning Threat Digest",
            template_key="DAILY_SECURITY_BRIEFING",
            trigger_type="SCHEDULED",
            user_consent=True
        )
        assert wf["status"] == "ACTIVE"

        run_res = execute_autonomous_workflow(wf["workflow_id"], {"username": user, "role": "admin"})
        assert run_res["status"] == "COMPLETED"
        assert len(run_res["step_logs"]) >= 3

    # 4. Explicit automation consent enforcement
    def test_04_explicit_automation_consent_enforcement(self):
        user = f"consent_user_{uuid.uuid4().hex[:6]}"
        # Scheduled task without consent -> CONSENT_REQUIRED
        t_res = create_autonomous_task(
            user={"username": user, "role": "admin"},
            objective="Continuous advisory check",
            selected_agent_id="agent-windows-laptop",
            schedule_interval_minutes=30,
            user_consent=False
        )
        assert t_res["status"] == "CONSENT_REQUIRED"

        # Proactive monitor without consent -> CONSENT_REQUIRED
        m_res = create_or_update_monitor_rule(user, "SECURITY_ADVISORY", "CISA Advisory Watch", frequency_minutes=30, user_consent=False)
        assert m_res["status"] == "CONSENT_REQUIRED"
        assert m_res["requires_confirmation"] is True

        # Custom workflow without consent -> CONSENT_REQUIRED
        w_res = create_autonomous_workflow(user, "Blocked Unconsented", template_key="PROJECT_FOLLOW_UP", user_consent=False)
        assert w_res["status"] == "CONSENT_REQUIRED"

    # 5. Task scheduling
    def test_05_task_scheduling(self):
        user = f"sched_user_{uuid.uuid4().hex[:6]}"
        t = create_autonomous_task(
            user={"username": user, "role": "admin"},
            objective="Periodic telemetry audit",
            selected_agent_id="agent-windows-laptop",
            schedule_interval_minutes=15,
            user_consent=True
        )
        assert t["status"] == "SCHEDULED"
        assert t["next_run_at"] is not None
        assert "Periodic telemetry audit" in t["next_scheduled_action"]

    # 6. Task lifecycle transitions
    def test_06_task_lifecycle_transitions(self):
        user = f"life_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        t = create_autonomous_task(user=actor, objective="Check SOC overview", selected_agent_id="agent-windows-laptop")
        assert t["status"] == "PLANNED"

        done = execute_autonomous_task(t["task_id"], actor)
        assert done["status"] == "COMPLETED"
        assert any(a["event"] == "RUNNING" for a in done["audit_history"])
        assert any(a["event"] == "COMPLETED" for a in done["audit_history"])

    # 7. Task cancellation
    def test_07_task_cancellation(self):
        user = f"cancel_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        t = create_autonomous_task(user=actor, objective="Scheduled scan", schedule_interval_minutes=20, user_consent=True)
        c = cancel_autonomous_task(t["task_id"], user, reason="Operator requested abort")
        assert c["status"] == "CANCELLED"

        # Executing a cancelled task stays CANCELLED
        after = execute_autonomous_task(t["task_id"], actor)
        assert after["status"] == "CANCELLED"

    # 8. Pause and resume
    def test_08_pause_and_resume(self):
        user = f"pause_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        t = create_autonomous_task(user=actor, objective="Scheduled check", schedule_interval_minutes=30, user_consent=True)
        paused = pause_autonomous_task(t["task_id"], user)
        assert paused["status"] == "PAUSED"

        resumed = resume_autonomous_task(t["task_id"], actor)
        assert resumed["status"] == "SCHEDULED"

    # 9. Restart recovery
    def test_09_restart_recovery_safe_vs_sensitive(self):
        user = f"rec_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        safe_t = create_autonomous_task(user=actor, objective="Read telemetry")
        sens_t = create_autonomous_task(
            user=actor,
            objective="Modify firewall rule",
            plan_steps=[{"step": 1, "tool_name": "prepare_firewall_rule_change", "description": "Modify firewall rules", "is_sensitive": True}]
        )
        # Simulate crash while RUNNING
        with connect() as db:
            db.execute("UPDATE autonomous_tasks SET status = 'RUNNING' WHERE task_id IN (?, ?)", (safe_t["task_id"], sens_t["task_id"]))

        rec = recover_autonomous_tasks_on_startup()
        assert rec["recovered_safe"] >= 1
        assert rec["paused_sensitive"] >= 1

        assert get_autonomous_task(safe_t["task_id"], user)["status"] == "SCHEDULED"
        assert get_autonomous_task(sens_t["task_id"], user)["status"] == "PAUSED"

    # 10. Permission revocation
    def test_10_permission_revocation_halts_execution(self):
        user = f"rev_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        t = create_autonomous_task(user=actor, objective="Device scan", selected_agent_id="agent-network-intelligence")
        assert t["status"] == "PLANNED"

        # Disable agent in orchestrator_agents to simulate revoked agent permission
        update_orchestrator_agent_status("agent-network-intelligence", enabled=False)
        try:
            halted = execute_autonomous_task(t["task_id"], actor)
            assert halted["status"] == "FAILED"
            assert "disabled or quarantined" in (halted["error_message"] or "").lower()
        finally:
            update_orchestrator_agent_status("agent-network-intelligence", enabled=True)

    # 11. Approval enforcement & AI self-approval block
    def test_11_approval_enforcement_and_no_self_approval(self):
        user = f"appr_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        t = create_autonomous_task(
            user=actor,
            objective="Send security email externally",
            plan_steps=[{"step": 1, "tool_name": "gmail_send_email", "description": "Send outbound email report", "is_sensitive": True}]
        )
        assert t["status"] == "WAITING_FOR_APPROVAL"
        assert t["approval_id"] is not None

        # AI agent attempting to approve or execute is strictly blocked
        ai_attempt = execute_autonomous_task(t["task_id"], {"username": "amoja-agent", "role": "agent"})
        assert ai_attempt["status"] == "BLOCKED"

        # Pending approval remains blocked from finishing until human approves
        still_waiting = execute_autonomous_task(t["task_id"], actor)
        assert still_waiting["status"] == "WAITING_FOR_APPROVAL"

        # Human operator approves ticket -> task proceeds to COMPLETED
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = ? WHERE id = ?", (user, t["approval_id"]))
        completed = execute_autonomous_task(t["task_id"], actor)
        assert completed["status"] == "COMPLETED"

    # 12. Multi-agent collaboration & untrusted output sanitization
    def test_12_multi_agent_collaboration(self):
        user = f"collab_user_{uuid.uuid4().hex[:6]}"
        rep = run_collaborative_security_report({"username": user, "role": "admin"}, target_label="Office ThinkPad")
        assert rep["status"] == "COMPLETED"
        assert rep["consolidated_by"] == "AMOJA AI"
        assert rep["audited_by"] == "AgentShield"
        assert len(rep["agent_contributions"]) == 3
        for c in rep["agent_contributions"]:
            assert c.get("source_agent_id") is not None

    # 13. Failure recovery & NO auto-retry on non-idempotent sensitive actions
    def test_13_failure_recovery_and_no_retry_non_idempotent(self):
        user = f"fail_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}

        # Safe idempotent task recovers from simulated transient failure
        safe = create_autonomous_task(user=actor, objective="Safe check")
        rec_ok = execute_autonomous_task(safe["task_id"], actor, simulate_transient_failure=True)
        assert rec_ok["status"] == "COMPLETED"
        assert rec_ok["retry_count"] == 1

        # Sensitive non-idempotent task refuses retry
        sens = create_autonomous_task(
            user=actor,
            objective="Delete logs",
            plan_steps=[{"step": 1, "tool_name": "delete_file", "description": "Delete temp files", "is_sensitive": True}]
        )
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = ? WHERE id = ?", (user, sens["approval_id"]))
        no_retry = execute_autonomous_task(sens["task_id"], actor, simulate_transient_failure=True)
        assert no_retry["status"] == "FAILED"
        assert "automatic retry blocked" in (no_retry["error_message"] or "").lower()

    # 14. Duplicate execution prevention & duplicate alert suppression
    def test_14_duplicate_prevention(self):
        user = f"dup_user_{uuid.uuid4().hex[:6]}"
        actor = {"username": user, "role": "admin"}
        unique_k = f"unique-op-{uuid.uuid4().hex[:8]}"
        t1 = create_autonomous_task(user=actor, objective="Check telemetry", idempotency_key=unique_k)
        t2 = create_autonomous_task(user=actor, objective="Check telemetry", idempotency_key=unique_k)
        assert t2["duplicate_prevented"] is True
        assert t2["task_id"] == t1["task_id"]

    # 15. Proactive notification delivery & explanation
    def test_15_proactive_notifications_and_dedup(self):
        user = f"pro_user_{uuid.uuid4().hex[:6]}"
        rule = create_or_update_monitor_rule(
            user_id=user,
            category="SOFTWARE_UPDATE",
            title="Python & Endpoint Update Check",
            frequency_minutes=15,
            target_config={"update_available": True, "package_name": "AgentShield Endpoint"},
            user_consent=True
        )
        assert rule["status"] == "ACTIVE"

        ev1 = evaluate_proactive_rules(user, check_time_hhmm="14:00", bypass_frequency_window=True)
        assert len(ev1["generated"]) == 1
        assert "SOFTWARE_UPDATE" in ev1["generated"][0]["explanation"]

        # Second immediate check suppresses duplicate alert
        ev2 = evaluate_proactive_rules(user, check_time_hhmm="14:00", bypass_frequency_window=True)
        assert ev2["suppressed_duplicates"] == 1
        assert len(ev2["generated"]) == 0

    # 16. Quiet hours alert deferral
    def test_16_quiet_hours_deferral(self):
        user = f"quiet_user_{uuid.uuid4().hex[:6]}"
        update_personalization_profile(user, {
            "quiet_hours_start": "22:00",
            "quiet_hours_end": "07:00",
            "notification_prefs": {"quiet_hours_enabled": True, "proactive_alerts": True}
        })
        assert is_in_quiet_hours(user, "23:30") is True
        assert is_in_quiet_hours(user, "11:00") is False

        create_or_update_monitor_rule(
            user_id=user,
            category="SERVICE_HEALTH",
            title="Ollama Ping",
            target_config={"service_down": True, "service_name": "Ollama"},
            user_consent=True
        )
        ev = evaluate_proactive_rules(user, check_time_hhmm="23:45", bypass_frequency_window=True)
        assert ev["quiet_hours_active"] is True
        assert len(ev["deferred"]) == 1
        assert ev["deferred"][0]["quiet_hours_deferred"] is True

    # 17. Audit logging
    def test_17_audit_logging(self):
        user = f"audit_user_{uuid.uuid4().hex[:6]}"
        reset_personalization_profile(user)
        with connect() as db:
            cnt = db.execute("SELECT COUNT(*) FROM audit_log WHERE actor = ?", (user,)).fetchone()[0]
        assert cnt >= 1

    # 18. Concurrency limits, multilingual intents & REST API endpoints
    def test_18_concurrency_multilingual_and_api(self):
        user = f"api_user_{uuid.uuid4().hex[:6]}"
        headers = get_auth_headers(user)

        # Concurrency limit test (max 1 concurrent task)
        update_personalization_profile(user, {"automation_prefs": {"max_concurrent_tasks": 1}})
        t_running = create_autonomous_task(user={"username": user, "role": "admin"}, objective="Running job")
        t_next = create_autonomous_task(user={"username": user, "role": "admin"}, objective="Queued job")
        with connect() as db:
            db.execute("UPDATE autonomous_tasks SET status = 'RUNNING' WHERE task_id = ?", (t_running["task_id"],))
        conc_res = execute_autonomous_task(t_next["task_id"], {"username": user, "role": "admin"})
        assert conc_res["status"] == "DEFERRED_CONCURRENCY_LIMIT"

        # Multilingual intent checks (EN / Hinglish / HI / MR)
        assert parse_multilingual_intent("Monitor my configured security advisories")[0] == "proactive_monitor_manage"
        assert parse_multilingual_intent("Mere laptop security alerts monitor karo")[0] == "proactive_monitor_manage"
        assert parse_multilingual_intent("मुझे रोज़ सुरक्षा रिपोर्ट देना")[0] == "workflow_builder_manage"
        assert parse_multilingual_intent("माझे सुरक्षा अलर्ट तपासत राहा")[0] == "proactive_monitor_manage"
        assert parse_multilingual_intent("Sabhi background automations pause karo")[0] == "autonomous_manage_task"

        # API checks + Agent token rejection
        r_dash = client.get("/api/autonomous/dashboard", headers=headers)
        assert r_dash.status_code == 200
        assert "personalization" in r_dash.json()

        agent_headers = get_auth_headers("rogue-agent", role="agent")
        r_forbid = client.get("/api/autonomous/dashboard", headers=agent_headers)
        assert r_forbid.status_code == 403
