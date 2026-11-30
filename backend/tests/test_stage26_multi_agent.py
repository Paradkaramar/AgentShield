"""backend/tests/test_stage26_multi_agent.py
Stage 26 — AMOJA Autonomous Multi-Agent Ecosystem Verification Suite.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.auth import create_access_token
from app.db.database import connect, init_db
from app.engines.orchestrator import (
    get_orchestrator_agents,
    get_orchestrator_fleet_health,
    register_orchestrator_agent,
    generate_task_plan,
    create_orchestrator_task,
    execute_orchestrator_task,
    pause_orchestrator_task,
    cancel_orchestrator_task,
    _sanitize_shared_context_value,
)
from app.jarvis.jarvis_tools import dispatch_tool


@pytest.fixture(autouse=True)
def _ensure_db():
    init_db()
    yield


def _operator_headers():
    token = create_access_token({"sub": "stage26-operator", "username": "stage26-operator", "role": "admin"})
    return {"Authorization": f"Bearer {token}"}


def test_01_specialized_agents_and_controlled_registration():
    with connect() as db:
        agents = get_orchestrator_agents(db=db)
        agent_ids = {a["id"] for a in agents}
        expected = {
            "agent-cybersecurity-analysis",
            "agent-research-intelligence",
            "agent-personal-assistant",
            "agent-windows-laptop",
            "agent-system-monitoring",
            "agent-network-intelligence",
            "agent-file-explorer",
        }
        assert expected.issubset(agent_ids)

        for ag in agents:
            assert "version" in ag
            assert "execution_limits" in ag
            assert "availability_status" in ag
            assert "registered_tools" in ag

        # Reject arbitrary dynamic code
        with pytest.raises(ValueError, match="Dynamic code execution"):
            register_orchestrator_agent(
                agent_id="agent-custom-bad",
                name="Bad Agent",
                role="Test",
                capabilities=["get_security_dashboard_metrics"],
                code="import os; os.system('calc')",
                db=db,
            )

        # Reject unregistered tools
        with pytest.raises(ValueError, match="Unregistered or unverified tools"):
            register_orchestrator_agent(
                agent_id="agent-custom-unknown-tool",
                name="Unknown Tool Agent",
                role="Test",
                capabilities=["nonexistent_shell_tool"],
                db=db,
            )

        # Reject unrestricted shell permissions
        with pytest.raises(ValueError, match="Forbidden unrestricted execution"):
            register_orchestrator_agent(
                agent_id="agent-custom-shell",
                name="Shell Agent",
                role="Test",
                capabilities=["get_security_dashboard_metrics"],
                permissions={"read": ["*"], "execute": ["shell:*"]},
                db=db,
            )

        # Valid controlled registration + audit log
        reg = register_orchestrator_agent(
            agent_id="agent-custom-verifier",
            name="Custom Verifier Agent",
            role="Verification",
            capabilities=["get_security_dashboard_metrics"],
            version="2.6.1",
            actor="stage26-operator",
            db=db,
        )
        assert reg["id"] == "agent-custom-verifier"
        assert reg["version"] == "2.6.1"

        audit = db.execute(
            "SELECT action FROM audit_log WHERE resource = ? ORDER BY id DESC LIMIT 1",
            ("orchestrator_agent:agent-custom-verifier",),
        ).fetchone()
        assert audit is not None
        assert audit["action"] == "ORCHESTRATOR_AGENT_REGISTERED"

        health = get_orchestrator_fleet_health(db=db)
        assert health["total_agents"] >= 9
        assert health["fleet_status"] in ("HEALTHY", "DEGRADED")


def test_02_task_planning_dependencies_and_parallel_execution():
    prompts = [
        ("AMOJA, check my system security.", "system_security_management"),
        ("Research the latest AI cybersecurity developments.", "research_and_intelligence"),
        ("Check my network for suspicious activity.", "network_intelligence"),
        ("Summarize my pending tasks.", "personal_assistant"),
    ]
    for prompt, expected_cat in prompts:
        plan = generate_task_plan(prompt)
        assert plan["task_category"] == expected_cat
        assert plan["total_steps"] >= 2
        assert len(plan["required_agents"]) >= 1

    # Parallel read-only steps + dependent aggregation step
    plan_steps = [
        {
            "step_number": 1,
            "agent_id": "agent-windows-laptop",
            "tool_name": "get_security_dashboard_metrics",
            "description": "Read dashboard metrics",
            "arguments": {},
            "dependencies": [],
            "is_parallel_eligible": True,
            "is_sensitive": False,
        },
        {
            "step_number": 2,
            "agent_id": "agent-network-intelligence",
            "tool_name": "get_network_monitoring_status",
            "description": "Read network status",
            "arguments": {},
            "dependencies": [],
            "is_parallel_eligible": True,
            "is_sensitive": False,
        },
        {
            "step_number": 3,
            "agent_id": "agent-cybersecurity-analysis",
            "tool_name": "get_alerts_and_incidents",
            "description": "Correlate alerts after telemetry",
            "arguments": {"limit": 5},
            "dependencies": [1, 2],
            "is_parallel_eligible": False,
            "is_sensitive": False,
        },
    ]

    def fake_dispatch(tool_name, args, user):
        return {"tool": tool_name, "ok": True, "source": f"mock://{tool_name}"}

    user = {"username": "stage26-operator", "role": "admin"}
    with connect() as db, patch("app.engines.orchestrator.dispatch_tool", side_effect=fake_dispatch):
        task = create_orchestrator_task("Parallel + dependent check", plan_steps, created_by="stage26-operator", db=db)
        executed = execute_orchestrator_task(task["id"], user=user, db=db)
        assert executed["status"] == "COMPLETED"
        assert executed["lifecycle_state"] == "COMPLETED"
        assert executed["aggregated_result"]["completed_steps"] == 3
        assert len(executed["aggregated_result"]["evidence_sources"]) == 3


def test_03_permission_enforcement_approval_rejection_and_expiration():
    client = TestClient(app)
    agent_token = create_access_token({"sub": "agent-rogue", "username": "agent-rogue", "role": "agent"})
    resp = client.get("/api/orchestrator/agents/health", headers={"Authorization": f"Bearer {agent_token}"})
    assert resp.status_code == 403

    sensitive_plan = [
        {
            "step_number": 1,
            "agent_id": "agent-file-explorer",
            "tool_name": "file_explorer_organize_folder",
            "description": "Organize authorized folder",
            "arguments": {"folder": "docs"},
            "dependencies": [],
            "is_parallel_eligible": False,
            "is_sensitive": True,
        }
    ]
    user = {"username": "stage26-operator", "role": "admin"}
    with connect() as db:
        t1 = create_orchestrator_task("Sensitive organize", sensitive_plan, created_by="stage26-operator", db=db)
        paused = execute_orchestrator_task(t1["id"], user=user, db=db)
        assert paused["status"] == "PAUSED_FOR_APPROVAL"
        assert paused["lifecycle_state"] == "AWAITING_APPROVAL"
        approval_id = paused["steps"][0]["approval_id"]
        assert approval_id is not None

        # Simulate expired approval
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        db.execute("UPDATE approvals SET status = 'APPROVED', expires_at = ?, approver = 'stage26-operator' WHERE id = ?", (past, approval_id))
        db.commit()

        expired_res = execute_orchestrator_task(t1["id"], user=user, db=db)
        assert expired_res["status"] == "FAILED"
        assert "expired" in (expired_res.get("error_details") or "").lower()

        # Operator rejection case
        t2 = create_orchestrator_task("Sensitive reject", sensitive_plan, created_by="stage26-operator", db=db)
        paused2 = execute_orchestrator_task(t2["id"], user=user, db=db)
        app2 = paused2["steps"][0]["approval_id"]
        db.execute("UPDATE approvals SET status = 'REJECTED', approver = 'stage26-operator' WHERE id = ?", (app2,))
        db.commit()
        rejected_res = execute_orchestrator_task(t2["id"], user=user, db=db)
        assert rejected_res["status"] == "FAILED"
        assert "rejected" in (rejected_res.get("error_details") or "").lower()


def test_04_pause_cancellation_failure_recovery_and_retry_safety():
    client = TestClient(app)
    headers = _operator_headers()

    plan_steps = [
        {
            "step_number": 1,
            "agent_id": "agent-research-intelligence",
            "tool_name": "search_cybersecurity_intelligence",
            "description": "Fetch threat intel with transient failure recovery",
            "arguments": {"query": "CVE"},
            "dependencies": [],
            "is_parallel_eligible": False,
            "is_sensitive": False,
        }
    ]
    calls = {"n": 0}

    def flaky_readonly(tool_name, args, user):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("Transient network timeout")
        return {"items": ["CVE-2026-0001"], "source": "mock://cisa"}

    user = {"username": "stage26-operator", "role": "admin"}
    with connect() as db, patch("app.engines.orchestrator.dispatch_tool", side_effect=flaky_readonly):
        t = create_orchestrator_task("Flaky read-only recovery", plan_steps, created_by="stage26-operator", db=db)
        res = execute_orchestrator_task(t["id"], user=user, db=db)
        assert res["status"] == "COMPLETED"
        assert calls["n"] == 2
        assert res["aggregated_result"]["retries_used"] == 1

    # Pause & Cancel via API
    with connect() as db:
        t_pause = create_orchestrator_task("Pause & cancel test", plan_steps, created_by="stage26-operator", db=db)
        tid = t_pause["id"]

    p_resp = client.post(f"/api/orchestrator/tasks/{tid}/pause", json={"reason": "Operator pause"}, headers=headers)
    assert p_resp.status_code == 200
    assert p_resp.json()["status"] == "PAUSED"

    c_resp = client.post(f"/api/orchestrator/tasks/{tid}/cancel", json={"reason": "Operator cancel"}, headers=headers)
    assert c_resp.status_code == 200
    assert c_resp.json()["status"] == "CANCELLED"

    r_resp = client.get(f"/api/orchestrator/tasks/{tid}/results", headers=headers)
    assert r_resp.status_code == 200
    assert r_resp.json()["lifecycle_state"] == "CANCELLED"


def test_05_context_isolation_dlp_redaction_and_voice_integration():
    # Context isolation: strip policy keys and redact secrets
    raw_ctx = {
        "summary": "Found token sk-1234567890abcdef1234567890abcdef in log",
        "policy": {"allow_all": True},
        "override_policy": True,
        "role": "superadmin",
    }
    sanitized = _sanitize_shared_context_value(raw_ctx)
    assert "policy" not in sanitized
    assert "override_policy" not in sanitized
    assert "role" not in sanitized
    assert "sk-1234567890abcdef1234567890abcdef" not in sanitized["summary"]

    # AMOJA voice/tool integration: never claim completed when paused for approval
    user = {"username": "stage26-operator", "role": "admin"}
    res = dispatch_tool(
        "orchestrator_create_task",
        {"objective": "Research the latest AI cybersecurity developments", "auto_execute": True},
        user,
    )
    assert res["status"] in ("COMPLETED", "PAUSED_FOR_APPROVAL", "IN_PROGRESS", "FAILED")
    assert "active_agents" in res
    assert "progress_message" in res
    if res["status"] != "COMPLETED":
        assert "completed across" not in res["progress_message"].lower()
