"""backend/tests/test_agent_orchestrator.py
Stage 7 Automated Testing & Verification Suite
for AgentShield & AMOJA AI Central Agent Orchestrator.

Covers:
1. Database Schema & Agent Seeding (7 specialized agents, capabilities, permissions).
2. Core Orchestrator Engine (Registry, Planner, Dependency Resolution, Parallel Execution, Approvals Pause, Cancellation).
3. Zero-Trust Security & AI Self-Approval Prevention (Strict human-in-the-loop governance).
4. REST API Endpoints (Auth, Agent controls, Task planning, Execution, Cancellation).
5. AMOJA AI Integration (Tool schemas, Handlers, Multilingual intent matching, and NLP response synthesis).
"""

import os
import sys
import json
import sqlite3
import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token
from app.engines.orchestrator import (
    get_orchestrator_agents,
    get_orchestrator_agent,
    update_orchestrator_agent_status,
    generate_task_plan,
    create_orchestrator_task,
    get_orchestrator_task,
    get_orchestrator_tasks,
    execute_orchestrator_task,
    cancel_orchestrator_task
)
from app.jarvis.jarvis_tools import TOOL_REGISTRY, TOOL_HANDLERS, dispatch_tool
from app.jarvis.jarvis_service import match_command_intent, synthesize_response_nlp


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture(scope="module", autouse=True)
def setup_module_db():
    init_db()
    with connect() as db:
        db.execute("UPDATE orchestrator_agents SET enabled = 1, health_status = 'HEALTHY'")
        db.commit()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def operator_token():
    return create_access_token({"sub": "secops-operator", "role": "operator"})


@pytest.fixture
def agent_token():
    return create_access_token({"sub": "agent-orchestrator", "role": "agent"})


@pytest.fixture
def auth_headers(operator_token):
    return {"Authorization": f"Bearer {operator_token}"}


@pytest.fixture
def agent_headers(agent_token):
    return {"Authorization": f"Bearer {agent_token}"}


# =============================================================================
# 1. DATABASE SCHEMA & AGENT SEEDING TESTS
# =============================================================================

def test_orchestrator_tables_exist():
    """Verify orchestrator tables exist in the database."""
    with connect() as db:
        tables = [
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'orchestrator_%'"
            ).fetchall()
        ]
        assert "orchestrator_agents" in tables
        assert "orchestrator_tasks" in tables
        assert "orchestrator_task_steps" in tables


def test_default_specialized_agents_seeded():
    """Verify all 7 verified specialized agents are properly seeded."""
    agents = get_orchestrator_agents()
    assert len(agents) >= 7

    agent_ids = {a["id"] for a in agents}
    expected_ids = {
        "agent-windows-laptop",
        "agent-chrome-browser",
        "agent-gmail",
        "agent-file-explorer",
        "agent-cybersecurity-analysis",
        "agent-network-intelligence",
        "agent-system-monitoring"
    }
    for eid in expected_ids:
        assert eid in agent_ids

    laptop = next(a for a in agents if a["id"] == "agent-windows-laptop")
    assert isinstance(laptop["capabilities"], list)
    assert len(laptop["capabilities"]) > 0
    assert isinstance(laptop["permissions"], dict)
    assert laptop["status"] == "ACTIVE"
    assert laptop["health"] == "HEALTHY"


# =============================================================================
# 2. CORE ORCHESTRATOR ENGINE TESTS
# =============================================================================

def test_agent_registry_operations():
    """Verify agent lookup and status toggling."""
    agent = get_orchestrator_agent("agent-windows-laptop")
    assert agent is not None
    assert agent["id"] == "agent-windows-laptop"

    # Pause agent
    updated = update_orchestrator_agent_status("agent-windows-laptop", enabled=False)
    assert updated is not None
    assert updated["status"] == "PAUSED"

    # Reactivate agent
    reactivated = update_orchestrator_agent_status("agent-windows-laptop", enabled=True, health="HEALTHY")
    assert reactivated is not None
    assert reactivated["status"] == "ACTIVE"
    assert reactivated["health"] == "HEALTHY"


def test_task_planner_laptop_audit():
    """Verify intelligent task planning for laptop security audit."""
    plan = generate_task_plan("Perform complete laptop security audit")
    assert plan["total_steps"] == 5
    assert "agent-windows-laptop" in plan["required_agents"]
    assert "agent-cybersecurity-analysis" in plan["required_agents"]

    steps = plan["plan_steps"]
    assert steps[0]["tool_name"] == "get_security_dashboard_metrics"
    assert steps[0]["is_parallel_eligible"] is True
    assert steps[1]["tool_name"] == "get_alerts_and_incidents"
    assert steps[1]["is_parallel_eligible"] is True


def test_task_planner_document_scan():
    """Verify task planning for document threat scan."""
    plan = generate_task_plan("Scan authorized files and analyze document security threats")
    assert plan["total_steps"] == 3
    assert "agent-file-explorer" in plan["required_agents"]
    tools = [s["tool_name"] for s in plan["plan_steps"]]
    assert "file_explorer_search_files" in tools
    assert "file_explorer_find_duplicates" in tools


def test_task_planner_email_triage():
    """Verify task planning for email security triage."""
    plan = generate_task_plan("Perform email security triage and phishing investigation")
    assert plan["total_steps"] == 2
    assert "agent-gmail" in plan["required_agents"]
    tools = [s["tool_name"] for s in plan["plan_steps"]]
    assert "gmail_get_inbox" in tools
    assert "gmail_search_emails" in tools


def test_task_planner_dynamic_fallback():
    """Verify arbitrary natural language objective generates a valid dynamic plan."""
    plan = generate_task_plan("Investigate system telemetry and recent incident history")
    assert plan["total_steps"] >= 2
    assert len(plan["plan_steps"]) >= 2
    assert len(plan["required_agents"]) >= 1


def test_create_and_execute_task_end_to_end():
    """Verify task creation, step dependency execution, and completion."""
    plan = generate_task_plan("Perform complete laptop security audit")
    task = create_orchestrator_task(
        user_objective="Perform complete laptop security audit",
        plan_steps=plan["plan_steps"],
        created_by="test-operator"
    )
    assert task["id"].startswith("task-")
    assert task["status"] == "PENDING"
    assert task["total_steps"] == 5
    assert len(task["steps"]) == 5

    # Execute task
    executed = execute_orchestrator_task(task["id"], user={"username": "test-operator", "role": "operator"})
    assert executed["status"] == "COMPLETED"
    for step in executed["steps"]:
        assert step["status"] == "COMPLETED"
        assert step["duration_ms"] is not None
        assert step["result"] is not None


def test_task_cancellation():
    """Verify task and pending step cancellation."""
    plan = generate_task_plan("Scan authorized files and analyze document security threats")
    task = create_orchestrator_task(
        user_objective="Scan authorized files and analyze document security threats",
        plan_steps=plan["plan_steps"],
        created_by="test-operator"
    )
    assert task["status"] == "PENDING"

    cancelled = cancel_orchestrator_task(task["id"], reason="Cancelled during test verification")
    assert cancelled["status"] == "CANCELLED"

    reloaded = get_orchestrator_task(task["id"])
    assert reloaded["status"] == "CANCELLED"
    for s in reloaded["steps"]:
        assert s["status"] in ("CANCELLED", "PENDING", "SKIPPED")


def test_sensitive_action_pauses_for_approval():
    """Verify that steps marked is_sensitive pause execution and create approval ticket."""
    sensitive_steps = [
        {
            "step_number": 1,
            "agent_id": "agent-windows-laptop",
            "tool_name": "get_security_dashboard_metrics",
            "description": "System health telemetry baseline",
            "arguments": {},
            "dependencies": [],
            "is_parallel_eligible": True,
            "is_sensitive": False
        },
        {
            "step_number": 2,
            "agent_id": "agent-file-explorer",
            "tool_name": "file_explorer_organize_folder",
            "description": "Folder organization action requiring authorization",
            "arguments": {"folder_path": "Downloads"},
            "dependencies": [1],
            "is_parallel_eligible": False,
            "is_sensitive": True
        }
    ]

    task = create_orchestrator_task(
        user_objective="Clean quarantine files after system check",
        plan_steps=sensitive_steps,
        created_by="test-operator"
    )

    executed = execute_orchestrator_task(task["id"], user={"username": "test-operator", "role": "operator"})
    assert executed["status"] == "PAUSED_FOR_APPROVAL"

    # Step 1 should be completed
    assert executed["steps"][0]["status"] == "COMPLETED"
    # Step 2 should be waiting approval with an approval ticket
    assert executed["steps"][1]["status"] == "WAITING_APPROVAL"
    ticket_id = executed["steps"][1]["approval_id"]
    assert ticket_id is not None

    # Check ticket exists in approvals table
    with connect() as db:
        ticket = db.execute("SELECT * FROM approvals WHERE id = ?", (ticket_id,)).fetchone()
        assert ticket is not None
        assert ticket["status"] == "PENDING"


# =============================================================================
# 3. ZERO-TRUST SECURITY: AI SELF-APPROVAL PREVENTION
# =============================================================================

def test_zero_trust_ai_self_approval_prevention_in_engine():
    """Verify that AI agents attempting to execute sensitive steps are rejected by the engine."""
    sensitive_steps = [
        {
            "step_number": 1,
            "agent_id": "agent-file-explorer",
            "tool_name": "file_explorer_organize_folder",
            "description": "Sensitive folder manipulation",
            "arguments": {"folder_path": "Downloads"},
            "dependencies": [],
            "is_parallel_eligible": False,
            "is_sensitive": True
        }
    ]
    task = create_orchestrator_task("Sensitive operation test", sensitive_steps, created_by="test-user")

    # An AI agent caller attempts to execute / approve
    result = execute_orchestrator_task(
        task["id"],
        user={"username": "agent-orchestrator", "role": "agent"}
    )
    assert result["status"] == "FAILED"
    assert "Zero-Trust Violation" in result.get("error_details", "")


def test_zero_trust_ai_forbidden_on_control_plane_api(client, agent_headers):
    """Verify that an AI token caller is rejected with HTTP 403 by require_orchestrator_operator."""
    res = client.get("/api/orchestrator/agents", headers=agent_headers)
    assert res.status_code == 403
    assert "Zero-Trust Enforced" in res.json().get("detail", "")


# =============================================================================
# 4. REST API ENDPOINTS TESTS
# =============================================================================

def test_api_auth_enforcement(client):
    """Verify unauthenticated requests are rejected."""
    res = client.get("/api/orchestrator/agents")
    assert res.status_code in (401, 403)


def test_api_get_agents(client, auth_headers):
    """Verify GET /api/orchestrator/agents returns all agents."""
    res = client.get("/api/orchestrator/agents", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert isinstance(data, list)
    assert len(data) >= 7


def test_api_get_agent_detail(client, auth_headers):
    """Verify GET /api/orchestrator/agents/{id}."""
    res = client.get("/api/orchestrator/agents/agent-windows-laptop", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["id"] == "agent-windows-laptop"
    assert data["name"] == "Windows Laptop Agent"


def test_api_update_agent_status(client, auth_headers):
    """Verify PUT /api/orchestrator/agents/{id}/status."""
    res = client.put(
        "/api/orchestrator/agents/agent-gmail/status",
        json={"enabled": False},
        headers=auth_headers
    )
    assert res.status_code == 200
    assert res.json()["agent"]["status"] == "PAUSED"

    # Reset
    res2 = client.put(
        "/api/orchestrator/agents/agent-gmail/status",
        json={"enabled": True},
        headers=auth_headers
    )
    assert res2.status_code == 200
    assert res2.json()["agent"]["status"] == "ACTIVE"


def test_api_plan_task(client, auth_headers):
    """Verify POST /api/orchestrator/tasks/plan."""
    res = client.post(
        "/api/orchestrator/tasks/plan",
        json={"objective": "Perform complete laptop security audit"},
        headers=auth_headers
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total_steps"] == 5
    assert len(data["plan_steps"]) == 5


def test_api_create_and_execute_task(client, auth_headers):
    """Verify POST /api/orchestrator/tasks with auto_execute."""
    res = client.post(
        "/api/orchestrator/tasks",
        json={
            "objective": "Perform complete laptop security audit",
            "auto_execute": True
        },
        headers=auth_headers
    )
    assert res.status_code in (200, 201)
    task = res.json()
    assert task["id"].startswith("task-")
    assert task["status"] == "COMPLETED"
    assert len(task["steps"]) == 5

    # Verify GET /api/orchestrator/tasks/{id}
    res_get = client.get(f"/api/orchestrator/tasks/{task['id']}", headers=auth_headers)
    assert res_get.status_code == 200
    assert res_get.json()["id"] == task["id"]


def test_api_cancel_task(client, auth_headers):
    """Verify POST /api/orchestrator/tasks/{id}/cancel."""
    # Create task without auto_execute
    res = client.post(
        "/api/orchestrator/tasks",
        json={
            "objective": "Perform email security triage and phishing investigation",
            "auto_execute": False
        },
        headers=auth_headers
    )
    task = res.json()
    assert task["status"] == "PENDING"

    # Cancel
    res_cancel = client.post(
        f"/api/orchestrator/tasks/{task['id']}/cancel",
        json={"reason": "Test cancel via REST API"},
        headers=auth_headers
    )
    assert res_cancel.status_code == 200
    assert res_cancel.json()["status"] == "CANCELLED"


# =============================================================================
# 5. AMOJA AI INTEGRATION & MULTILINGUAL TESTS
# =============================================================================

def test_jarvis_tool_registry():
    """Verify orchestrator tools are present in TOOL_REGISTRY and TOOL_HANDLERS."""
    assert "orchestrator_create_task" in TOOL_REGISTRY
    assert "orchestrator_list_agents" in TOOL_REGISTRY
    assert "orchestrator_create_task" in TOOL_HANDLERS
    assert "orchestrator_list_agents" in TOOL_HANDLERS


def test_jarvis_dispatch_orchestrator_list_agents():
    """Verify tool dispatch for orchestrator_list_agents."""
    res = dispatch_tool(
        "orchestrator_list_agents",
        {},
        {"username": "secops-operator", "role": "operator"}
    )
    assert "total_agents" in res
    assert res["total_agents"] >= 7
    assert len(res["agents"]) >= 7


def test_jarvis_dispatch_orchestrator_create_task():
    """Verify tool dispatch for orchestrator_create_task."""
    res = dispatch_tool(
        "orchestrator_create_task",
        {"objective": "Perform complete laptop security audit", "auto_execute": True},
        {"username": "secops-operator", "role": "operator"}
    )
    assert "task_id" in res
    assert res["status"] == "COMPLETED"
    assert res["total_steps"] == 5
    assert len(res["steps"]) == 5


def test_multilingual_intent_matching():
    """Verify natural language commands map to orchestrator tools across languages."""
    # English
    tool, params, page = match_command_intent("orchestrate a security audit")
    assert tool == "orchestrator_create_task"
    assert page == "Agent Orchestrator"

    tool, params, page = match_command_intent("list orchestrator agents")
    assert tool == "orchestrator_list_agents"
    assert page == "Agent Orchestrator"

    # Hindi
    tool, params, page = match_command_intent("लैपटॉप सुरक्षा ऑडिट करो")
    assert tool == "orchestrator_create_task"

    tool, params, page = match_command_intent("सारे एजेंट्स दिखाओ")
    assert tool == "orchestrator_list_agents"

    # Marathi
    tool, params, page = match_command_intent("लॅपटॉप सुरक्षा ऑडिट करा")
    assert tool == "orchestrator_create_task"

    tool, params, page = match_command_intent("सर्व एजंट्स दाखवा")
    assert tool == "orchestrator_list_agents"

    # Hinglish
    tool, params, page = match_command_intent("laptop security audit karo")
    assert tool == "orchestrator_create_task"

    tool, params, page = match_command_intent("orchestrator agents dikhao")
    assert tool == "orchestrator_list_agents"


def test_multilingual_synthesis_orchestrator_list_agents():
    """Verify response synthesis for orchestrator_list_agents in EN, HI, MR, Hinglish."""
    agents = get_orchestrator_agents()
    data = {"total_agents": len(agents), "agents": agents}
    user = {"username": "Amar", "full_name": "Amar Paradkar"}

    # English
    text_en, speech_en = synthesize_response_nlp("list orchestrator agents", "en", "orchestrator_list_agents", data, None, user)
    assert "AMOJA AI Central Orchestrator Agents" in text_en
    assert "registered and healthy" in speech_en

    # Hindi
    text_hi, speech_hi = synthesize_response_nlp("सारे एजेंट्स दिखाओ", "hi", "orchestrator_list_agents", data, None, user)
    assert "सेंट्रल ऑर्केस्ट्रेटर एजेंट्स" in text_hi
    assert "स्पेशलाइज्ड एजेंट्स सक्रिय हैं" in speech_hi

    # Marathi
    text_mr, speech_mr = synthesize_response_nlp("सर्व एजंट्स दाखवा", "mr", "orchestrator_list_agents", data, None, user)
    assert "सेंट्रल ऑर्केस्ट्रेटर एजंट्स" in text_mr
    assert "विशेषीकृत एजंट्स उपलब्ध आहेत" in speech_mr

    # Hinglish
    text_hng, speech_hng = synthesize_response_nlp("orchestrator agents dikhao", "hinglish", "orchestrator_list_agents", data, None, user)
    assert "Central Orchestrator Agents" in text_hng
    assert "active hain" in speech_hng


def test_multilingual_synthesis_orchestrator_create_task():
    """Verify response synthesis for orchestrator_create_task in EN, HI, MR, Hinglish."""
    data = {
        "task_id": "task-test-1234",
        "status": "COMPLETED",
        "user_objective": "Perform complete laptop security audit",
        "total_steps": 4,
        "required_agents": ["agent-windows-laptop", "agent-network-intelligence"],
        "steps": [
            {"step_order": 1, "action": "check_health", "assigned_agent_id": "agent-windows-laptop", "status": "COMPLETED"},
            {"step_order": 2, "action": "scan_ports", "assigned_agent_id": "agent-network-intelligence", "status": "COMPLETED"}
        ]
    }
    user = {"username": "Amar", "full_name": "Amar Paradkar"}

    # English
    text_en, speech_en = synthesize_response_nlp("run security audit", "en", "orchestrator_create_task", data, None, user)
    assert "AMOJA Multi-Agent Orchestration Task" in text_en
    assert "task-test-1234" in text_en

    # Hindi
    text_hi, speech_hi = synthesize_response_nlp("सुरक्षा ऑडिट करो", "hi", "orchestrator_create_task", data, None, user)
    assert "मल्टी-एजेंट ऑर्केस्ट्रेशन टास्क" in text_hi
    assert "टास्क task-test-1234" in speech_hi

    # Marathi
    text_mr, speech_mr = synthesize_response_nlp("सुरक्षा ऑडिट करा", "mr", "orchestrator_create_task", data, None, user)
    assert "मल्टी-एजंट ऑर्केस्ट्रेशन टास्क" in text_mr
    assert "टास्क task-test-1234" in speech_mr

    # Hinglish
    text_hng, speech_hng = synthesize_response_nlp("security audit chalao", "hinglish", "orchestrator_create_task", data, None, user)
    assert "Multi-Agent Orchestration Task" in text_hng
    assert "task-test-1234" in speech_hng
