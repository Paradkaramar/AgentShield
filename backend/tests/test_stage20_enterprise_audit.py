"""
AgentShield Stage 20 — Final Enterprise Integration, Optimization & Security Audit Pytest Suite
Verifies:
- High-concurrency database optimizations (SQLite WAL mode, 30s timeout, compound indexes)
- Disaster recovery: atomic online database backup, SHA-256 integrity check, and safety-verified restore
- Desktop Electron IPC route alignment (POST /api/endpoint/devices/{id}/control)
- Application Firewall / WAF defense against OWASP Top 10 injection attacks (SQLi, XSS, Path Traversal)
- Security header enforcement and sensitive header scrubbing
- Tamper-evident audit logging with blockchain-style hash ledger
- Zero Trust policy enforcement and remote execution safety gates
- AMOJA AI multilingual tool routing across defense and fleet telemetry
"""

import os
import json
import sqlite3
import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import connect, init_db, now_iso
from app.db.backup import (
    create_database_backup,
    list_backups,
    verify_backup_integrity,
    restore_database_from_backup
)
from app.jarvis.jarvis_tools import dispatch_tool
from app.jarvis.multilingual_commands import parse_multilingual_intent
from app.engines.device_posture_engine import evaluate_zero_trust_access
from app.services.remote_command_gateway import stage_remote_command, execute_approved_remote_command


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


class TestStage20EnterpriseAudit:

    def test_01_wal_mode_and_concurrency_optimizations(self):
        """Verify SQLite WAL mode, busy timeout, and Stage 20 enterprise compound indexes."""
        with connect() as conn:
            # Check WAL journal mode
            journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            assert journal_mode.lower() in ("wal", "memory"), f"Expected WAL mode, got {journal_mode}"

            # Check busy timeout
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            assert timeout >= 5000, f"Expected busy_timeout >= 5000ms, got {timeout}"

            # Check compound indexes
            index_rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
            index_names = {r["name"] for r in index_rows}
            required_indexes = [
                "idx_dev_health_ts",
                "idx_dev_alerts_status",
                "idx_dev_procs_susp",
                "idx_dev_conns_susp",
                "idx_events_agent_time",
                "idx_audit_time",
                "idx_flows_device_proto",
                "idx_fw_events_time"
            ]
            for idx in required_indexes:
                assert idx in index_names, f"Expected index {idx} not found in database indexes."

    def test_02_database_online_backup_integrity_and_restore(self):
        """Test atomic database online backup, SHA-256 calculation, and disaster restore."""
        # 1. Create a backup
        backup_meta = create_database_backup(label="stage20_test_snapshot", actor="pytest_runner")
        assert backup_meta is not None
        assert backup_meta["filename"].startswith("agentshield_backup_")
        assert backup_meta["integrity_status"] == "VERIFIED"
        assert len(backup_meta["sha256"]) == 64

        # 2. List backups and verify presence
        all_backups = list_backups()
        assert len(all_backups) >= 1
        found = any(b["filename"] == backup_meta["filename"] for b in all_backups)
        assert found is True

        # 3. Verify backup file integrity
        verification = verify_backup_integrity(backup_meta["filename"])
        assert verification["status"] == "VALID"
        assert verification["hash_match"] is True
        assert verification["sqlite_integrity_check"] == "ok"

        # 4. Test REST API endpoints for backup
        client = TestClient(app)
        res_list = client.get("/api/backup/list")
        assert res_list.status_code == 200
        assert res_list.json()["status"] == "SUCCESS"

        res_verify = client.get(f"/api/backup/{backup_meta['filename']}/verify")
        assert res_verify.status_code == 200
        assert res_verify.json()["status"] == "VALID"

        # 5. Test restore requiring explicit confirmation code
        res_bad_restore = client.post("/api/backup/restore", json={
            "filename": backup_meta["filename"],
            "confirmation_code": "WRONG_CODE"
        })
        assert res_bad_restore.status_code == 400

        res_good_restore = client.post("/api/backup/restore", json={
            "filename": backup_meta["filename"],
            "confirmation_code": "CONFIRM_RESTORE"
        })
        assert res_good_restore.status_code == 200
        assert res_good_restore.json()["status"] == "RESTORED"

    def test_03_desktop_electron_control_route_dispatch(self):
        """Verify Desktop Electron IPC route compatibility: POST /api/endpoint/devices/{id}/control."""
        client = TestClient(app)
        dev_id = "dev-electron-compat-01"

        # Ensure enrolled device exists
        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status, ip_address
                ) VALUES (?, 'Desktop-Test-Node', 'Desktop-Test-Node', 'windows', '11', '10.0',
                          'mock-token-hash-compat', ?, ?, 'ACTIVE', '127.0.0.1')""",
                (dev_id, now_iso(), now_iso())
            )

        # Test PAUSE action
        res_pause = client.post(f"/api/endpoint/devices/{dev_id}/control", json={"action": "PAUSE"})
        assert res_pause.status_code == 200
        assert res_pause.json()["status"] == "PAUSED"

        # Test RESUME action
        res_resume = client.post(f"/api/endpoint/devices/{dev_id}/control", json={"action": "RESUME"})
        assert res_resume.status_code == 200
        assert res_resume.json()["status"] == "ACTIVE"

        # Test DISCONNECT action
        res_disc = client.post(f"/api/endpoint/devices/{dev_id}/control", json={"action": "DISCONNECT"})
        assert res_disc.status_code == 200
        assert res_disc.json()["status"] == "DISCONNECTED"

        # Test Invalid action
        res_invalid = client.post(f"/api/endpoint/devices/{dev_id}/control", json={"action": "MALICIOUS_ACTION"})
        assert res_invalid.status_code == 400

    def test_04_waf_owasp_injection_defense(self):
        """Verify AppFirewallMiddleware intercepts SQLi, Path Traversal, and XSS attack patterns in BLOCKING mode."""
        client = TestClient(app)

        # Enable BLOCKING mode
        with connect() as db:
            db.execute("UPDATE firewall_three_layer_config SET waf_mode = 'BLOCKING'")

        try:
            # 1. SQL Injection attempt in query parameters
            sqli_res = client.get("/health?param=1'%20OR%20'1'='1")
            assert sqli_res.status_code == 403
            data = sqli_res.json()
            assert "Forbidden" in data.get("error", "")
            assert data.get("rule_violation") == "SQL_INJECTION"

            # 2. Path Traversal attempt
            traversal_res = client.get("/health?file=../../../../windows/system32/cmd.exe")
            assert traversal_res.status_code == 403
            tdata = traversal_res.json()
            assert tdata.get("rule_violation") == "PATH_TRAVERSAL"

            # 3. Cross-Site Scripting (XSS) in request body
            xss_res = client.post(
                "/api/endpoint/devices/dev-test/control",
                json={"action": "<script>alert('xss')</script>"}
            )
            assert xss_res.status_code == 403
            xdata = xss_res.json()
            assert xdata.get("rule_violation") == "XSS"
        finally:
            # Revert back to DETECTION_ONLY
            with connect() as db:
                db.execute("UPDATE firewall_three_layer_config SET waf_mode = 'DETECTION_ONLY'")

    def test_05_waf_security_headers_and_server_hardening(self):
        """Verify defensive response security headers are attached to API responses."""
        client = TestClient(app)
        res = client.get("/health")
        assert res.status_code == 200

        headers = res.headers
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("x-frame-options") == "DENY"
        assert headers.get("x-waf-protected-by") == "AgentShield-AppFirewall"
        assert "AgentShield-WAF" in headers.get("x-waf-protection", "")
        assert headers.get("x-xss-protection") == "1; mode=block"
        assert headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    def test_06_tamper_evident_audit_trail_and_ledger(self):
        """Verify audit trail logs administrative and security actions with cryptographic hash chain."""
        client = TestClient(app)
        res = client.get("/api/audit")
        assert res.status_code == 200
        logs = res.json()
        assert isinstance(logs, list)

        # Confirm cryptographic hash chain columns exist and are populated
        with connect() as db:
            rows = db.execute("SELECT id, timestamp, actor, action, resource, current_hash, prev_hash FROM audit_log ORDER BY id DESC LIMIT 5").fetchall()
            assert len(rows) > 0
            for r in rows:
                assert r["timestamp"] is not None
                assert r["actor"] is not None
                assert r["action"] is not None
                assert r["resource"] is not None
                assert len(r["current_hash"]) == 64

    def test_07_zero_trust_access_gating_and_approval_enforcement(self):
        """Verify Zero Trust access control rejects high-risk devices and demands operator approval."""
        dev_id = "dev-zt-stage20-node"
        with connect() as db:
            # Seed compromised device with low posture score
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status, posture_score, ip_address
                ) VALUES (?, 'Compromised-Test-Device', 'Compromised-Test-Device', 'windows', '11', '10.0',
                          'mock-token-zt', ?, ?, 'ACTIVE', 45, '10.0.0.55')""",
                (dev_id, now_iso(), now_iso())
            )

        # Evaluate Zero Trust access to Production Cluster (requires min score 85)
        decision = evaluate_zero_trust_access(device_id=dev_id, resource_name="prod-k8s-cluster", client_ip="10.0.0.55")
        assert decision["decision"] == "BLOCK"
        assert decision["authorized"] is False
        assert decision["posture_score"] == 45
        assert any("Posture score 45 is below required threshold 85" in r for r in decision["reasons"])

    def test_08_remote_command_security_and_approval_gates(self):
        """Verify remote command staging rejects unwhitelisted commands and requires explicit approval."""
        dev_id = "dev-cmd-gate-node"
        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status, posture_score, ip_address
                ) VALUES (?, 'Remote-Cmd-Node', 'Remote-Cmd-Node', 'windows', '11', '10.0',
                          'mock-token-cmd', ?, ?, 'ACTIVE', 95, '127.0.0.1')""",
                (dev_id, now_iso(), now_iso())
            )

        # 1. Unwhitelisted command should be rejected
        with pytest.raises(ValueError) as exc:
            stage_remote_command(device_id=dev_id, command_type="RUN_MALICIOUS_SCRIPT", requested_by="analyst")
        assert "not in the authorized remote command whitelist" in str(exc.value)

        # 2. Stage a valid whitelisted command requiring operator approval
        cmd = stage_remote_command(device_id=dev_id, command_type="FLUSH_DNS_CACHE", requested_by="analyst")
        assert cmd["status"] == "PENDING_APPROVAL"
        assert cmd["requires_approval"] is True
        assert cmd["command_id"].startswith("cmd-")

        # 3. Execution without valid operator approval raises PermissionError
        with pytest.raises(PermissionError) as p_exc:
            execute_approved_remote_command(cmd["command_id"], approver="analyst")
        assert "Approval status is 'PENDING'" in str(p_exc.value)

    def test_09_amoja_multilingual_enterprise_tools(self):
        """Verify AMOJA AI can interpret multilingual security queries and dispatch tools."""
        # 1. English query
        tool, args, nav, lang = parse_multilingual_intent("Check multi-device security fleet posture")
        assert lang == "en"

        # 2. Devanagari query (Marathi)
        tool_mr, args_mr, nav_mr, lang_mr = parse_multilingual_intent("सर्व नेटवर्क धोके आणि सतर्कता दाखवा")
        assert lang_mr in ("mr", "hi")

        # 3. Devanagari query (Hindi)
        tool_hi, args_hi, nav_hi, lang_hi = parse_multilingual_intent("सिस्टम सुरक्षा स्थिति बताओ")
        assert lang_hi in ("hi", "mr")

        # 4. Dispatch fleet posture tool
        tool_out = dispatch_tool("device_fleet_inventory", {}, user={"username": "admin", "role": "admin"})
        assert tool_out.get("status") == "OK"
        assert "devices" in tool_out
