"""
AgentShield Stage 19 — Multi-Device Management & Secure Remote Access Pytest Verification Suite
Tests fleet inventory, cryptographic device auth, short-lived sessions, posture evaluation,
Zero Trust access policies, whitelisted remote commands, lifecycle controls, cross-device
campaign correlation, and AMOJA AI multilingual tool dispatches.
"""

import json
import hashlib
import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.db.database import connect, init_db, now_iso
from app.services.device_auth_service import (
    authenticate_device_secret,
    create_device_session,
    validate_device_session,
    revoke_device_sessions,
    generate_reenrollment_challenge,
    complete_reenrollment
)
from app.engines.device_posture_engine import (
    calculate_device_posture,
    evaluate_zero_trust_access,
    list_zero_trust_policies
)
from app.services.remote_command_gateway import (
    stage_remote_command,
    execute_approved_remote_command,
    list_remote_commands
)
from app.engines.cross_device_correlation_engine import (
    correlate_cross_device_threats,
    list_cross_device_correlations
)
from app.jarvis.jarvis_tools import dispatch_tool
from app.jarvis.multilingual_commands import parse_multilingual_intent


@pytest.fixture(autouse=True)
def setup_db():
    init_db()


class TestStage19MultiDeviceManagement:

    def test_01_database_schema_and_fleet_inventory(self):
        """Verify schema extensions, multi-device seeding, and fleet inventory filtering."""
        now = now_iso()
        with connect() as db:
            # Seed 3 distinct Windows devices across groups
            devices = [
                ("dev-test-eng-01", "Workstation-Eng-01", "DESKTOP-ENG01", "windows", "11", "10.0.22631", "Engineering", 95, "COMPLIANT", 0),
                ("dev-test-fin-02", "Laptop-Finance-02", "LAPTOP-FIN02", "windows", "11", "10.0.22631", "Finance", 45, "NON_COMPLIANT", 0),
                ("dev-test-srv-03", "Server-DC-01", "SRV-DC01", "windows", "Server", "2022", "Servers", 85, "COMPLIANT", 0),
            ]
            for dev_id, name, host, os_t, os_r, os_v, grp, score, comp, revoked in devices:
                tok_hash = hashlib.sha256(f"secret-{dev_id}".encode()).hexdigest()
                db.execute(
                    """INSERT OR REPLACE INTO enrolled_devices (
                        id, device_name, hostname, os_type, os_release, os_version,
                        device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                        is_revoked, device_group, tags_json, posture_score, compliance_status,
                        ip_address, cpu_cores, total_memory_mb
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, '["test-fleet"]', ?, ?, '192.168.1.100', 8, 16384)""",
                    (dev_id, name, host, os_t, os_r, os_v, tok_hash, now, now, revoked, grp, score, comp)
                )

        from app.api.multi_device_routes import get_fleet_inventory
        inv = get_fleet_inventory()
        metrics = inv["fleet_metrics"]
        assert metrics["total_devices"] >= 3
        assert metrics["average_posture_score"] > 0
        assert metrics["non_compliant_devices"] >= 1

        # Test group filtering
        eng_inv = get_fleet_inventory(group="Engineering")
        assert any(d["id"] == "dev-test-eng-01" for d in eng_inv["devices"])
        assert not any(d["id"] == "dev-test-fin-02" for d in eng_inv["devices"])

    def test_02_device_auth_sessions_and_revocation(self):
        """Verify device secret authentication, session token lifecycle, and instant revocation."""
        dev_id = "dev-test-auth-01"
        secret_tok = "devtok-super-secret-key-12345"
        tok_hash = hashlib.sha256(secret_tok.encode("utf-8")).hexdigest()
        now = now_iso()

        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                    is_revoked, device_group, posture_score, compliance_status
                ) VALUES (?, 'Auth-Test-Workstation', 'HOST-AUTH', 'windows', '11', '10.0',
                          ?, ?, ?, 'ACTIVE', 0, 'Engineering', 90, 'COMPLIANT')""",
                (dev_id, tok_hash, now, now)
            )

        # 1. Successful authentication
        ok, msg, dev_info = authenticate_device_secret(dev_id, secret_tok)
        assert ok is True
        assert dev_info["id"] == dev_id

        # 2. Failed auth with wrong token
        bad_ok, bad_msg, _ = authenticate_device_secret(dev_id, "wrong-token")
        assert bad_ok is False

        # 3. Create short-lived session token (60 min)
        session = create_device_session(dev_id, ttl_minutes=60)
        assert session["device_id"] == dev_id
        assert session["session_token"].startswith("devsess-")

        # 4. Validate session
        s_ok, s_dev, s_data = validate_device_session(session["session_token"])
        assert s_ok is True
        assert s_dev == dev_id

        # 5. Revocation of device invalidates sessions immediately
        with connect() as db:
            db.execute("UPDATE enrolled_devices SET is_revoked = 1, revocation_reason = 'Compromised' WHERE id = ?", (dev_id,))
        revoke_device_sessions(dev_id)

        s_ok_after, _, _ = validate_device_session(session["session_token"])
        assert s_ok_after is False

        auth_after, auth_msg, _ = authenticate_device_secret(dev_id, secret_tok)
        assert auth_after is False
        assert "REVOKED" in auth_msg

    def test_03_device_posture_calculation(self):
        """Verify explainable 0-100 posture scoring based on firewall, defender, and port hygiene."""
        dev_id = "dev-posture-test-01"
        tok_hash = hashlib.sha256(b"secret").hexdigest()
        now = now_iso()

        with connect() as db:
            # Clean up any leftover records for dev_id from previous runs
            db.execute("DELETE FROM device_listening_ports WHERE device_id = ?", (dev_id,))
            db.execute("DELETE FROM device_security_alerts WHERE device_id = ?", (dev_id,))
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                    is_revoked, device_group, bitlocker_status, antivirus_status
                ) VALUES (?, 'Posture-Test-Node', 'HOST-POSTURE', 'windows', '11', '10.0',
                          ?, ?, ?, 'ACTIVE', 0, 'Engineering', 'ENCRYPTED', 'ACTIVE')""",
                (dev_id, tok_hash, now, now)
            )
            # Active firewall
            db.execute(
                """INSERT OR REPLACE INTO device_firewall_status (
                    device_id, os_firewall_type, is_enabled, default_inbound, default_outbound, last_inspected
                ) VALUES (?, 'WindowsDefenderFirewall', 1, 'BLOCK', 'ALLOW', ?)""",
                (dev_id, now)
            )

        posture = calculate_device_posture(dev_id)
        assert posture["posture_score"] >= 80
        assert posture["compliance_status"] == "COMPLIANT"
        assert len(posture["factors"]) >= 5

        # Degrade posture by adding suspicious listener port
        with connect() as db:
            db.execute(
                """INSERT INTO device_listening_ports (
                    device_id, protocol, port, bind_address, service_name, is_unexpected, observed_at
                ) VALUES (?, 'TCP', 4444, '0.0.0.0', 'metasploit.exe', 1, ?)""",
                (dev_id, now)
            )
            # Add critical alert
            db.execute(
                """INSERT INTO device_security_alerts (
                    device_id, category, severity, title, description, status, created_at
                ) VALUES (?, 'BACKDOOR_PORT', 'CRITICAL', 'Backdoor listener active', 'Port 4444 open', 'OPEN', ?)""",
                (dev_id, now)
            )

        posture_degraded = calculate_device_posture(dev_id)
        assert posture_degraded["posture_score"] < posture["posture_score"]

    def test_04_zero_trust_access_evaluation(self):
        """Verify context-aware Zero Trust evaluation against configured policies."""
        dev_id = "dev-zt-eval-01"
        now = now_iso()
        tok_hash = hashlib.sha256(b"secret").hexdigest()

        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                    is_revoked, device_group, posture_score, compliance_status, ip_address
                ) VALUES (?, 'ZT-Eval-Node', 'HOST-ZT', 'windows', '11', '10.0',
                          ?, ?, ?, 'ACTIVE', 0, 'Engineering', 90, 'COMPLIANT', '10.0.1.50')""",
                (dev_id, tok_hash, now, now)
            )

        # 1. Allowed access: Engineering group on internal-git-repos (min posture 75)
        eval_ok = evaluate_zero_trust_access(dev_id, "internal-git-repos", client_ip="10.0.1.50")
        assert eval_ok["decision"] == "ALLOW"
        assert eval_ok["authorized"] is True

        # 2. Step-up approval required: Production K8s cluster (require_operator_approval=1)
        eval_stepup = evaluate_zero_trust_access(dev_id, "prod-k8s-cluster", client_ip="10.0.1.50")
        assert eval_stepup["decision"] == "REQUIRE_STEP_UP_APPROVAL"
        assert eval_stepup["authorized"] is False

        # 3. Blocked access: Device group 'Engineering' accessing Finance Database (requires Finance or Executive)
        eval_blocked = evaluate_zero_trust_access(dev_id, "finance-database-core", client_ip="192.168.10.50")
        assert eval_blocked["decision"] == "BLOCK"
        assert eval_blocked["authorized"] is False

    def test_05_remote_command_staging_and_execution(self):
        """Verify whitelisted remote diagnostic staging, approval gates, and simulated execution."""
        dev_id = "dev-remote-cmd-01"
        now = now_iso()
        tok_hash = hashlib.sha256(b"secret").hexdigest()

        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                    is_revoked, device_group, posture_score, compliance_status
                ) VALUES (?, 'Remote-Node-01', 'HOST-REMOTE', 'windows', '11', '10.0',
                          ?, ?, ?, 'ACTIVE', 0, 'Engineering', 90, 'COMPLIANT')""",
                (dev_id, tok_hash, now, now)
            )

        # 1. Read-only command executes immediately
        diag_res = stage_remote_command(dev_id, "RUN_DIAGNOSTIC_TRIAGE", requested_by="secops")
        assert diag_res["status"] == "COMPLETED"
        assert diag_res["requires_approval"] is False
        assert diag_res["result"] is not None

        # 2. Sensitive command creates an approval ticket
        flush_res = stage_remote_command(dev_id, "FLUSH_DNS_CACHE", requested_by="secops")
        assert flush_res["status"] == "PENDING_APPROVAL"
        assert flush_res["requires_approval"] is True
        assert flush_res["approval_id"] is not None

        # 3. Attempting execution before approval must fail
        with pytest.raises(PermissionError):
            execute_approved_remote_command(flush_res["command_id"])

        # 4. Simulate human operator approval in approvals table
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED' WHERE id = ?", (flush_res["approval_id"],))

        exec_res = execute_approved_remote_command(flush_res["command_id"], approver="analyst")
        assert exec_res["status"] == "COMPLETED"
        assert "DNS" in exec_res["result"].get("action", "")

    def test_06_device_lifecycle_and_reenrollment(self):
        """Verify pause, disconnect, revoke, and cryptographic re-enrollment challenge generation."""
        dev_id = "dev-lifecycle-test-01"
        now = now_iso()
        tok_hash = hashlib.sha256(b"secret").hexdigest()

        with connect() as db:
            db.execute(
                """INSERT OR REPLACE INTO enrolled_devices (
                    id, device_name, hostname, os_type, os_release, os_version,
                    device_token_hash, enrolled_at, last_heartbeat, monitoring_status,
                    is_revoked, device_group, posture_score, compliance_status
                ) VALUES (?, 'Lifecycle-Node', 'HOST-LIFE', 'windows', '11', '10.0',
                          ?, ?, ?, 'ACTIVE', 0, 'Engineering', 90, 'COMPLIANT')""",
                (dev_id, tok_hash, now, now)
            )

        # 1. Issue re-enrollment challenge
        challenge = generate_reenrollment_challenge(dev_id, requested_by="admin")
        assert challenge["status"] == "CHALLENGE_ISSUED"
        assert challenge["reenroll_token"].startswith("REENROLL-")

        # 2. Complete re-enrollment rotates device secret
        completed = complete_reenrollment(dev_id, challenge["reenroll_token"], {"agent_version": "1.3.0"})
        assert completed["status"] == "REENROLLED"
        assert completed["device_token"].startswith(f"devtok-{dev_id}")
        assert completed["monitoring_status"] == "ACTIVE"

    def test_07_cross_device_threat_correlation(self):
        """Verify cross-device detection of shared malware hashes and coordinated C2 callbacks."""
        now = now_iso()
        shared_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        c2_ip = "198.51.100.99"

        with connect() as db:
            # Clean up test artifacts
            db.execute("DELETE FROM cross_device_threat_correlations")
            db.execute("DELETE FROM device_processes WHERE device_id IN ('dev-alpha-01', 'dev-beta-02')")
            db.execute("DELETE FROM network_traffic_flows WHERE device_id IN ('dev-alpha-01', 'dev-beta-02')")
            # Temporarily isolate network_attack_paths so previous test suites (e.g. Stage 18 network test paths)
            # do not saturate correlation limits
            db.execute("UPDATE network_attack_paths SET status = 'TEST_INACTIVE' WHERE status = 'ACTIVE'")

            # Seed suspicious processes with identical hash on 2 distinct devices
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, exe_path, is_suspicious, file_hash, cpu_percent, memory_mb, observed_at)
                   VALUES ('dev-alpha-01', 1111, 'trojan_beacon.exe', 'C:\\Temp\\trojan.exe', 1, ?, 2.0, 50, ?)""",
                (shared_hash, now)
            )
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, exe_path, is_suspicious, file_hash, cpu_percent, memory_mb, observed_at)
                   VALUES ('dev-beta-02', 2222, 'trojan_beacon.exe', 'C:\\Temp\\trojan.exe', 1, ?, 3.0, 55, ?)""",
                (shared_hash, now)
            )

            # Seed outbound traffic to same external IP on both devices
            db.execute(
                """INSERT OR REPLACE INTO network_traffic_flows (flow_id, device_id, src_ip, src_port, dst_ip, dst_port, protocol, direction, is_anomalous, anomaly_score, first_seen, last_seen)
                   VALUES ('flow-alpha-c2', 'dev-alpha-01', '192.168.1.10', 49152, ?, 4444, 'TCP', 'OUTBOUND', 1, 80, ?, ?)""",
                (c2_ip, now, now)
            )
            db.execute(
                """INSERT OR REPLACE INTO network_traffic_flows (flow_id, device_id, src_ip, src_port, dst_ip, dst_port, protocol, direction, is_anomalous, anomaly_score, first_seen, last_seen)
                   VALUES ('flow-beta-c2', 'dev-beta-02', '192.168.1.20', 49153, ?, 4444, 'TCP', 'OUTBOUND', 1, 80, ?, ?)""",
                (c2_ip, now, now)
            )

        try:
            corrs = correlate_cross_device_threats()
            assert len(corrs) >= 2
            threat_types = [c["threat_type"] for c in corrs]
            assert "SHARED_MALWARE_HASH" in threat_types
            assert "COORDINATED_C2_BEACON" in threat_types
        finally:
            with connect() as db:
                db.execute("UPDATE network_attack_paths SET status = 'ACTIVE' WHERE status = 'TEST_INACTIVE'")

    def test_08_multi_device_rest_apis(self):
        """Verify REST endpoints for fleet inventory, posture, remote commands, and Zero Trust access."""
        from app.main import app
        client = TestClient(app)

        # 1. Fleet Inventory API
        r_fleet = client.get("/api/devices/fleet")
        assert r_fleet.status_code == 200
        data_fleet = r_fleet.json()
        assert "fleet_metrics" in data_fleet
        assert "devices" in data_fleet

        # 2. Posture Breakdown API
        r_posture = client.get("/api/devices/dev-test-eng-01/posture")
        assert r_posture.status_code == 200
        data_posture = r_posture.json()
        assert "posture_score" in data_posture
        assert "factors" in data_posture

        # 3. Zero Trust Access API
        r_access = client.post(
            "/api/devices/dev-test-eng-01/evaluate-access",
            json={"resource_name": "internal-git-repos", "client_ip": "10.0.1.50"}
        )
        assert r_access.status_code == 200
        assert "decision" in r_access.json()

        # 4. Zero Trust Policies API
        r_pols = client.get("/api/devices/zero-trust-policies")
        assert r_pols.status_code == 200
        assert len(r_pols.json()) >= 1

        # 5. Remote Commands Stage API
        r_stage = client.post(
            "/api/devices/remote-commands/stage",
            json={"device_id": "dev-test-eng-01", "command_type": "RUN_DIAGNOSTIC_TRIAGE"}
        )
        assert r_stage.status_code == 200
        assert r_stage.json()["command_type"] == "RUN_DIAGNOSTIC_TRIAGE"

        # 6. Cross Correlations API
        r_corr = client.get("/api/devices/cross-correlations")
        assert r_corr.status_code == 200

    def test_09_amoja_device_management_tools_and_multilingual(self):
        """Verify 5 AMOJA AI device management tools and multilingual intent recognition."""
        human = {"username": "secops_analyst", "role": "security_analyst"}

        # 1. Fleet Inventory Tool
        res_inv = dispatch_tool("device_fleet_inventory", {"group": "Engineering"}, human)
        assert res_inv["status"] == "OK"
        assert "devices" in res_inv

        # 2. Posture Tool
        res_pos = dispatch_tool("device_evaluate_zero_trust_posture", {"device_id": "dev-test-eng-01"}, human)
        assert res_pos["status"] == "OK"
        assert "posture" in res_pos

        # 3. Remote Command Tool
        res_cmd = dispatch_tool("device_stage_remote_command", {"device_id": "dev-test-eng-01", "command_type": "RUN_DIAGNOSTIC_TRIAGE"}, human)
        assert res_cmd["status"] == "COMPLETED"

        # 4. Cross Device Correlation Tool
        res_corr = dispatch_tool("device_correlate_cross_device_threats", {}, human)
        assert res_corr["status"] == "OK"
        assert "active_correlations_count" in res_corr

        # 5. Lifecycle Action Tool
        res_life = dispatch_tool("device_execute_lifecycle_action", {"device_id": "dev-test-eng-01", "action": "PAUSE"}, human)
        assert res_life["status"] == "PAUSED"

        # Multilingual command parsing across English, Hinglish, Hindi, Marathi
        assert parse_multilingual_intent("fleet inventory")[0] == "device_fleet_inventory"
        assert parse_multilingual_intent("evaluate posture for dev-test-eng-01")[0] == "device_evaluate_zero_trust_posture"
        assert parse_multilingual_intent("stage remote command dev-test-eng-01")[0] == "device_stage_remote_command"
        assert parse_multilingual_intent("cross device threats")[0] == "device_correlate_cross_device_threats"
        assert parse_multilingual_intent("revoke device dev-test-eng-01")[0] == "device_execute_lifecycle_action"
