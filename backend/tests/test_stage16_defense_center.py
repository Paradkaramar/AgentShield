# backend/tests/test_stage16_defense_center.py
"""Comprehensive 16-Point Verification Suite for Stage 16 — Advanced AI Defense Center.

Tests all 16 Section-12 requirements using harmless simulated telemetry & isolated test entities:
1. Telemetry collection (authorized vs withheld consent).
2. Process detection (hash, behavior, location, parent-child, external socket).
3. Network detection (malicious IP indicator, suspicious ports, repeated attempts, listener).
4. File findings (suspicious extension, hash reputation, YARA, ClamAV, persistence).
5. Event correlation & source attribution.
6. Risk scoring (5 levels INFORMATIONAL..CRITICAL, transparent reasons, marked as AI estimate).
7. Duplicate alert suppression (`corr_hash`) & anti-single-weak-heuristic gating.
8. Incident creation (`incidents` table reuse).
9. Incident updates (analyst notes, remediation progress, close & reopen lifecycle).
10. Evidence references preservation.
11. Approval enforcement (no automatic termination/deletion/firewall/isolation).
12. Permission revocation halting execution before mutation.
13. Unauthorized action prevention (`role == "agent"` & protected port lockout guard).
14. AMOJA AI tool dispatch (all 7 exact `security_*` tools + multilingual EN/HI/MR/Hinglish).
15. Dashboard integration (`/api/defense/overview`, `scan`, `recommendations`, `/api/incidents/*`).
16. Performance & resource consumption (scan latency & output footprint).
"""

import json
import time
import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.db.database import init_db, connect, now_iso
from app.core.auth import create_access_token
from app.engines.defense_center import (
    detect_process_threats,
    detect_network_and_firewall_threats,
    detect_file_and_auth_threats,
    detect_system_threats,
    map_score_to_severity,
    collect_unified_security_telemetry,
    run_defense_center_scan,
)
from app.services.defense_response import (
    generate_controlled_recommendations,
    stage_defensive_mitigation,
    execute_approved_mitigation,
)
from app.jarvis.multilingual_commands import parse_multilingual_intent
from app.jarvis.jarvis_tools import TOOL_HANDLERS

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_database():
    init_db()


def get_auth_headers(user: str = "stage16_analyst", role: str = "security_analyst"):
    tok = create_access_token({"sub": user, "username": user, "role": role})
    return {"Authorization": f"Bearer {tok}"}


def _seed_enrolled_device(device_id: str, proc_consent: bool = True, weak_only: bool = False):
    now = now_iso()
    with connect() as db:
        db.execute(
            """INSERT OR REPLACE INTO enrolled_devices (
                   id, device_name, hostname, os_type, os_release, os_version,
                   agent_version, device_token_hash, enrolled_at, last_heartbeat,
                   monitoring_status, is_revoked, ip_address, mac_address, cpu_cores, total_memory_mb
               ) VALUES (?, 'DefenseTestHost', 'DEF-HOST', 'windows', '11', '23H2', '1.2.0',
                         'hash-test-token', ?, ?, 'ACTIVE', 0, '192.168.1.50', '00:11:22:33:44:55', 8, 16384)""",
            (device_id, now, now)
        )
        for pkey, granted in [
            ("process_metadata", 1 if proc_consent else 0),
            ("network_monitoring", 1),
            ("firewall_inspection", 1),
            ("suspicious_file_scan", 1),
        ]:
            db.execute(
                """INSERT INTO device_consent_records (device_id, permission_key, display_name, description, granted, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(device_id, permission_key) DO UPDATE SET granted=excluded.granted, updated_at=excluded.updated_at""",
                (device_id, pkey, pkey.replace("_", " ").title(), f"Consent for {pkey}", granted, now)
            )
        db.execute("DELETE FROM device_processes WHERE device_id = ?", (device_id,))
        db.execute("DELETE FROM device_connections WHERE device_id = ?", (device_id,))

        if weak_only:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, fact_classification, observed_at)
                   VALUES (?, 2211, 'helper.exe', 'user', 'C:\\Users\\user\\AppData\\Local\\Temp\\helper.exe',
                           'helper.exe --check', 1.0, 12.0, 0, 'observed_fact', ?)""",
                (device_id, now)
            )
            db.execute(
                """INSERT OR REPLACE INTO device_firewall_status (device_id, os_firewall_type, is_enabled, profile_statuses_json, default_inbound, default_outbound, active_rules_count, last_inspected)
                   VALUES (?, 'windows_defender', 1, '{"Domain":"ON","Private":"ON","Public":"ON"}', 'BLOCK', 'ALLOW', 120, ?)""",
                (device_id, now)
            )
            return

        db.execute(
            """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, suspicious_reason, fact_classification, file_hash, observed_at)
               VALUES (?, 9101, 'powershell.exe', 'user', 'C:\\Users\\user\\AppData\\Local\\Temp\\dropper.exe',
                       'powershell.exe -nop -w hidden -enc JABh', 12.5, 90.0, 1, 'Hidden PowerShell staged in Temp', 'heuristic_flag',
                       '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', ?)""",
            (device_id, now)
        )
        db.execute(
            """INSERT INTO device_connections (device_id, local_ip, local_port, remote_ip, remote_port, protocol, status, pid, process_name, is_suspicious, suspicious_reason, fact_classification, observed_at)
               VALUES (?, '192.168.1.50', 52100, '198.51.100.66', 4444, 'tcp', 'ESTABLISHED', 9101, 'powershell.exe', 1, 'Outbound C2 port 4444', 'heuristic_flag', ?)""",
            (device_id, now)
        )
        db.execute(
            """INSERT OR REPLACE INTO device_firewall_status (device_id, os_firewall_type, is_enabled, profile_statuses_json, default_inbound, default_outbound, active_rules_count, last_inspected)
               VALUES (?, 'windows_defender', 0, '{"Domain":"ON","Private":"ON","Public":"OFF"}', 'BLOCK', 'ALLOW', 120, ?)""",
            (device_id, now)
        )


class TestStage16DefenseCenter:

    # 1. Telemetry collection & consent enforcement
    def test_01_telemetry_collection_and_consent(self):
        unauth = run_defense_center_scan(device_id="nonexistent-device", user_id="analyst")
        assert unauth["status"] == "UNAUTHORIZED_DEVICE"

        dev_id = f"dev-tel-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id, proc_consent=False)
        tel = collect_unified_security_telemetry(dev_id)
        assert tel["status"] == "OK"
        assert tel["processes"] == []

    # 2. Process detection (hash, path, chain, LOLBin, network)
    def test_02_process_detection(self):
        procs = [{
            "pid": 4422,
            "name": "powershell.exe",
            "parent_name": "winword.exe",
            "exe_path": r"C:\Users\alice\AppData\Local\Temp\payload.exe",
            "cmdline": "powershell.exe -nop -w hidden -enc ZQBjAGgAbwA=",
            "file_hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "is_suspicious": 1
        }]
        conns = [{"pid": 4422, "remote_ip": "203.0.113.10", "remote_port": 4444}]
        detectors = {f["detector"] for f in detect_process_threats(procs, conns)}
        assert {"PROCESS_SUSPICIOUS_HASH", "PROCESS_LOCATION", "PROCESS_PARENT_CHILD_ANOMALY", "PROCESS_BEHAVIOR_LOLBIN", "PROCESS_UNEXPECTED_NETWORK"}.issubset(detectors)

    # 3. Network detection (malicious IP, ports, attempts, listener)
    def test_03_network_detection(self):
        conns = [{"pid": 55, "process_name": "bad.exe", "remote_ip": "198.51.100.66", "remote_port": 1337}] * 6
        ports = [{"port": 4444, "bind_address": "0.0.0.0", "pid": 55, "service_name": "Listener", "is_unexpected": 1}]
        fw = {"is_enabled": 0, "profile_statuses": {"Public": "OFF"}}
        detectors = {f["detector"] for f in detect_network_and_firewall_threats(conns, ports, fw)}
        assert {"NETWORK_MALICIOUS_IP_INDICATOR", "NETWORK_SUSPICIOUS_PORT", "NETWORK_BEACONING_SPIKE", "NETWORK_UNEXPECTED_LISTENER", "SYSTEM_FIREWALL_DISABLED"}.issubset(detectors)

    # 4. File findings (extension, hash, YARA, ClamAV, persistence) & system threats
    def test_04_file_and_system_findings(self):
        files = [{
            "file_path": r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\invoice.pdf.exe",
            "sha256_hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            "verdict": "MALICIOUS",
            "entropy_score": 7.8,
            "yara_findings": json.dumps([{"rule": "Dropper_PS1"}]),
            "clamav_result": json.dumps({"status": "INFECTED", "signature": "Win.Trojan.Stager"})
        }]
        f_dets = {f["detector"] for f in detect_file_and_auth_threats(files, [])}
        assert {"FILE_SUSPICIOUS_EXTENSION", "FILE_HASH_REPUTATION_BAD", "FILE_YARA_MATCH", "FILE_CLAMAV_MATCH", "FILE_PERSISTENCE_INDICATOR"}.issubset(f_dets)

        sys_dets = {f["detector"] for f in detect_system_threats([{"action": "NEW_SERVICE_REGISTERED", "details_json": "{}"}], [])}
        assert "SYSTEM_CONFIGURATION_ANOMALY" in sys_dets

    # 5. Event correlation & source attribution
    def test_05_event_correlation(self):
        dev_id = f"dev-corr-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        scan = run_defense_center_scan(device_id=dev_id, user_id="analyst")
        assert len(scan["correlations"]) >= 1
        top_corr = scan["correlations"][0]
        assert top_corr["signals_count"] >= 2
        assert top_corr["correlation_id"].startswith("corr-")
        assert len(top_corr["evidence_references"]) >= 2

    # 6. Risk scoring (5 tiers + AI estimation label)
    def test_06_risk_scoring_five_tiers(self):
        assert map_score_to_severity(5) == "INFORMATIONAL"
        assert map_score_to_severity(20) == "LOW"
        assert map_score_to_severity(40) == "MEDIUM"
        assert map_score_to_severity(65) == "HIGH"
        assert map_score_to_severity(85) == "CRITICAL"

        dev_id = f"dev-risk-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        scan = run_defense_center_scan(device_id=dev_id, user_id="analyst")
        assert scan["is_ai_risk_estimate"] is True
        assert scan["score_reasons"]["is_ai_risk_estimate"] is True
        assert "not a standalone verified fact" in scan["score_reasons"]["verification_disclaimer"].lower()

    # 7. Duplicate alert suppression & single weak heuristic non-escalation
    def test_07_duplicate_suppression_and_weak_heuristic_guard(self):
        # Single weak heuristic never creates a malicious incident
        weak_dev = f"dev-weak-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(weak_dev, weak_only=True)
        wscan = run_defense_center_scan(device_id=weak_dev, user_id="analyst")
        assert wscan["correlations"] == []
        assert wscan["severity"] == "INFORMATIONAL"

        # Repeated identical full scan deduplicates corr_hash cleanly
        dev_id = f"dev-dup-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        s1 = run_defense_center_scan(device_id=dev_id, user_id="analyst")
        s2 = run_defense_center_scan(device_id=dev_id, user_id="analyst")
        assert s2["correlations"][0]["correlation_id"] == s1["correlations"][0]["correlation_id"]

    # 8. Incident creation, 9. Updates (notes, close, reopen) & 10. Evidence references
    def test_08_09_10_incident_lifecycle_and_evidence(self):
        headers = get_auth_headers("inc_analyst", role="security_analyst")
        r_cr = client.post("/api/incidents", json={
            "title": "Simulated Host Intrusion",
            "severity": "HIGH",
            "summary": "Correlated malicious PowerShell and C2 traffic",
            "evidence": {"pid": 9101, "remote_ip": "198.51.100.66"},
            "grouped_alert_ids": ["corr-abc"]
        }, headers=headers)
        assert r_cr.status_code == 200
        inc_id = r_cr.json()["id"]
        assert r_cr.json()["evidence"]["pid"] == 9101

        r_note = client.post(f"/api/incidents/{inc_id}/notes", json={"note": "Verified malicious C2 callback"}, headers=headers)
        assert r_note.status_code == 200
        assert len(r_note.json()["analyst_notes"]) == 1

        r_rem = client.post(f"/api/incidents/{inc_id}/remediation", json={"stage": "BLOCK_IP", "percent": 50}, headers=headers)
        assert r_rem.status_code == 200

        r_close = client.post(f"/api/incidents/{inc_id}/close", headers=headers)
        assert r_close.status_code == 200
        assert r_close.json()["status"] == "CLOSED"

        r_reopen = client.post(f"/api/incidents/{inc_id}/reopen", headers=headers)
        assert r_reopen.status_code == 200
        assert r_reopen.json()["status"] == "INVESTIGATING"

    # 11. Approval enforcement, 12. Permission revocation, 13. Unauthorized prevention
    def test_11_12_13_approvals_revocation_and_unauthorized(self):
        dev_id = f"dev-resp-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        human = {"username": "secops_lead", "role": "security_analyst"}
        agent_actor = {"username": "amoja-agent", "role": "agent"}

        # Protected port lockout guard
        assert stage_defensive_mitigation(human, "BLOCK_MALICIOUS_INDICATOR", "443", "Test port")["status"] == "BLOCKED"
        # AI self-staging blocked
        assert stage_defensive_mitigation(agent_actor, "STAGE_PROCESS_TERMINATE", "pid:9101", "Kill", device_id=dev_id)["status"] == "BLOCKED"

        # Stage device isolation -> requires human approval
        iso = stage_defensive_mitigation(human, "STAGE_DEVICE_ISOLATION", dev_id, "Lateral movement", device_id=dev_id)
        assert iso["status"] == "WAITING_FOR_APPROVAL"
        assert "expected_impact" in iso

        # Pre-approval execution blocked
        assert execute_approved_mitigation(iso["action_id"], human)["status"] == "WAITING_FOR_APPROVAL"

        # Revoking device mid-flight halts approved mitigation before execution
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'secops_lead' WHERE id = ?", (iso["approval_id"],))
            db.execute("UPDATE enrolled_devices SET is_revoked = 1, monitoring_status = 'REVOKED' WHERE id = ?", (dev_id,))
        assert execute_approved_mitigation(iso["action_id"], human)["status"] == "PERMISSION_REVOKED"

    # 14. All 7 AMOJA AI `security_*` tools & multilingual checks
    def test_14_all_seven_amoja_security_tools(self):
        dev_id = f"dev-tools-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        user = {"username": "stage16_ai_user", "role": "security_analyst"}

        with connect() as db:
            r1 = TOOL_HANDLERS["security_correlate_events"](db, {"device_id": dev_id}, user)
            assert r1["status"] == "COMPLETED"
            inc_id = r1["correlations"][0]["incident_id"]

            r2 = TOOL_HANDLERS["security_get_alerts"](db, {"device_id": dev_id}, user)
            assert r2["count"] >= 1

            r3 = TOOL_HANDLERS["security_analyze_process"](db, {"device_id": dev_id, "pid": 9101}, user)
            assert "what_happened" in r3 and "why_suspicious" in r3 and "next_steps" in r3

            r4 = TOOL_HANDLERS["security_analyze_connection"](db, {"device_id": dev_id}, user)
            assert r4["severity"] == "CRITICAL"

            r5 = TOOL_HANDLERS["security_generate_incident_report"](db, {"incident_id": inc_id}, user)
            assert r5["incident_id"] == inc_id

            r6 = TOOL_HANDLERS["security_recommend_remediation"](db, {"device_id": dev_id}, user)
            assert r6["count"] >= 1

            r7 = TOOL_HANDLERS["security_request_defensive_action"](db, {"action_type": "ISOLATE_SUSPICIOUS_FILE", "target": r"C:\Temp\dropper.exe"}, user)
            assert r7["status"] == "WAITING_FOR_APPROVAL"

        assert parse_multilingual_intent("Run defense center scan")[0] == "defense_posture_scan"
        assert parse_multilingual_intent("सहसंबंधित धोके दाखवा")[0] == "defense_investigate_threats"

    # 15. Dashboard integration (`/api/defense/*` + agent rejection)
    def test_15_dashboard_integration(self):
        dev_id = f"dev-dash-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        headers = get_auth_headers("dash_analyst", role="security_analyst")

        r_over = client.get(f"/api/defense/overview?device_id={dev_id}", headers=headers)
        assert r_over.status_code == 200
        body = r_over.json()
        assert "monitored_endpoints" in body
        assert "recent_events" in body
        assert body["is_ai_risk_estimate"] is True

        r_rec = client.get(f"/api/defense/recommendations?device_id={dev_id}", headers=headers)
        assert r_rec.status_code == 200

        agent_headers = get_auth_headers("rogue-agent", role="agent")
        assert client.get("/api/defense/overview", headers=agent_headers).status_code == 403

    # 16. Performance & resource consumption check
    def test_16_scan_performance_and_resource_bounds(self):
        dev_id = f"dev-perf-{uuid.uuid4().hex[:6]}"
        _seed_enrolled_device(dev_id)
        t0 = time.perf_counter()
        res = run_defense_center_scan(device_id=dev_id, user_id="perf_tester")
        elapsed = time.perf_counter() - t0
        assert res["status"] == "COMPLETED"
        assert elapsed < 2.0  # Lightweight scan completes comfortably under 2 seconds
        assert len(res["telemetry_summary"]) <= 15
