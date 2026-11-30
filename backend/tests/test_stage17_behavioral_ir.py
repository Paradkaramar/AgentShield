# backend/tests/test_stage17_behavioral_ir.py
"""Stage 17 Incremental Test Suite — Behavioral Threat Detection & Automated Incident Response.
Increment 1: Behavioral Baselines, Consent Enforcement, Multi-Domain Anomalies & False-Positive Attenuation.
"""

import uuid
import pytest

from app.db.database import init_db, connect, now_iso
from app.engines.behavioral_threat_engine import (
    build_or_update_baseline,
    get_device_baseline,
    reset_device_baseline,
    detect_behavioral_anomalies,
)
from fastapi.testclient import TestClient
from app.main import app
from app.core.auth import create_access_token
from app.engines.attack_chain_engine import (
    correlate_attack_chains,
    get_incident_investigation_bundle,
    map_anomalies_to_mitre,
)
from app.services.ir_playbook_service import (
    list_ir_playbooks,
    create_ir_playbook,
    trigger_ir_playbook,
    finalize_playbook_execution,
)

client = TestClient(app)


def get_auth_headers(user: str = "stage17_analyst", role: str = "security_analyst"):
    tok = create_access_token({"sub": user, "username": user, "role": role})
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture(autouse=True)
def setup_database():
    init_db()


def _seed_stage17_device(device_id: str, proc_consent: bool = True):
    now = now_iso()
    with connect() as db:
        db.execute(
            """INSERT OR REPLACE INTO enrolled_devices (
                   id, device_name, hostname, os_type, os_release, os_version,
                   agent_version, device_token_hash, enrolled_at, last_heartbeat,
                   monitoring_status, is_revoked, ip_address, mac_address, cpu_cores, total_memory_mb
               ) VALUES (?, 'Stage17Host', 'S17-HOST', 'windows', '11', '23H2', '1.2.0',
                         'hash-s17', ?, ?, 'ACTIVE', 0, '192.168.1.70', '00:11:22:33:44:77', 8, 16384)""",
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
        db.execute(
            """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, fact_classification, observed_at)
               VALUES (?, 1001, 'explorer.exe', 'user', 'C:\\Windows\\explorer.exe', 'explorer.exe', 3.0, 60.0, 0, 'observed_fact', ?)""",
            (device_id, now)
        )
        db.execute(
            """INSERT OR REPLACE INTO device_firewall_status (device_id, os_firewall_type, is_enabled, profile_statuses_json, default_inbound, default_outbound, active_rules_count, last_inspected)
               VALUES (?, 'windows_defender', 1, '{"Domain":"ON","Private":"ON","Public":"ON"}', 'BLOCK', 'ALLOW', 120, ?)""",
            (device_id, now)
        )


class TestStage17Increment1:

    def test_01_baseline_learn_and_reset(self):
        dev_id = f"s17-base-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)

        res = build_or_update_baseline(dev_id, user_id="analyst")
        assert res["status"] == "BASELINE_READY"
        assert "explorer.exe" in res["baseline"]["normal_processes"]
        assert res["baseline"]["normal_firewall_enabled"] is True

        rst = reset_device_baseline(dev_id, user_id="analyst")
        assert rst["status"] == "RESET"
        assert get_device_baseline(dev_id) is None

    def test_02_consent_and_unauthorized_device_block(self):
        unauth = build_or_update_baseline("nonexistent-untrusted", user_id="analyst")
        assert unauth["status"] == "UNAUTHORIZED_DEVICE"

        dev_id = f"s17-noconsent-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id, proc_consent=False)
        res = build_or_update_baseline(dev_id, user_id="analyst")
        assert res["baseline"]["normal_processes"] == []

    def test_03_false_positive_attenuation_vs_corroborated_anomalies(self):
        dev_id = f"s17-anom-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)
        build_or_update_baseline(dev_id, user_id="analyst")

        # 1) Add lone benign unbaselined helper -> attenuated to LOW
        now = now_iso()
        with connect() as db:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, fact_classification, observed_at)
                   VALUES (?, 2002, 'calc_helper.exe', 'user', 'C:\\Program Files\\calc_helper.exe', 'calc_helper.exe', 1.2, 15.0, 0, 'observed_fact', ?)""",
                (dev_id, now)
            )
        benign_scan = detect_behavioral_anomalies(dev_id, user_id="analyst")
        helper_anom = next(a for a in benign_scan["anomalies"] if a["anomaly_type"] == "UNBASELINED_PROCESS")
        assert helper_anom["false_positive_attenuated"] is True
        assert helper_anom["severity"] == "LOW"

        # 2) Add firewall disable + malicious external socket -> elevated HIGH/CRITICAL observed evidence
        with connect() as db:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, suspicious_reason, fact_classification, observed_at)
                   VALUES (?, 9090, 'powershell.exe', 'user', 'C:\\Users\\user\\AppData\\Local\\Temp\\bad.exe', 'powershell.exe -nop -w hidden -enc ZQBjAGgAbwA=', 85.0, 120.0, 1, 'Hidden encoded PowerShell', 'heuristic_flag', ?)""",
                (dev_id, now)
            )
            db.execute(
                """INSERT INTO device_connections (device_id, local_ip, local_port, remote_ip, remote_port, protocol, status, pid, process_name, is_suspicious, fact_classification, observed_at)
                   VALUES (?, '192.168.1.70', 51200, '198.51.100.66', 4444, 'tcp', 'ESTABLISHED', 9090, 'powershell.exe', 1, 'observed_fact', ?)""",
                (dev_id, now)
            )
            db.execute("UPDATE device_firewall_status SET is_enabled = 0 WHERE device_id = ?", (dev_id,))

        mal_scan = detect_behavioral_anomalies(dev_id, user_id="analyst")
        types = {a["anomaly_type"] for a in mal_scan["anomalies"]}
        assert "FIREWALL_BASELINE_DRIFT" in types
        assert "UNBASELINED_PROCESS" in types
        assert mal_scan["severity"] in {"HIGH", "CRITICAL"}


class TestStage17Increment2:

    def test_04_attack_chain_mitre_mapping_and_evidence_truthfulness(self):
        # Verify MITRE mapping rejects attenuated/unverified anomalies (never fabricates mappings)
        clean_only = [{"anomaly_type": "UNBASELINED_PROCESS", "false_positive_attenuated": True, "confidence": 0.4}]
        assert map_anomalies_to_mitre(clean_only) == []

        dev_id = f"s17-chain-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)
        build_or_update_baseline(dev_id, user_id="analyst")

        now = now_iso()
        with connect() as db:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, parent_name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, suspicious_reason, fact_classification, observed_at)
                   VALUES (?, 9505, 'powershell.exe', 'winword.exe', 'user', 'C:\\Users\\user\\AppData\\Local\\Temp\\dropper.exe',
                           'powershell.exe -nop -w hidden -enc ZQBjAGgAbwA=', 45.0, 110.0, 1, 'Encoded PowerShell', 'heuristic_flag', ?)""",
                (dev_id, now)
            )
            db.execute(
                """INSERT INTO device_connections (device_id, local_ip, local_port, remote_ip, remote_port, protocol, status, pid, process_name, is_suspicious, fact_classification, observed_at)
                   VALUES (?, '192.168.1.70', 55000, '198.51.100.66', 4444, 'tcp', 'ESTABLISHED', 9505, 'powershell.exe', 1, 'observed_fact', ?)""",
                (dev_id, now)
            )
            db.execute("UPDATE device_firewall_status SET is_enabled = 0 WHERE device_id = ?", (dev_id,))

        res = correlate_attack_chains(dev_id, user_id="analyst")
        assert res["status"] == "COMPLETED"
        chain = res["attack_chain"]
        assert chain["incident_id"] is not None
        tech_ids = {m["technique_id"] for m in chain["mitre_mappings"]}
        assert "T1059" in tech_ids or "T1204" in tech_ids
        assert "T1562.004" in tech_ids
        assert "T1571" in tech_ids or "T1071" in tech_ids
        assert len(chain["timeline"]) >= 3
        assert any(r["relation"] == "spawned" for r in chain["evidence_relationships"])
        assert any(r["relation"] == "connected_to" for r in chain["evidence_relationships"])

        # Investigation bundle links seamlessly to incident_id
        bundle = get_incident_investigation_bundle(chain["incident_id"])
        assert bundle["status"] == "OK"
        assert len(bundle["mitre_mappings"]) >= 2
        assert "observed_vs_ai_distinction" in bundle["ai_investigation_summary"]


class TestStage17Increment3:

    def test_05_configurable_playbook_approval_and_revocation(self):
        dev_id = f"s17-pb-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)

        # Create custom IR playbook mixing safe & sensitive actions
        pb = create_ir_playbook(
            name=f"Stage17 Custom Containment {uuid.uuid4().hex[:4]}",
            trigger_event="MITRE_T1571",
            condition={"min_confidence": 0.8},
            actions=["collect_evidence_snapshot", "notify_secops", "block_malicious_indicator"],
            enabled=True,
            actor="secops_lead"
        )
        assert pb["status"] == "CREATED"

        # AI agent blocked from triggering or approving playbooks
        ai_trig = trigger_ir_playbook(pb["id"], {"username": "amoja-agent", "role": "agent"}, device_id=dev_id, target_indicator="198.51.100.66")
        assert ai_trig["status"] == "BLOCKED"

        # Operator triggers -> safe actions run immediately; sensitive step stages WAITING_FOR_APPROVAL
        human = {"username": "secops_lead", "role": "security_analyst"}
        trig = trigger_ir_playbook(pb["id"], human, device_id=dev_id, target_indicator="198.51.100.66")
        assert trig["status"] == "WAITING_FOR_APPROVAL"
        assert len(trig["safe_actions_log"]) == 2
        assert len(trig["staged_approvals"]) == 1

        # Pre-approval finalization remains WAITING_FOR_APPROVAL
        pre = finalize_playbook_execution(trig["execution_id"], human)
        assert pre["status"] == "WAITING_FOR_APPROVAL"

        # Human approves ticket -> EXECUTED
        appr_id = trig["staged_approvals"][0]["approval_id"]
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'secops_lead' WHERE id = ?", (appr_id,))
        fin = finalize_playbook_execution(trig["execution_id"], human)
        assert fin["status"] == "EXECUTED"

        # Revoked device permission halts new staged execution
        trig2 = trigger_ir_playbook(pb["id"], human, device_id=dev_id, target_indicator="198.51.100.66")
        appr_id2 = trig2["staged_approvals"][0]["approval_id"]
        with connect() as db:
            db.execute("UPDATE approvals SET status = 'APPROVED', approver = 'secops_lead' WHERE id = ?", (appr_id2,))
            db.execute("UPDATE enrolled_devices SET is_revoked = 1, monitoring_status = 'REVOKED' WHERE id = ?", (dev_id,))
        halted = finalize_playbook_execution(trig2["execution_id"], human)
        assert halted["status"] == "PERMISSION_REVOKED"

    def test_06_ir_rest_apis_and_agent_rejection(self):
        dev_id = f"s17-api-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)
        headers = get_auth_headers("s17_api_user")

        r_base = client.post("/api/ir/baselines/build", json={"device_id": dev_id}, headers=headers)
        assert r_base.status_code == 200

        r_dash = client.get(f"/api/ir/dashboard?device_id={dev_id}", headers=headers)
        assert r_dash.status_code == 200
        assert "playbooks" in r_dash.json()

        agent_headers = get_auth_headers("rogue-agent", role="agent")
        assert client.get("/api/ir/dashboard", headers=agent_headers).status_code == 403


class TestStage17Increment4:

    def test_07_cold_start_and_expanded_mitre_mappings(self):
        dev_id = f"s17-cold-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)

        # Cold start (sample_count == 0) attenuates benign unbaselined process
        cold_scan = detect_behavioral_anomalies(dev_id, user_id="analyst")
        assert cold_scan["baseline_samples"] == 0
        for a in cold_scan["anomalies"]:
            assert a["false_positive_attenuated"] is True
            assert a["severity"] == "LOW"
            assert a["baseline_diff"].get("cold_start") is True

        # Verify newly expanded MITRE mappings & heuristic confidence cap
        heur_only = [
            {
                "anomaly_id": "a1",
                "anomaly_type": "NETWORK_BEACONING_SPIKE",
                "evidence_type": "HEURISTIC_DETECTION",
                "confidence": 0.92,
                "false_positive_attenuated": False,
                "explanation": "Periodic external socket callbacks",
                "evidence": {"remote_ip": "198.51.100.77"}
            }
        ]
        m_heur = map_anomalies_to_mitre(heur_only)
        assert len(m_heur) == 1
        assert m_heur[0]["technique_id"] == "T1071"
        assert m_heur[0]["confidence"] <= 0.65

        file_obs = [
            {
                "anomaly_id": "a2",
                "anomaly_type": "FILE_THREAT_FINDING",
                "evidence_type": "OBSERVED_EVIDENCE",
                "confidence": 0.85,
                "false_positive_attenuated": False,
                "explanation": "Packed binary detected",
                "evidence": {"file_path": "C:\\Temp\\packed.bin"}
            },
            {
                "anomaly_id": "a3",
                "anomaly_type": "FILE_HASH_REPUTATION_BAD",
                "evidence_type": "OBSERVED_EVIDENCE",
                "confidence": 0.96,
                "false_positive_attenuated": False,
                "explanation": "SHA-256 matched malware feed",
                "evidence": {"sha256": "deadbeef"}
            }
        ]
        m_file = {x["technique_id"]: x for x in map_anomalies_to_mitre(file_obs)}
        assert "T1027" in m_file
        assert "T1204.002" in m_file

    def test_08_http_dismiss_allowlist_and_playbook_condition_enforcement(self):
        dev_id = f"s17-fp-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)
        headers = get_auth_headers("s17_ir_ops")

        assert client.post("/api/ir/baselines/build", json={"device_id": dev_id}, headers=headers).status_code == 200

        now = now_iso()
        with connect() as db:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, fact_classification, observed_at)
                   VALUES (?, 3030, 'trusted_updater.exe', 'user', 'C:\\Program Files\\Updater\\trusted_updater.exe', 'trusted_updater.exe', 2.0, 20.0, 0, 'observed_fact', ?)""",
                (dev_id, now)
            )

        det = client.post("/api/ir/detect", json={"device_id": dev_id}, headers=headers)
        assert det.status_code == 200
        anoms = det.json()["anomalies"]
        target_anom = next(a for a in anoms if a["anomaly_type"] == "UNBASELINED_PROCESS")

        dis = client.post(
            f"/api/ir/anomalies/{target_anom['anomaly_id']}/dismiss",
            json={"notes": "Approved enterprise updater", "add_to_baseline": True},
            headers=headers
        )
        assert dis.status_code == 200
        assert dis.json()["status"] == "DISMISSED"
        assert dis.json()["added_to_baseline"] is True
        assert "trusted_updater.exe" in get_device_baseline(dev_id)["normal_processes"]

        # Playbook condition enforcement: high-threshold condition fails on low-confidence chain
        pb = create_ir_playbook(
            name=f"Strict Firewall Guard {uuid.uuid4().hex[:4]}",
            trigger_event="FIREWALL_DISABLED",
            condition={"firewall_disabled": True, "min_confidence": 0.9},
            actions=["collect_evidence_snapshot"],
            enabled=True,
            actor="secops_lead"
        )
        unmet = trigger_ir_playbook(
            pb["id"],
            {"username": "secops_lead", "role": "security_analyst"},
            device_id=dev_id,
            condition_context={"firewall_disabled": False, "confidence": 0.4}
        )
        assert unmet["status"] == "CONDITIONS_NOT_MET"

        # When condition is met, safe collect_evidence_snapshot persists to forensic_reports
        met = trigger_ir_playbook(
            pb["id"],
            {"username": "secops_lead", "role": "security_analyst"},
            device_id=dev_id,
            condition_context={"firewall_disabled": True, "confidence": 0.95}
        )
        assert met["status"] == "COMPLETED_SAFE_STEPS"
        assert "Signed" in met["safe_actions_log"][0]["detail"] or "forensic" in met["safe_actions_log"][0]["detail"].lower() or "evidence snapshot #" in met["safe_actions_log"][0]["detail"].lower()

        execs = client.get("/api/ir/executions", headers=headers)
        assert execs.status_code == 200
        assert any(e["execution_id"] == met["execution_id"] for e in execs.json()["executions"])

        agent_headers = get_auth_headers("bot-agent", role="agent")
        assert client.post(f"/api/ir/anomalies/{target_anom['anomaly_id']}/dismiss", json={"notes": "spoof"}, headers=agent_headers).status_code == 403
        assert client.get("/api/ir/executions", headers=agent_headers).status_code == 403

    def test_09_amoja_stage17_tools_and_multilingual_intents(self):
        from app.jarvis.jarvis_tools import dispatch_tool
        from app.jarvis.multilingual_commands import parse_multilingual_intent

        dev_id = f"s17-ai-{uuid.uuid4().hex[:6]}"
        _seed_stage17_device(dev_id)
        now = now_iso()
        with connect() as db:
            db.execute(
                """INSERT INTO device_processes (device_id, pid, name, parent_name, username, exe_path, cmdline, cpu_percent, memory_mb, is_suspicious, suspicious_reason, fact_classification, observed_at)
                   VALUES (?, 7777, 'cmd.exe', 'winword.exe', 'user', 'C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c whoami', 35.0, 50.0, 1, 'Office child shell', 'heuristic_flag', ?)""",
                (dev_id, now)
            )
            db.execute("UPDATE device_firewall_status SET is_enabled = 0 WHERE device_id = ?", (dev_id,))

        human = {"username": "secops_analyst", "role": "security_analyst"}

        b_res = dispatch_tool("security_behavioral_baseline_status", {"device_id": dev_id, "rebuild": True}, human)
        assert b_res["status"] == "BASELINE_READY"

        d_res = dispatch_tool("security_detect_behavioral_anomalies", {"device_id": dev_id}, human)
        assert d_res["status"] == "COMPLETED"
        assert "epistemic_breakdown" in d_res

        c_res = dispatch_tool("security_correlate_attack_chains", {"device_id": dev_id}, human)
        assert c_res["status"] == "COMPLETED"
        inc_id = c_res["attack_chain"]["incident_id"]

        i_res = dispatch_tool("security_investigate_incident", {"incident_id": inc_id}, human)
        assert i_res["status"] == "OK"
        assert len(i_res["mitre_mappings"]) >= 1

        p_res = dispatch_tool("security_trigger_safe_ir_playbook", {"playbook_id": 0}, human)
        assert p_res["status"] == "OK"
        assert p_res["playbooks_count"] >= 3

        # Multilingual intent parsing (EN, Hinglish, HI, MR)
        assert parse_multilingual_intent("Check behavioral anomalies")[0] == "security_detect_behavioral_anomalies"
        assert parse_multilingual_intent("attack chain dikhao")[0] == "security_correlate_attack_chains"
        assert parse_multilingual_intent("इंसिडेंट जांच")[0] == "security_investigate_incident"
        assert parse_multilingual_intent("प्रतिसाद प्लेबुक")[0] == "security_trigger_safe_ir_playbook"



