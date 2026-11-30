# backend/tests/test_stage18_network_intelligence.py
"""Stage 18 Test Suite — Advanced Network Intelligence & Live Threat Map.
Increment 1: Database Schema, Verified Threat Intelligence Service & Zero-Trust Boundary.
"""

import pytest
from app.db.database import init_db, connect
from app.services.threat_intel_service import (
    lookup_indicator_reputation,
    batch_lookup_reputations,
    record_threat_indicator,
    list_threat_indicators,
    classify_indicator_type,
)


@pytest.fixture(autouse=True)
def setup_database():
    init_db()


class TestStage18Increment1:

    def test_01_db_schema_and_seed_indicators(self):
        """Verify the 4 Stage 18 tables exist and verified threat indicators are seeded."""
        with connect() as db:
            tables = [
                r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name IN ("
                    "'threat_intelligence_indicators', 'network_traffic_flows', "
                    "'network_dns_queries', 'network_attack_paths')"
                ).fetchall()
            ]
            assert "threat_intelligence_indicators" in tables
            assert "network_traffic_flows" in tables
            assert "network_dns_queries" in tables
            assert "network_attack_paths" in tables

            # Verify seed indicators
            count = db.execute("SELECT COUNT(*) FROM threat_intelligence_indicators").fetchone()[0]
            assert count >= 8

    def test_02_threat_intel_lookups_and_private_enclave_protection(self):
        """Verify verified indicators return malicious ratings, unknown returns neutral, and private IPs are guarded."""
        # 1. Known C2 indicator
        c2 = lookup_indicator_reputation("198.51.100.66")
        assert c2["is_malicious"] is True
        assert c2["threat_score"] >= 90
        assert c2["threat_category"] == "C2_SERVER"
        assert c2["reputation"] == "MALICIOUS"

        # 2. Known benign resolver
        dns = lookup_indicator_reputation("8.8.8.8")
        assert dns["is_malicious"] is False
        assert dns["threat_score"] == 0
        assert dns["threat_category"] == "BENIGN_RESOLVER"

        # 3. Unknown public IP (no fabrication guarantee)
        unk = lookup_indicator_reputation("203.0.113.199")
        assert unk["is_malicious"] is False
        assert unk["threat_score"] == 0
        assert unk["reputation"] == "REPUTATION_UNKNOWN"

        # 4. Private RFC 1918 / Loopback addresses (MUST NEVER be marked external threat)
        lan1 = lookup_indicator_reputation("192.168.1.105")
        assert lan1["is_private"] is True
        assert lan1["threat_category"] == "INTERNAL_LAN"
        assert lan1["threat_score"] == 0
        assert lan1["is_malicious"] is False

        lan2 = lookup_indicator_reputation("127.0.0.1")
        assert lan2["is_private"] is True
        assert lan2["threat_category"] == "INTERNAL_LAN"

        # 5. Batch lookups
        batch = batch_lookup_reputations(["198.51.100.66", "185.220.101.5", "10.0.0.1"])
        assert len(batch) == 3
        assert batch["185.220.101.5"]["threat_category"] == "TOR_EXIT"
        assert batch["10.0.0.1"]["is_private"] is True

    def test_03_threat_intel_add_and_list(self):
        """Verify dynamic threat indicator recording and category filtering with private IP rejection."""
        # Attempt to record private IP as external threat should be rejected
        rej = record_threat_indicator("192.168.1.50", "C2_SERVER", 95)
        assert rej["status"] == "REJECTED"

        # Record valid external indicator
        res = record_threat_indicator(
            indicator="198.51.100.222",
            threat_category="SCANNER",
            threat_score=85,
            source="ManualThreatInvestigation",
            confidence=0.90,
            metadata={"notes": "Observed port brute force"}
        )
        assert res["status"] == "SUCCESS"
        assert res["is_malicious"] is True

        # Verify query
        listed = list_threat_indicators(category="SCANNER")
        assert any(x["indicator"] == "198.51.100.222" for x in listed)


class TestStage18Increment2:

    def test_04_dns_entropy_and_dga_detection(self):
        """Verify Shannon entropy calculation and DGA detection on algorithmic vs benign domains."""
        from app.engines.traffic_anomaly_engine import compute_shannon_entropy, detect_dga_domain, record_dns_query

        # Benign domain
        benign = detect_dga_domain("google.com")
        assert benign["is_dga"] is False
        assert benign["entropy"] < 3.0

        # Algorithmic high-entropy DGA domain
        dga = detect_dga_domain("x7q9k2m9zp8a.biz")
        assert dga["is_dga"] is True
        assert dga["entropy"] >= 3.2
        assert "DGA" in dga["threat_category"]

        # Record DNS query into database
        res = record_dns_query("dev-workstation-01", "x7q9k2m9zp8a.biz", "A", ["198.51.100.66"])
        assert res["is_dga"] is True
        assert res["entropy_score"] >= 3.2

    def test_05_beaconing_and_connection_burst_detection(self):
        """Verify low-jitter periodic callbacks are flagged as C2 beaconing and volume spikes flagged as bursts."""
        from app.engines.traffic_anomaly_engine import detect_beaconing, detect_connection_bursts

        # Construct synthetic flows with 30s interval (+/- 1s jitter)
        from datetime import datetime, timezone, timedelta
        base_time = datetime.now(timezone.utc)
        beacon_flows = []
        for i in range(5):
            t_iso = (base_time + timedelta(seconds=i * 30 + (i % 2))).isoformat()
            beacon_flows.append({
                "device_id": "dev-01",
                "src_ip": "192.168.1.10",
                "dst_ip": "198.51.100.66",
                "dst_port": 443,
                "direction": "OUTBOUND",
                "first_seen": t_iso,
                "last_seen": t_iso
            })

        beacon_findings = detect_beaconing(beacon_flows)
        assert len(beacon_findings) == 1
        assert beacon_findings[0]["anomaly_type"] == "BEACONING"
        assert beacon_findings[0]["jitter_percent"] <= 18.0
        assert beacon_findings[0]["anomaly_score"] >= 70

        # Construct burst flows
        burst_flows = [
            {"device_id": "dev-01", "process_name": "scanner.exe", "direction": "OUTBOUND", "dst_ip": f"198.51.100.{i}"}
            for i in range(20)
        ]
        burst_findings = detect_connection_bursts(burst_flows, burst_threshold=15)
        assert len(burst_findings) == 1
        assert burst_findings[0]["anomaly_type"] == "CONNECTION_BURST"
        assert burst_findings[0]["connection_count"] == 20

    def test_06_flow_ingestion_and_attack_path_correlation(self):
        """Verify flow ingestion enriches threat intelligence and attack-path engine reconstructs multi-hop pivots."""
        from app.engines.traffic_anomaly_engine import ingest_network_flow
        from app.engines.network_attack_path_engine import trace_network_attack_paths, get_network_attack_path

        dev_id = "pivot-test-host"

        # Hop 1: Internal lateral pivot over SMB port 445
        ingest_network_flow(
            device_id=dev_id,
            src_ip="192.168.1.10",
            src_port=49152,
            dst_ip="192.168.1.20",
            dst_port=445,
            protocol="tcp",
            process_name="psexec.exe",
            pid=4400
        )

        # Hop 2: Outbound connection from pivoted host to verified malicious C2
        ingest_network_flow(
            device_id=dev_id,
            src_ip="192.168.1.20",
            src_port=51200,
            dst_ip="198.51.100.66",
            dst_port=4444,
            protocol="tcp",
            process_name="powershell.exe",
            pid=5500
        )

        # Correlate attack paths
        paths = trace_network_attack_paths(dev_id, user_id="analyst")
        assert len(paths) >= 1
        p = paths[0]
        assert p["threat_level"] in ("HIGH", "CRITICAL")
        assert len(p["hops"]) >= 2
        assert "Lateral Movement" in p["mitre_tactics"]
        assert "Command and Control" in p["mitre_tactics"]

        # Verify get_network_attack_path
        retrieved = get_network_attack_path(p["path_id"])
        assert retrieved is not None
        assert retrieved["entry_point_ip"] == "192.168.1.10"


class TestStage18Increment3:

    def test_07_network_intel_rest_apis(self):
        """Verify REST endpoints for threat-map, flows, reputation, DNS analytics, and attack-paths."""
        from fastapi.testclient import TestClient
        from app.main import app
        from app.core.auth import create_access_token

        client = TestClient(app)
        token = create_access_token({"sub": "secops_lead", "username": "secops_lead", "role": "security_analyst"})
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Threat Map Telemetry
        tm = client.get("/api/network-intel/threat-map", headers=headers)
        assert tm.status_code == 200
        assert "nodes" in tm.json()
        assert "arcs" in tm.json()

        # 2. Ingest Flow via API
        flow_res = client.post(
            "/api/network-intel/flows/ingest",
            json={
                "device_id": "api-test-device",
                "src_ip": "192.168.1.45",
                "src_port": 50000,
                "dst_ip": "198.51.100.66",
                "dst_port": 4444,
                "protocol": "tcp",
                "process_name": "cmd.exe",
                "pid": 1234
            },
            headers=headers
        )
        assert flow_res.status_code == 200
        assert flow_res.json()["status"] == "INGESTED"

        # 3. List Flows
        flows = client.get("/api/network-intel/flows?device_id=api-test-device", headers=headers)
        assert flows.status_code == 200
        assert flows.json()["count"] >= 1

        # 4. Reputation Lookup
        rep = client.get("/api/network-intel/reputation/198.51.100.66", headers=headers)
        assert rep.status_code == 200
        assert rep.json()["is_malicious"] is True

        # 5. DNS Analytics Record & Query
        dns_post = client.post(
            "/api/network-intel/dns-analytics/record",
            json={
                "device_id": "api-test-device",
                "query_domain": "random987qzwm.top",
                "query_type": "A",
                "resolved_ips": ["198.51.100.77"]
            },
            headers=headers
        )
        assert dns_post.status_code == 200
        assert dns_post.json()["is_dga"] is True

        dns_get = client.get("/api/network-intel/dns-analytics", headers=headers)
        assert dns_get.status_code == 200
        assert dns_get.json()["dga_detected_count"] >= 1

        # 6. Attack Paths API
        paths = client.get("/api/network-intel/attack-paths?correlate_now=true", headers=headers)
        assert paths.status_code == 200
        assert "attack_paths" in paths.json()

        # 7. Timeline API
        tl = client.get("/api/network-intel/timeline", headers=headers)
        assert tl.status_code == 200
        assert "timeline" in tl.json()

    def test_08_mitigation_staging_approval_gate_and_agent_rejection(self):
        """Verify sensitive mitigation staging queues in approvals without auto-executing, and AI agents are blocked."""
        from fastapi.testclient import TestClient
        from app.main import app
        from app.core.auth import create_access_token

        client = TestClient(app)
        op_token = create_access_token({"sub": "net_op", "username": "net_op", "role": "operator"})
        op_headers = {"Authorization": f"Bearer {op_token}"}

        # Operator stages network mitigation
        stage_res = client.post(
            "/api/network-intel/mitigations/stage",
            json={
                "action_type": "BLOCK_MALICIOUS_INDICATOR",
                "target": "198.51.100.66",
                "reason": "Observed active C2 callback"
            },
            headers=op_headers
        )
        assert stage_res.status_code == 200
        body = stage_res.json()
        assert body["status"] in ("WAITING_FOR_APPROVAL", "PENDING_APPROVAL")
        assert body["action_id"] is not None
        assert body["approval_id"] is not None

        # Verify staged approval exists in database
        with connect() as db:
            appr = db.execute("SELECT * FROM approvals WHERE id = ?", (body["approval_id"],)).fetchone()
            assert appr is not None
            assert appr["status"] == "PENDING"
            assert appr["action"] == "BLOCK_MALICIOUS_INDICATOR"
            assert appr["target"] == "198.51.100.66"

        # AI Agent token strictly blocked with HTTP 403 Forbidden
        agent_token = create_access_token({"sub": "autonomous-agent", "username": "ai-agent", "role": "agent"})
        agent_headers = {"Authorization": f"Bearer {agent_token}"}

        assert client.get("/api/network-intel/threat-map", headers=agent_headers).status_code == 403
        assert client.post(
            "/api/network-intel/mitigations/stage",
            json={"action_type": "BLOCK_MALICIOUS_INDICATOR", "target": "198.51.100.66", "reason": "Self-block"},
            headers=agent_headers
        ).status_code == 403


class TestStage18Increment4:

    def test_09_amoja_network_intel_tools_and_multilingual_intents(self):
        """Verify 5 AMOJA AI network intelligence tools execute cleanly and multilingual intents parse accurately."""
        from app.jarvis.jarvis_tools import dispatch_tool
        from app.jarvis.multilingual_commands import parse_multilingual_intent

        human = {"username": "secops_analyst", "role": "security_analyst"}

        # 1. IP Lookup Tool
        res_ip = dispatch_tool("network_intel_lookup_ip", {"indicator": "198.51.100.66"}, human)
        assert res_ip["is_malicious"] is True
        assert res_ip["threat_category"] == "C2_SERVER"

        # 2. Traffic Anomalies Tool
        res_anom = dispatch_tool("network_analyze_traffic_anomalies", {}, human)
        assert res_anom["status"] == "OK"
        assert "beaconing_count" in res_anom

        # 3. Attack Path Tool
        res_path = dispatch_tool("network_trace_attack_path", {}, human)
        assert res_path["status"] == "OK"
        assert "attack_paths" in res_path

        # 4. DNS Behavior Tool
        res_dns = dispatch_tool("network_investigate_dns_behavior", {}, human)
        assert res_dns["status"] == "OK"
        assert "dga_count" in res_dns

        # 5. Stage Mitigation Tool (Zero-Trust HITL)
        res_stage = dispatch_tool(
            "network_stage_traffic_mitigation",
            {"target": "198.51.100.66", "action_type": "BLOCK_MALICIOUS_INDICATOR", "reason": "AI analyst escalation"},
            human
        )
        assert res_stage["status"] in ("WAITING_FOR_APPROVAL", "PENDING_APPROVAL")
        assert res_stage["action_id"] is not None

        # Multilingual command parsing across EN, Hinglish, Hindi, and Marathi
        assert parse_multilingual_intent("lookup ip reputation 198.51.100.66")[0] == "network_intel_lookup_ip"
        assert parse_multilingual_intent("network traffic anomalies")[0] == "network_analyze_traffic_anomalies"
        assert parse_multilingual_intent("trace attack path")[0] == "network_trace_attack_path"
        assert parse_multilingual_intent("डीएनएस विसंगति")[0] == "network_investigate_dns_behavior"
        assert parse_multilingual_intent("आयपी ब्लॉक स्टेज करा 198.51.100.66")[0] == "network_stage_traffic_mitigation"



