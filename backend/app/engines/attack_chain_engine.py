"""backend/app/engines/attack_chain_engine.py
Stage 17 Attack-Chain Correlation, Evidence-Backed MITRE ATT&CK Mapping,
and Incident Investigation Timeline & Evidence Relationship Engine.

Strict Integrity Guarantees:
- Never fabricates MITRE ATT&CK mappings without explicit evidence signatures.
- Clearly separates OBSERVED_EVIDENCE, HEURISTIC_DETECTION, and AI_ASSESSMENT.
- Attaches chains and timelines directly to existing `incidents` without duplicating incident tracking.
"""

import json
import hashlib
import secrets
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .defense_center import map_score_to_severity
from .behavioral_threat_engine import detect_behavioral_anomalies

MITRE_RULES_CATALOG: Dict[str, Dict[str, Any]] = {
    "PROCESS_BEHAVIOR_LOLBIN": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 1
    },
    "PROCESS_PARENT_CHILD_ANOMALY": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1204",
        "technique_name": "User Execution (Abnormal Child Process Spawn)",
        "classification": "HEURISTIC_DETECTION",
        "max_uncorroborated_confidence": 0.65,
        "stage_order": 1
    },
    "FILE_PERSISTENCE_INDICATOR": {
        "tactic": "Persistence",
        "tactic_id": "TA0003",
        "technique_id": "T1547.001",
        "technique_name": "Boot or Logon Autostart Execution: Startup Folder / Run Keys",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 2
    },
    "FIREWALL_BASELINE_DRIFT": {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "technique_id": "T1562.004",
        "technique_name": "Impair Defenses: Disable or Modify System Firewall",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 3
    },
    "SYSTEM_FIREWALL_DISABLED": {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "technique_id": "T1562.004",
        "technique_name": "Impair Defenses: Disable or Modify System Firewall",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 3
    },
    "FILE_SUSPICIOUS_EXTENSION": {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "technique_id": "T1036.007",
        "technique_name": "Masquerading: Double File Extension",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 3
    },
    "FILE_THREAT_FINDING": {
        "tactic": "Defense Evasion",
        "tactic_id": "TA0005",
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
        "classification": "HEURISTIC_DETECTION",
        "max_uncorroborated_confidence": 0.72,
        "stage_order": 3
    },
    "FILE_HASH_REPUTATION_BAD": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File (Bad Hash Reputation)",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 1
    },
    "FILE_YARA_MATCH": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File (YARA Signature)",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 1
    },
    "FILE_CLAMAV_MATCH": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File (ClamAV Signature)",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 1
    },
    "PROCESS_SUSPICIOUS_HASH": {
        "tactic": "Execution",
        "tactic_id": "TA0002",
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 1
    },
    "AUTH_FAILURE_BURST": {
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 4
    },
    "NETWORK_SUSPICIOUS_PORT": {
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 5
    },
    "NETWORK_MALICIOUS_IP_INDICATOR": {
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "classification": "OBSERVED_EVIDENCE",
        "stage_order": 5
    },
    "NETWORK_BEACONING_SPIKE": {
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol (Beaconing Heuristic)",
        "classification": "HEURISTIC_DETECTION",
        "max_uncorroborated_confidence": 0.65,
        "stage_order": 5
    },
    "PROCESS_UNEXPECTED_NETWORK": {
        "tactic": "Command and Control",
        "tactic_id": "TA0011",
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
        "classification": "HEURISTIC_DETECTION",
        "max_uncorroborated_confidence": 0.70,
        "stage_order": 5
    }
}


def map_anomalies_to_mitre(anomalies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Maps concrete observed/corroborated anomalies to verified MITRE ATT&CK techniques with evidence refs."""
    mapped: Dict[str, Dict[str, Any]] = {}
    has_strong_observed = any(
        (not a.get("false_positive_attenuated")) and a.get("evidence_type") == "OBSERVED_EVIDENCE"
        for a in anomalies
    )
    for a in anomalies:
        if a.get("false_positive_attenuated") or str(a.get("status", "OPEN")).upper() == "FALSE_POSITIVE":
            continue
        if not a.get("evidence") and not a.get("explanation"):
            continue
        atype = str(a.get("anomaly_type") or "")
        rule = MITRE_RULES_CATALOG.get(atype)
        if not rule:
            continue
        raw_conf = round(float(a.get("confidence", 0.75)), 2)
        if not has_strong_observed and "max_uncorroborated_confidence" in rule:
            raw_conf = min(raw_conf, float(rule["max_uncorroborated_confidence"]))
        classification = a.get("evidence_type") or rule.get("classification", "HEURISTIC_DETECTION")
        tech_id = rule["technique_id"]
        if tech_id not in mapped:
            mapped[tech_id] = {
                "tactic": rule["tactic"],
                "tactic_id": rule["tactic_id"],
                "technique_id": tech_id,
                "technique_name": rule["technique_name"],
                "classification": classification,
                "stage_order": rule["stage_order"],
                "confidence": raw_conf,
                "rationale": a.get("explanation") or f"Matched rule {atype}",
                "evidence_references": [],
                "evidence_type": classification
            }
        else:
            mapped[tech_id]["confidence"] = max(mapped[tech_id]["confidence"], raw_conf)
            if classification == "OBSERVED_EVIDENCE":
                mapped[tech_id]["classification"] = "OBSERVED_EVIDENCE"
                mapped[tech_id]["evidence_type"] = "OBSERVED_EVIDENCE"
        mapped[tech_id]["evidence_references"].append({
            "anomaly_id": a.get("anomaly_id"),
            "anomaly_type": atype,
            "explanation": a.get("explanation"),
            "evidence": a.get("evidence")
        })

    result = list(mapped.values())
    result.sort(key=lambda x: x["stage_order"])
    return result


def build_timeline_and_relationships(device_id: str, anomalies: List[Dict[str, Any]], mitre_mappings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Constructs chronological investigation timeline and entity relationship graph."""
    timeline: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    seen_rels = set()

    for idx, a in enumerate(anomalies):
        if a.get("false_positive_attenuated"):
            continue
        ev = a.get("evidence") or {}
        rule = MITRE_RULES_CATALOG.get(a.get("anomaly_type", ""), {})
        timeline.append({
            "sequence": idx + 1,
            "timestamp": a.get("created_at") or now_iso(),
            "stage": rule.get("tactic", a.get("domain", "detection").title()),
            "technique_id": rule.get("technique_id"),
            "entity": ev.get("name") or ev.get("process_name") or ev.get("file_path") or ev.get("remote_ip") or device_id,
            "event_type": a.get("anomaly_type"),
            "evidence_type": a.get("evidence_type"),
            "detail": a.get("explanation")
        })

        proc_node = ev.get("name") or ev.get("child_name") or ev.get("process_name")
        pid = ev.get("pid")
        proc_label = f"{proc_node} (PID {pid})" if proc_node and pid else proc_node
        if ev.get("parent_name") and proc_label:
            rel_key = (ev["parent_name"], "spawned", proc_label)
            if rel_key not in seen_rels:
                seen_rels.add(rel_key)
                relationships.append({"source": ev["parent_name"], "relation": "spawned", "target": proc_label, "evidence_type": a.get("evidence_type")})
        if proc_label and ev.get("remote_ip"):
            dest_label = f"{ev['remote_ip']}:{ev.get('remote_port') or '*'}"
            rel_key = (proc_label, "connected_to", dest_label)
            if rel_key not in seen_rels:
                seen_rels.add(rel_key)
                relationships.append({"source": proc_label, "relation": "connected_to", "target": dest_label, "evidence_type": a.get("evidence_type")})
        if proc_label and rule.get("technique_id"):
            rel_key = (proc_label, "exhibits_technique", f"MITRE {rule['technique_id']}")
            if rel_key not in seen_rels:
                seen_rels.add(rel_key)
                relationships.append({"source": proc_label, "relation": "exhibits_technique", "target": f"MITRE {rule['technique_id']}", "evidence_type": "AI_ASSESSMENT"})

    return {"timeline": timeline, "relationships": relationships}


def correlate_attack_chains(device_id: Optional[str] = None, user_id: str = "secops-operator") -> Dict[str, Any]:
    """Runs behavioral anomaly scan and synthesizes multi-stage attack chains, MITRE ATT&CK mappings, timelines & incidents."""
    anom_res = detect_behavioral_anomalies(device_id=device_id, user_id=user_id)
    if anom_res.get("status") != "COMPLETED":
        return anom_res

    dev_id = anom_res["device_id"]
    elevated = [a for a in anom_res["anomalies"] if not a.get("false_positive_attenuated")]
    if not elevated:
        return {
            "status": "NO_ATTACK_CHAIN",
            "device_id": dev_id,
            "attack_chains": [],
            "message": "No corroborated multi-signal behavioral anomalies detected."
        }

    mitre_list = map_anomalies_to_mitre(elevated)
    tl_rel = build_timeline_and_relationships(dev_id, elevated, mitre_list)
    stages = list(dict.fromkeys(m["tactic"] for m in mitre_list)) or sorted(list({a["domain"].title() for a in elevated}))

    avg_conf = round(sum(a.get("confidence", 0.7) for a in elevated) / len(elevated), 2)
    max_score = min(100, max(a.get("anomaly_score", 20) for a in elevated) + min(20, 5 * len(stages)))
    sev = map_score_to_severity(max_score)
    sig_str = f"{dev_id}:{'|'.join(sorted({a['anomaly_type'] for a in elevated}))}:{'|'.join(sorted({m['technique_id'] for m in mitre_list}))}"
    chain_hash = hashlib.sha256(sig_str.encode("utf-8")).hexdigest()[:24]
    title = f"[{dev_id}] Multi-Stage Chain: {' → '.join(stages[:4])}" if len(stages) > 1 else f"[{dev_id}] Behavioral Threat: {elevated[0]['anomaly_type']}"
    now = now_iso()

    with connect() as db:
        existing = db.execute("SELECT chain_id, incident_id FROM attack_chains WHERE chain_hash = ?", (chain_hash,)).fetchone()
        if existing:
            chain_id = existing["chain_id"]
            inc_id = existing["incident_id"]
            db.execute(
                """UPDATE attack_chains
                   SET overall_confidence = ?, severity = ?, stages_json = ?, mitre_mappings_json = ?,
                       timeline_json = ?, evidence_relationships_json = ?, updated_at = ?
                   WHERE chain_id = ?""",
                (avg_conf, sev, json.dumps(stages), json.dumps(mitre_list), json.dumps(tl_rel["timeline"]), json.dumps(tl_rel["relationships"]), now, chain_id)
            )
        else:
            chain_id = f"chain-{secrets.token_hex(6)}"
            inc_num = f"INC-IR-{secrets.token_hex(3).upper()}"
            mitre_str = ", ".join(m["technique_id"] for m in mitre_list) or "Behavioral Anomaly"
            cur_inc = db.execute(
                """INSERT INTO incidents (
                       incident_number, title, severity, status, agent_id, summary,
                       root_cause, attack_vector, evidence_json, response_playbook,
                       grouped_alert_ids_json, analyst_notes_json, remediation_progress_json,
                       created_at, updated_at
                   ) VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)""",
                (
                    inc_num, title, sev, "agent-windows-laptop",
                    f"Behavioral attack chain detected on {dev_id} spanning {', '.join(stages)} (Confidence {avg_conf}, MITRE: {mitre_str}).",
                    elevated[0]["anomaly_type"], mitre_str,
                    json.dumps({"chain_id": chain_id, "device_id": dev_id, "timeline": tl_rel["timeline"], "relationships": tl_rel["relationships"], "mitre_mappings": mitre_list}),
                    "Review Investigation Timeline & Trigger Approval-Gated Playbook",
                    json.dumps([a["anomaly_id"] for a in elevated]),
                    json.dumps({"stage": "INVESTIGATION", "percent": 20}),
                    now, now
                )
            )
            inc_id = cur_inc.lastrowid
            db.execute(
                """INSERT INTO attack_chains (
                       chain_id, chain_hash, device_id, incident_id, title, overall_confidence, severity,
                       stages_json, mitre_mappings_json, timeline_json, evidence_relationships_json,
                       status, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)""",
                (chain_id, chain_hash, dev_id, inc_id, title, avg_conf, sev, json.dumps(stages), json.dumps(mitre_list), json.dumps(tl_rel["timeline"]), json.dumps(tl_rel["relationships"]), now, now)
            )
        record_audit_entry(db, user_id, "ATTACK_CHAIN_CORRELATED", chain_id, {"incident_id": inc_id, "mitre": [m["technique_id"] for m in mitre_list]})

    chain_obj = get_attack_chain(chain_id)
    return {"status": "COMPLETED", "device_id": dev_id, "attack_chain": chain_obj, "attack_chains": [chain_obj]}


def get_attack_chain(chain_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        r = db.execute("SELECT * FROM attack_chains WHERE chain_id = ?", (chain_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["stages"] = json.loads(d.pop("stages_json", "[]"))
        d["mitre_mappings"] = json.loads(d.pop("mitre_mappings_json", "[]"))
        d["timeline"] = json.loads(d.pop("timeline_json", "[]"))
        d["evidence_relationships"] = json.loads(d.pop("evidence_relationships_json", "[]"))
        return d


def list_attack_chains(device_id: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM attack_chains"
        params: List[Any] = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = db.execute(sql, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["stages"] = json.loads(d.pop("stages_json", "[]"))
            d["mitre_mappings"] = json.loads(d.pop("mitre_mappings_json", "[]"))
            d["timeline"] = json.loads(d.pop("timeline_json", "[]"))
            d["evidence_relationships"] = json.loads(d.pop("evidence_relationships_json", "[]"))
            out.append(d)
        return out


def get_incident_investigation_bundle(incident_id: int) -> Dict[str, Any]:
    """Combines incident record, attack chain timeline, evidence relationships, MITRE ATT&CK techniques, and distinction metadata."""
    with connect() as db:
        inc_row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc_row:
            return {"status": "NOT_FOUND"}
        inc = dict(inc_row)
        inc["evidence"] = json.loads(inc.get("evidence_json") or "{}")
        inc["analyst_notes"] = json.loads(inc.get("analyst_notes_json") or "[]")
        inc["remediation_progress"] = json.loads(inc.get("remediation_progress_json") or "{}")

        chain_row = db.execute("SELECT chain_id FROM attack_chains WHERE incident_id = ? ORDER BY id DESC LIMIT 1", (incident_id,)).fetchone()

    chain = get_attack_chain(chain_row["chain_id"]) if chain_row else None
    timeline = chain["timeline"] if chain else inc["evidence"].get("timeline", [])
    relationships = chain["evidence_relationships"] if chain else inc["evidence"].get("relationships", [])
    mitre = chain["mitre_mappings"] if chain else inc["evidence"].get("mitre_mappings", [])

    return {
        "status": "OK",
        "incident": inc,
        "attack_chain": chain,
        "timeline": timeline,
        "evidence_relationships": relationships,
        "mitre_mappings": mitre,
        "ai_investigation_summary": {
            "summary": inc["summary"],
            "observed_vs_ai_distinction": "Timeline & entity links reflect observed/correlated telemetry; MITRE confidence scores represent analytical assessment for human review.",
            "recommended_next_steps": [
                "Inspect child process arguments and file hash evidence",
                "Verify outbound IP indicator and host firewall profiles",
                "Trigger a configurable response playbook and review approval queue before containment"
            ]
        }
    }
