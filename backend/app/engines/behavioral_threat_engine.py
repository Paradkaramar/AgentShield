"""backend/app/engines/behavioral_threat_engine.py
Stage 17 Behavioral Baseline & Multi-Domain Anomaly Detection Engine.
Features:
- Learns & maintains authorized per-device baselines (`endpoint_behavioral_baselines`)
- Detects explainable anomalies across Process, Network, File & System telemetry relative to learned baselines
- Enforces strict false-positive attenuation on lone benign deviations
- Explicitly separates OBSERVED_EVIDENCE, HEURISTIC_DETECTION, and AI_ASSESSMENT
"""

import json
import secrets
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .defense_center import (
    collect_unified_security_telemetry,
    detect_process_threats,
    detect_network_and_firewall_threats,
    detect_file_and_auth_threats,
    detect_system_threats,
    map_score_to_severity
)
from .behavior_monitor import evaluate_behavioral_drift


def build_or_update_baseline(device_id: Optional[str] = None, user_id: str = "secops-operator") -> Dict[str, Any]:
    """Learns a clean behavioral baseline from an authorized, consent-granted device."""
    telemetry = collect_unified_security_telemetry(device_id)
    if telemetry.get("status") != "OK":
        return telemetry

    dev_id = telemetry["device_id"]
    procs = telemetry["processes"]
    conns = telemetry["connections"]
    ports = telemetry["listening_ports"]
    fw = telemetry.get("firewall") or {}
    health = telemetry.get("health") or {}

    normal_procs = sorted(list({str(p.get("name") or "").lower() for p in procs if p.get("name") and not p.get("is_suspicious")}))
    normal_pc = sorted(list({f"{str(p.get('parent_name') or '').lower()}->{str(p.get('name') or '').lower()}" for p in procs if p.get("parent_name") and not p.get("is_suspicious")}))
    normal_ports = sorted(list({int(pt.get("port")) for pt in ports if pt.get("port") and not pt.get("is_unexpected")}))
    normal_ips = sorted(list({str(c.get("remote_ip")) for c in conns if c.get("remote_ip") and not c.get("is_suspicious")}))
    avg_cpu = float(health.get("cpu_percent") or (sum(float(p.get("cpu_percent") or 0.0) for p in procs) / max(1, len(procs))))
    avg_mem = float(health.get("memory_percent") or 35.0)
    fw_enabled = 1 if fw.get("is_enabled", 1) else 0
    now = now_iso()

    with connect() as db:
        existing = db.execute("SELECT sample_count FROM endpoint_behavioral_baselines WHERE device_id = ?", (dev_id,)).fetchone()
        samples = (int(existing["sample_count"]) + 1) if existing else 1
        db.execute(
            """INSERT INTO endpoint_behavioral_baselines (
                   device_id, normal_processes_json, normal_parent_child_json, normal_ports_json,
                   normal_remote_ips_json, avg_cpu_percent, avg_memory_percent, normal_firewall_enabled,
                   sample_count, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(device_id) DO UPDATE SET
                   normal_processes_json=excluded.normal_processes_json,
                   normal_parent_child_json=excluded.normal_parent_child_json,
                   normal_ports_json=excluded.normal_ports_json,
                   normal_remote_ips_json=excluded.normal_remote_ips_json,
                   avg_cpu_percent=excluded.avg_cpu_percent,
                   avg_memory_percent=excluded.avg_memory_percent,
                   normal_firewall_enabled=excluded.normal_firewall_enabled,
                   sample_count=?,
                   updated_at=excluded.updated_at""",
            (
                dev_id, json.dumps(normal_procs), json.dumps(normal_pc), json.dumps(normal_ports),
                json.dumps(normal_ips), round(avg_cpu, 2), round(avg_mem, 2), fw_enabled, samples, now, now, samples
            )
        )
        record_audit_entry(db, user_id, "BEHAVIORAL_BASELINE_UPDATED", f"device:{dev_id}", {"samples": samples, "processes": len(normal_procs)})

    return {"status": "BASELINE_READY", "baseline": get_device_baseline(dev_id)}


def get_device_baseline(device_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        row = db.execute("SELECT * FROM endpoint_behavioral_baselines WHERE device_id = ?", (device_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["normal_processes"] = json.loads(d.pop("normal_processes_json", "[]"))
        d["normal_parent_child"] = json.loads(d.pop("normal_parent_child_json", "[]"))
        d["normal_ports"] = json.loads(d.pop("normal_ports_json", "[]"))
        d["normal_remote_ips"] = json.loads(d.pop("normal_remote_ips_json", "[]"))
        d["normal_firewall_enabled"] = bool(d["normal_firewall_enabled"])
        return d


def reset_device_baseline(device_id: str, user_id: str = "secops-operator") -> Dict[str, Any]:
    with connect() as db:
        db.execute("DELETE FROM endpoint_behavioral_baselines WHERE device_id = ?", (device_id,))
        record_audit_entry(db, user_id, "BEHAVIORAL_BASELINE_RESET", f"device:{device_id}", {})
    return {"status": "RESET", "device_id": device_id}


def detect_behavioral_anomalies(device_id: Optional[str] = None, user_id: str = "secops-operator") -> Dict[str, Any]:
    """Evaluates live authorized telemetry against device baseline with false-positive attenuation."""
    telemetry = collect_unified_security_telemetry(device_id)
    if telemetry.get("status") != "OK":
        return telemetry

    dev_id = telemetry["device_id"]
    baseline = get_device_baseline(dev_id)
    if not baseline:
        # Auto-seed initial neutral baseline from healthy defaults without fabricating threats
        baseline = {
            "device_id": dev_id,
            "normal_processes": ["explorer.exe", "svchost.exe", "python.exe", "code.exe", "chrome.exe"],
            "normal_parent_child": [],
            "normal_ports": [80, 443, 8000, 5173],
            "normal_remote_ips": ["127.0.0.1"],
            "avg_cpu_percent": 15.0,
            "avg_memory_percent": 40.0,
            "normal_firewall_enabled": True,
            "sample_count": 0
        }

    known_procs = set(baseline["normal_processes"])
    known_ports = set(baseline["normal_ports"])
    known_ips = set(baseline["normal_remote_ips"])
    is_cold_start = int(baseline.get("sample_count", 0)) == 0

    # Reuse Stage 16 modular threat detectors as strong corroborating signals
    s16_proc = detect_process_threats(telemetry["processes"], telemetry["connections"])
    s16_net = detect_network_and_firewall_threats(telemetry["connections"], telemetry["listening_ports"], telemetry["firewall"])
    s16_file = detect_file_and_auth_threats(telemetry["file_scans"], telemetry["auth_events"])
    s16_sys = detect_system_threats(telemetry["system_events"], telemetry["device_alerts"])
    corroborated_pids = {f["pid"] for f in (s16_proc + s16_net) if f.get("pid") and not f.get("is_weak_heuristic")}

    anomalies: List[Dict[str, Any]] = []

    # 1. Process Baseline Deviations
    for p in telemetry["processes"]:
        pname = str(p.get("name") or "").lower()
        pid = p.get("pid")
        cpu = float(p.get("cpu_percent") or 0.0)
        if pname and pname not in known_procs:
            is_corroborated = pid in corroborated_pids or bool(p.get("is_suspicious"))
            score = 62 if is_corroborated else (10 if is_cold_start else 16)
            attenuated = not is_corroborated
            anomalies.append({
                "domain": "process",
                "anomaly_type": "UNBASELINED_PROCESS",
                "anomaly_score": score,
                "severity": map_score_to_severity(score),
                "confidence": 0.85 if is_corroborated else (0.35 if is_cold_start else 0.45),
                "evidence_type": "OBSERVED_EVIDENCE" if is_corroborated else "HEURISTIC_DETECTION",
                "false_positive_attenuated": attenuated,
                "explanation": (
                    f"Process '{p.get('name')}' (PID {pid}) is absent from baseline; corroborated by suspicious behavior/network activity."
                    if is_corroborated else
                    f"Process '{p.get('name')}' (PID {pid}) is new relative to {'cold-start default' if is_cold_start else 'learned'} baseline, attenuated to LOW pending malicious indicator."
                ),
                "baseline_diff": {"expected_processes_count": len(known_procs), "observed_process": pname, "cold_start": is_cold_start},
                "evidence": {"pid": pid, "name": p.get("name"), "exe_path": p.get("exe_path"), "cmdline": p.get("cmdline", "")[:160]}
            })
        if cpu > max(65.0, float(baseline["avg_cpu_percent"]) * 3.0):
            anomalies.append({
                "domain": "process",
                "anomaly_type": "CPU_SPIKE_ANOMALY",
                "anomaly_score": 48,
                "severity": "MEDIUM",
                "confidence": 0.72,
                "evidence_type": "OBSERVED_EVIDENCE",
                "false_positive_attenuated": False,
                "explanation": f"Process '{p.get('name')}' CPU ({cpu:.1f}%) exceeds 3x device baseline ({baseline['avg_cpu_percent']:.1f}%).",
                "baseline_diff": {"baseline_cpu": baseline["avg_cpu_percent"], "observed_cpu": cpu},
                "evidence": {"pid": pid, "name": p.get("name"), "cpu_percent": cpu}
            })

    for f in s16_proc:
        if not f.get("is_weak_heuristic"):
            anomalies.append({
                "domain": "process",
                "anomaly_type": f["detector"],
                "anomaly_score": min(100, f["weight"] * 2 + 15),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "evidence_type": "OBSERVED_EVIDENCE" if f["classification"] == "OBSERVED_FACT" else "HEURISTIC_DETECTION",
                "false_positive_attenuated": False,
                "explanation": f["summary"],
                "baseline_diff": {"detector": f["detector"]},
                "evidence": f["evidence"]
            })

    # 2. Network Baseline Deviations
    for c in telemetry["connections"]:
        rip = c.get("remote_ip")
        rport = c.get("remote_port")
        if rip and not str(rip).startswith(("127.", "::1")) and rip not in known_ips and rport not in known_ports:
            has_threat = any(n.get("remote_ip") == rip for n in s16_net)
            score = 72 if has_threat else (10 if is_cold_start else 18)
            anomalies.append({
                "domain": "network",
                "anomaly_type": "UNBASELINED_EXTERNAL_DESTINATION",
                "anomaly_score": score,
                "severity": map_score_to_severity(score),
                "confidence": 0.88 if has_threat else (0.35 if is_cold_start else 0.50),
                "evidence_type": "OBSERVED_EVIDENCE" if has_threat else "HEURISTIC_DETECTION",
                "false_positive_attenuated": not has_threat,
                "explanation": (
                    f"Connection to unbaselined endpoint {rip}:{rport} matched high-risk network indicator."
                    if has_threat else
                    f"New destination {rip}:{rport} observed outside {'cold-start' if is_cold_start else 'learned'} baseline; attenuated pending corroboration."
                ),
                "baseline_diff": {"known_ips_count": len(known_ips), "observed_ip": rip, "observed_port": rport, "cold_start": is_cold_start},
                "evidence": {"pid": c.get("pid"), "process_name": c.get("process_name"), "remote_ip": rip, "remote_port": rport}
            })

    for f in s16_net:
        if f.get("domain") == "network":
            anomalies.append({
                "domain": "network",
                "anomaly_type": f["detector"],
                "anomaly_score": min(100, f["weight"] * 2 + 15),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "evidence_type": "OBSERVED_EVIDENCE" if f["classification"] == "OBSERVED_FACT" else "HEURISTIC_DETECTION",
                "false_positive_attenuated": False,
                "explanation": f["summary"],
                "baseline_diff": {"detector": f["detector"]},
                "evidence": f["evidence"]
            })

    # 3. File Domain Anomalies
    for f in s16_file:
        if f.get("domain") == "file":
            anomalies.append({
                "domain": "file",
                "anomaly_type": f["detector"],
                "anomaly_score": min(100, f["weight"] * 2 + 10),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "evidence_type": "OBSERVED_EVIDENCE" if f["classification"] == "OBSERVED_FACT" else "HEURISTIC_DETECTION",
                "false_positive_attenuated": bool(f.get("is_weak_heuristic")),
                "explanation": f["summary"],
                "baseline_diff": {"detector": f["detector"]},
                "evidence": f["evidence"]
            })

    # 4. System Domain Anomalies (Firewall baseline drift + startup/service/auth drift)
    fw = telemetry.get("firewall") or {}
    if baseline["normal_firewall_enabled"] and fw.get("is_enabled") == 0:
        anomalies.append({
            "domain": "system",
            "anomaly_type": "FIREWALL_BASELINE_DRIFT",
            "anomaly_score": 78,
            "severity": "HIGH",
            "confidence": 0.95,
            "evidence_type": "OBSERVED_EVIDENCE",
            "false_positive_attenuated": False,
            "explanation": "Host firewall state drifted from ENABLED baseline to DISABLED/DEGRADED.",
            "baseline_diff": {"baseline_enabled": True, "observed_enabled": False},
            "evidence": {"firewall": fw}
        })

    for f in (s16_sys + [x for x in s16_file if x.get("domain") == "system"]):
        anomalies.append({
            "domain": "system",
            "anomaly_type": f["detector"],
            "anomaly_score": min(100, f["weight"] * 2 + 10),
            "severity": f["severity"],
            "confidence": f["confidence"],
            "evidence_type": "OBSERVED_EVIDENCE" if f["classification"] == "OBSERVED_FACT" else "HEURISTIC_DETECTION",
            "false_positive_attenuated": False,
            "explanation": f["summary"],
            "baseline_diff": {"detector": f["detector"]},
            "evidence": f["evidence"]
        })

    # 5. Agent-Level Behavioral Drift Reuse (behavior_monitor.evaluate_behavioral_drift)
    with connect() as db:
        b_rows = db.execute("SELECT * FROM behavior_baselines LIMIT 3").fetchall()
        for br in b_rows:
            agent_id = br["agent_id"]
            ev_rows = db.execute("SELECT * FROM events WHERE agent_id = ? ORDER BY id DESC LIMIT 25", (agent_id,)).fetchall()
            drift = evaluate_behavioral_drift(agent_id, [dict(e) for e in ev_rows], dict(br))
            if drift.get("has_anomaly"):
                for sig in drift.get("anomaly_signals", []):
                    anomalies.append({
                        "domain": "agent",
                        "anomaly_type": "AGENT_BEHAVIOR_DRIFT",
                        "anomaly_score": min(85, int(drift["drift_score"] * 100)),
                        "severity": sig.get("severity", "MEDIUM"),
                        "confidence": round(min(0.95, float(drift["drift_score"])), 2),
                        "evidence_type": "HEURISTIC_DETECTION",
                        "false_positive_attenuated": False,
                        "explanation": f"[{agent_id}] {sig.get('type')}: {sig.get('detail')}",
                        "baseline_diff": {"agent_id": agent_id, "drift_score": drift["drift_score"], "sample_size": drift.get("sample_size", 0)},
                        "evidence": {"agent_id": agent_id, "signal": sig}
                    })

    # Deduplicate by (anomaly_type, explanation) within this run
    seen = set()
    unique_anomalies = []
    for a in anomalies:
        sig = f"{a['anomaly_type']}:{a['explanation']}"
        if sig not in seen:
            seen.add(sig)
            a["anomaly_id"] = f"anom-{secrets.token_hex(6)}"
            unique_anomalies.append(a)

    now = now_iso()
    with connect() as db:
        for a in unique_anomalies:
            db.execute(
                """INSERT INTO behavioral_anomalies (
                       anomaly_id, device_id, domain, anomaly_type, anomaly_score, severity,
                       confidence, evidence_type, explanation, baseline_diff_json, evidence_json,
                       false_positive_attenuated, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    a["anomaly_id"], dev_id, a["domain"], a["anomaly_type"], a["anomaly_score"],
                    a["severity"], a["confidence"], a["evidence_type"], a["explanation"],
                    json.dumps(a["baseline_diff"]), json.dumps(a["evidence"]),
                    1 if a["false_positive_attenuated"] else 0, now
                )
            )
        record_audit_entry(db, user_id, "BEHAVIORAL_ANOMALY_SCAN", f"device:{dev_id}", {"anomalies_found": len(unique_anomalies)})

    max_score = max((a["anomaly_score"] for a in unique_anomalies), default=5)
    return {
        "status": "COMPLETED",
        "device_id": dev_id,
        "baseline_samples": baseline.get("sample_count", 0),
        "anomaly_score": max_score,
        "severity": map_score_to_severity(max_score),
        "ai_assessment_note": "Behavioral anomaly scores are analytical assessments comparing current telemetry against baseline; confirm observed evidence prior to remediation.",
        "anomalies": unique_anomalies
    }


def list_behavioral_anomalies(device_id: Optional[str] = None, limit: int = 50, include_dismissed: bool = False) -> List[Dict[str, Any]]:
    with connect() as db:
        clauses = []
        params: List[Any] = []
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        if not include_dismissed:
            clauses.append("COALESCE(status, 'OPEN') != 'FALSE_POSITIVE'")
        sql = "SELECT * FROM behavioral_anomalies"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = db.execute(sql, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["baseline_diff"] = json.loads(d.pop("baseline_diff_json", "{}"))
            d["evidence"] = json.loads(d.pop("evidence_json", "{}"))
            d["false_positive_attenuated"] = bool(d["false_positive_attenuated"])
            out.append(d)
        return out


def dismiss_behavioral_anomaly(
    anomaly_id: str,
    notes: str = "Verified benign by operator",
    add_to_baseline: bool = False,
    user_id: str = "secops-operator"
) -> Dict[str, Any]:
    """Marks an anomaly as FALSE_POSITIVE with full audit trail and optional baseline allowlist absorption."""
    with connect() as db:
        row = db.execute("SELECT * FROM behavioral_anomalies WHERE anomaly_id = ?", (anomaly_id,)).fetchone()
        if not row:
            return {"status": "NOT_FOUND"}
        ev = json.loads(row["evidence_json"] or "{}")
        dev_id = row["device_id"]

        db.execute(
            "UPDATE behavioral_anomalies SET status = 'FALSE_POSITIVE', false_positive_attenuated = 1, dismissal_note = ? WHERE anomaly_id = ?",
            (notes.strip(), anomaly_id)
        )

        absorbed_item = None
        if add_to_baseline:
            base_row = db.execute("SELECT * FROM endpoint_behavioral_baselines WHERE device_id = ?", (dev_id,)).fetchone()
            if base_row:
                if row["anomaly_type"] == "UNBASELINED_PROCESS" and ev.get("name"):
                    procs = json.loads(base_row["normal_processes_json"] or "[]")
                    pname = str(ev["name"]).lower()
                    if pname not in procs:
                        procs.append(pname)
                        db.execute("UPDATE endpoint_behavioral_baselines SET normal_processes_json = ?, updated_at = ? WHERE device_id = ?", (json.dumps(sorted(procs)), now_iso(), dev_id))
                        absorbed_item = f"process:{pname}"
                elif row["anomaly_type"] == "UNBASELINED_EXTERNAL_DESTINATION" and ev.get("remote_ip"):
                    ips = json.loads(base_row["normal_remote_ips_json"] or "[]")
                    rip = str(ev["remote_ip"])
                    if rip not in ips:
                        ips.append(rip)
                        db.execute("UPDATE endpoint_behavioral_baselines SET normal_remote_ips_json = ?, updated_at = ? WHERE device_id = ?", (json.dumps(sorted(ips)), now_iso(), dev_id))
                        absorbed_item = f"ip:{rip}"

        record_audit_entry(
            db,
            user_id,
            "BEHAVIORAL_ANOMALY_DISMISSED",
            anomaly_id,
            {"device_id": dev_id, "notes": notes, "add_to_baseline": add_to_baseline, "absorbed": absorbed_item}
        )

    return {
        "status": "DISMISSED",
        "anomaly_id": anomaly_id,
        "device_id": dev_id,
        "added_to_baseline": absorbed_item is not None,
        "absorbed_indicator": absorbed_item
    }
