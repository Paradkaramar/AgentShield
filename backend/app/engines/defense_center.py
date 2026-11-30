"""backend/app/engines/defense_center.py
Stage 16 Advanced AI Defense Center — Unified Security Monitoring, 4 Modular AI Threat Detectors,
Multi-Signal Threat Correlation, 5-Level Explainable Risk Scoring (INFORMATIONAL..CRITICAL),
and Unified Incident Management Extensions.

Reuses existing AgentShield modules cleanly without duplicating incident or endpoint systems.
"""

import json
import hashlib
import secrets
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from ..services.endpoint_agent import SUSPICIOUS_OUTBOUND_PORTS, SUSPICIOUS_CMDLINE_KEYWORDS
from .risk_engine import calculate_dynamic_risk
from .explainable_analyst import generate_security_explanation

SUSPICIOUS_EXE_PATH_SEGMENTS = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "/tmp/",
    "/dev/shm/",
    "\\users\\public\\",
)

SUSPICIOUS_PARENT_CHILD_CHAINS = {
    "winword.exe": {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
    "excel.exe": {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
    "outlook.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
    "chrome.exe": {"powershell.exe", "cmd.exe", "wscript.exe"},
    "msedge.exe": {"powershell.exe", "cmd.exe", "wscript.exe"},
}

UNEXPECTED_EXPOSED_PORTS = {4444, 1337, 5555, 6666, 6667, 9001, 31337, 3389}

# Known suspicious/test malware indicator hashes (EICAR SHA-256 + internal known-bad fixture hashes)
KNOWN_SUSPICIOUS_HASHES: Dict[str, str] = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Standard-AntiVirus-Test-File",
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef": "Simulated-Test-Stager-Hash",
    "badc0debadc0debadc0debadc0debadc0debadc0debadc0debadc0debadc0de00": "Known-Malware-Indicator-Sample"
}

# Known malicious C2 IP indicators (RFC 5737 test-net indicators + known sinkhole/bad IPs)
KNOWN_MALICIOUS_IPS: Dict[str, str] = {
    "198.51.100.66": "ThreatIntel-Simulated-C2-Indicator",
    "203.0.113.99": "ThreatIntel-Confirmed-Botnet-Relay",
    "192.0.2.250": "ThreatIntel-Malicious-Exfil-Endpoint"
}

SUSPICIOUS_FILE_EXTENSIONS = {".exe", ".scr", ".bat", ".vbs", ".ps1", ".hta", ".cmd", ".pif"}
PERSISTENCE_PATH_MARKERS = ("\\start menu\\programs\\startup\\", "\\currentversion\\run", "/etc/cron", "scheduled_task", "startup\\")


def _check_device_authorized_and_consented(device_id: str) -> Dict[str, Any]:
    """Verifies device is enrolled, not revoked/disconnected, and gathers active consent flags."""
    with connect() as db:
        dev = db.execute("SELECT * FROM enrolled_devices WHERE id = ?", (device_id,)).fetchone()
        if not dev:
            return {"authorized": False, "reason": f"Device '{device_id}' is not enrolled or authorized."}
        if int(dev["is_revoked"] or 0) == 1 or str(dev["monitoring_status"]).upper() in {"REVOKED", "DISCONNECTED", "QUARANTINED"}:
            return {"authorized": False, "reason": f"Device '{device_id}' status is {dev['monitoring_status']} (revoked={dev['is_revoked']})."}

        consents_rows = db.execute(
            "SELECT permission_key, granted FROM device_consent_records WHERE device_id = ?",
            (device_id,)
        ).fetchall()
        consents = {r["permission_key"]: bool(r["granted"]) for r in consents_rows}

    return {"authorized": True, "device": dict(dev), "consents": consents}


def collect_unified_security_telemetry(device_id: Optional[str] = None) -> Dict[str, Any]:
    """Aggregates authorized process, network, listening port, firewall, health, alert, file, and auth telemetry."""
    with connect() as db:
        if not device_id:
            dev_row = db.execute(
                "SELECT id FROM enrolled_devices WHERE is_revoked = 0 AND monitoring_status NOT IN ('REVOKED', 'DISCONNECTED') ORDER BY enrolled_at ASC LIMIT 1"
            ).fetchone()
            if not dev_row:
                return {"status": "NO_AUTHORIZED_DEVICE", "message": "No enrolled authorized device found."}
            device_id = dev_row["id"]

    auth_chk = _check_device_authorized_and_consented(device_id)
    if not auth_chk["authorized"]:
        return {"status": "UNAUTHORIZED_DEVICE", "device_id": device_id, "message": auth_chk["reason"]}

    consents = auth_chk["consents"]
    allow_proc = consents.get("process_metadata", True)
    allow_net = consents.get("network_monitoring", True)
    allow_fw = consents.get("firewall_inspection", True)
    allow_file = consents.get("suspicious_file_scan", True)

    with connect() as db:
        processes = (
            [dict(r) for r in db.execute("SELECT * FROM device_processes WHERE device_id = ? ORDER BY is_suspicious DESC, id DESC LIMIT 100", (device_id,)).fetchall()]
            if allow_proc else []
        )
        connections = (
            [dict(r) for r in db.execute("SELECT * FROM device_connections WHERE device_id = ? ORDER BY is_suspicious DESC, id DESC LIMIT 100", (device_id,)).fetchall()]
            if allow_net else []
        )
        ports = (
            [dict(r) for r in db.execute("SELECT * FROM device_listening_ports WHERE device_id = ? ORDER BY is_unexpected DESC, port ASC LIMIT 100", (device_id,)).fetchall()]
            if allow_net else []
        )
        fw_row = db.execute("SELECT * FROM device_firewall_status WHERE device_id = ?", (device_id,)).fetchone() if allow_fw else None
        fw_status = dict(fw_row) if fw_row else None
        if fw_status and fw_status.get("profile_statuses_json"):
            try:
                fw_status["profile_statuses"] = json.loads(fw_status["profile_statuses_json"])
            except Exception:
                fw_status["profile_statuses"] = {}

        device_alerts = [dict(r) for r in db.execute("SELECT * FROM device_security_alerts WHERE device_id = ? ORDER BY id DESC LIMIT 50", (device_id,)).fetchall()]
        enrolled_at = auth_chk["device"].get("enrolled_at") or ""
        file_scans = (
            [dict(r) for r in db.execute("SELECT * FROM file_security_scans WHERE scanned_at >= ? ORDER BY id DESC LIMIT 30", (enrolled_at,)).fetchall()]
            if allow_file else []
        )
        auth_events = [
            dict(r) for r in db.execute(
                "SELECT id, actor, action, resource, details_json, timestamp FROM audit_log WHERE (action LIKE '%AUTH%' OR action LIKE '%LOGIN%' OR action LIKE '%DENIED%') AND timestamp >= ? ORDER BY id DESC LIMIT 30",
                (enrolled_at,)
            ).fetchall()
        ]
        system_events = [
            dict(r) for r in db.execute(
                "SELECT * FROM device_audit_logs WHERE device_id = ? ORDER BY id DESC LIMIT 30",
                (device_id,)
            ).fetchall()
        ]
        health_row = db.execute("SELECT * FROM device_health_telemetry WHERE device_id = ? ORDER BY id DESC LIMIT 1", (device_id,)).fetchone()

    return {
        "status": "OK",
        "device_id": device_id,
        "device": auth_chk["device"],
        "consents": consents,
        "processes": processes,
        "connections": connections,
        "listening_ports": ports,
        "firewall": fw_status,
        "device_alerts": device_alerts,
        "file_scans": file_scans,
        "auth_events": auth_events,
        "system_events": system_events,
        "health": dict(health_row) if health_row else {}
    }


# =============================================================================
# 2. MODULAR AI THREAT DETECTION ENGINE (4 DOMAINS + ANTI-WEAK-HEURISTIC GUARD)
# =============================================================================

def detect_process_threats(processes: List[Dict[str, Any]], connections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Process Security: unusual behavior, suspicious locations, unexpected network activity, suspicious hashes."""
    findings: List[Dict[str, Any]] = []
    conns_by_pid: Dict[int, List[Dict[str, Any]]] = {}
    for c in connections:
        if c.get("pid") is not None:
            conns_by_pid.setdefault(int(c["pid"]), []).append(c)

    for p in processes:
        pid = p.get("pid")
        name = str(p.get("name") or "").lower()
        exe = str(p.get("exe_path") or "").lower()
        cmd = str(p.get("cmdline") or "").lower()
        parent = str(p.get("parent_name") or "").lower()
        fhash = str(p.get("file_hash") or p.get("sha256_hash") or "").lower()

        # Known suspicious executable hash (strong indicator)
        if fhash and fhash in KNOWN_SUSPICIOUS_HASHES:
            findings.append({
                "domain": "process",
                "detector": "PROCESS_SUSPICIOUS_HASH",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.98,
                "confidence": 0.96,
                "severity": "CRITICAL",
                "weight": 38,
                "pid": pid,
                "process_name": p.get("name"),
                "timestamp": p.get("observed_at") or now_iso(),
                "summary": f"Process '{p.get('name')}' (PID {pid}) matches known suspicious hash ({KNOWN_SUSPICIOUS_HASHES[fhash]}).",
                "evidence": {"pid": pid, "name": p.get("name"), "file_hash": fhash, "indicator": KNOWN_SUSPICIOUS_HASHES[fhash]}
            })

        # Suspicious executable path (single location alone is a weak heuristic unless corroborated)
        if any(seg in exe for seg in SUSPICIOUS_EXE_PATH_SEGMENTS):
            findings.append({
                "domain": "process",
                "detector": "PROCESS_LOCATION",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": True,
                "reliability": 0.65,
                "confidence": 0.58,
                "severity": "LOW",
                "weight": 18,
                "pid": pid,
                "process_name": p.get("name"),
                "exe_path": p.get("exe_path"),
                "timestamp": p.get("observed_at") or now_iso(),
                "summary": f"Process '{p.get('name')}' (PID {pid}) launched from user/temp path '{p.get('exe_path')}'.",
                "evidence": {"pid": pid, "name": p.get("name"), "exe_path": p.get("exe_path")}
            })

        if parent in SUSPICIOUS_PARENT_CHILD_CHAINS and name in SUSPICIOUS_PARENT_CHILD_CHAINS[parent]:
            findings.append({
                "domain": "process",
                "detector": "PROCESS_PARENT_CHILD_ANOMALY",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": False,
                "reliability": 0.85,
                "confidence": 0.84,
                "severity": "HIGH",
                "weight": 28,
                "pid": pid,
                "process_name": p.get("name"),
                "timestamp": p.get("observed_at") or now_iso(),
                "summary": f"Unusual parent-child spawn chain: '{parent}' spawned '{name}' (PID {pid}).",
                "evidence": {"pid": pid, "parent_name": parent, "child_name": name, "cmdline": p.get("cmdline", "")[:200]}
            })

        if p.get("is_suspicious") or any(kw in cmd for kw in SUSPICIOUS_CMDLINE_KEYWORDS):
            findings.append({
                "domain": "process",
                "detector": "PROCESS_BEHAVIOR_LOLBIN",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": False,
                "reliability": 0.82,
                "confidence": 0.80,
                "severity": "HIGH",
                "weight": 26,
                "pid": pid,
                "process_name": p.get("name"),
                "timestamp": p.get("observed_at") or now_iso(),
                "summary": p.get("suspicious_reason") or f"Suspicious command-line pattern in '{p.get('name')}' (PID {pid}).",
                "evidence": {"pid": pid, "name": p.get("name"), "cmdline": p.get("cmdline", "")[:200]}
            })

        if pid is not None and int(pid) in conns_by_pid and name in {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}:
            p_conns = conns_by_pid[int(pid)]
            ext_conns = [c for c in p_conns if c.get("remote_ip") and not str(c["remote_ip"]).startswith(("127.", "10.", "192.168.", "::1"))]
            if ext_conns:
                findings.append({
                    "domain": "process",
                    "detector": "PROCESS_UNEXPECTED_NETWORK",
                    "classification": "OBSERVED_FACT",
                    "is_weak_heuristic": False,
                    "reliability": 0.90,
                    "confidence": 0.88,
                    "severity": "HIGH",
                    "weight": 30,
                    "pid": pid,
                    "process_name": p.get("name"),
                    "remote_ip": ext_conns[0].get("remote_ip"),
                    "remote_port": ext_conns[0].get("remote_port"),
                    "timestamp": ext_conns[0].get("observed_at") or now_iso(),
                    "summary": f"Script interpreter '{p.get('name')}' (PID {pid}) opened external connection to {ext_conns[0].get('remote_ip')}:{ext_conns[0].get('remote_port')}.",
                    "evidence": {"pid": pid, "remote_ip": ext_conns[0].get("remote_ip"), "remote_port": ext_conns[0].get("remote_port")}
                })

    return findings


def detect_network_and_firewall_threats(
    connections: List[Dict[str, Any]],
    ports: List[Dict[str, Any]],
    firewall: Optional[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Network & Perimeter Detectors: malicious IPs, suspicious ports, repeated attempts, unusual listeners."""
    findings: List[Dict[str, Any]] = []
    dest_counts: Dict[str, int] = {}

    for c in connections:
        r_ip = c.get("remote_ip")
        r_port = c.get("remote_port")
        if r_ip:
            dest_counts[r_ip] = dest_counts.get(r_ip, 0) + 1
            if r_ip in KNOWN_MALICIOUS_IPS:
                findings.append({
                    "domain": "network",
                    "detector": "NETWORK_MALICIOUS_IP_INDICATOR",
                    "classification": "OBSERVED_FACT",
                    "is_weak_heuristic": False,
                    "reliability": 0.95,
                    "confidence": 0.94,
                    "severity": "CRITICAL",
                    "weight": 36,
                    "pid": c.get("pid"),
                    "remote_ip": r_ip,
                    "remote_port": r_port,
                    "timestamp": c.get("observed_at") or now_iso(),
                    "summary": f"Connection to known threat-intelligence IP {r_ip}:{r_port} ({KNOWN_MALICIOUS_IPS[r_ip]}).",
                    "evidence": {"process_name": c.get("process_name"), "pid": c.get("pid"), "remote_ip": r_ip, "ioc": KNOWN_MALICIOUS_IPS[r_ip]}
                })

        if r_port and int(r_port) in SUSPICIOUS_OUTBOUND_PORTS:
            findings.append({
                "domain": "network",
                "detector": "NETWORK_SUSPICIOUS_PORT",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.92,
                "confidence": 0.90,
                "severity": "CRITICAL",
                "weight": 32,
                "pid": c.get("pid"),
                "remote_ip": r_ip,
                "remote_port": r_port,
                "timestamp": c.get("observed_at") or now_iso(),
                "summary": f"Connection from '{c.get('process_name')}' (PID {c.get('pid')}) to high-risk port {r_ip}:{r_port}.",
                "evidence": {"process_name": c.get("process_name"), "pid": c.get("pid"), "remote_ip": r_ip, "remote_port": r_port}
            })

    for rip, cnt in dest_counts.items():
        if cnt >= 5 and not str(rip).startswith(("127.", "::1")):
            findings.append({
                "domain": "network",
                "detector": "NETWORK_BEACONING_SPIKE",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": False,
                "reliability": 0.78,
                "confidence": 0.76,
                "severity": "MEDIUM",
                "weight": 20,
                "remote_ip": rip,
                "timestamp": now_iso(),
                "summary": f"Repeated connection burst ({cnt} attempts) to external host {rip}.",
                "evidence": {"remote_ip": rip, "socket_count": cnt}
            })

    for pt in ports:
        port_num = int(pt.get("port") or 0)
        if pt.get("is_unexpected") or port_num in UNEXPECTED_EXPOSED_PORTS:
            findings.append({
                "domain": "network",
                "detector": "NETWORK_UNEXPECTED_LISTENER",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.88,
                "confidence": 0.85,
                "severity": "HIGH",
                "weight": 24,
                "pid": pt.get("pid"),
                "timestamp": pt.get("observed_at") or now_iso(),
                "summary": f"Unexpected listening port {port_num} bound on {pt.get('bind_address')} ({pt.get('service_name')}).",
                "evidence": {"port": port_num, "bind_address": pt.get("bind_address"), "pid": pt.get("pid")}
            })

    if firewall:
        profs = firewall.get("profile_statuses") or {}
        off_profiles = [k for k, v in profs.items() if str(v).upper() in {"OFF", "INACTIVE", "DISABLED"}]
        if firewall.get("is_enabled") == 0 or off_profiles:
            findings.append({
                "domain": "system",
                "detector": "SYSTEM_FIREWALL_DISABLED",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.96,
                "confidence": 0.95,
                "severity": "HIGH",
                "weight": 28,
                "timestamp": firewall.get("last_inspected") or now_iso(),
                "summary": f"Host firewall protection degraded/disabled (profiles OFF: {', '.join(off_profiles) or 'PRIMARY'}).",
                "evidence": {"is_enabled": firewall.get("is_enabled"), "off_profiles": off_profiles}
            })

    return findings


def detect_file_and_auth_threats(file_scans: List[Dict[str, Any]], auth_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """File Security (extensions, hash reputation, YARA, ClamAV, persistence) & auth anomalies."""
    findings: List[Dict[str, Any]] = []
    for fs in file_scans:
        fpath = str(fs.get("file_path") or "")
        fpath_low = fpath.lower()
        verdict = str(fs.get("verdict") or "CLEAN").upper()
        entropy = float(fs.get("entropy_score") or 0.0)
        sha256 = str(fs.get("sha256_hash") or "").lower()
        yara_raw = fs.get("yara_findings") or "[]"
        clam_raw = fs.get("clamav_result") or "{}"

        try:
            yara_list = json.loads(yara_raw) if isinstance(yara_raw, str) else (yara_raw or [])
        except Exception:
            yara_list = []
        try:
            clam_dict = json.loads(clam_raw) if isinstance(clam_raw, str) else (clam_raw or {})
        except Exception:
            clam_dict = {}

        # Double extension / suspicious extension check (weak unless combined)
        parts = fpath_low.rsplit(".", 2)
        has_double_ext = len(parts) >= 3 and f".{parts[-1]}" in SUSPICIOUS_FILE_EXTENSIONS
        if has_double_ext:
            findings.append({
                "domain": "file",
                "detector": "FILE_SUSPICIOUS_EXTENSION",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": False,
                "reliability": 0.85,
                "confidence": 0.82,
                "severity": "HIGH",
                "weight": 24,
                "file_path": fpath,
                "sha256": sha256,
                "timestamp": fs.get("scanned_at") or now_iso(),
                "summary": f"Masqueraded double executable extension detected on '{fpath}'.",
                "evidence": {"file_path": fpath, "sha256": sha256}
            })

        if sha256 and sha256 in KNOWN_SUSPICIOUS_HASHES:
            findings.append({
                "domain": "file",
                "detector": "FILE_HASH_REPUTATION_BAD",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.99,
                "confidence": 0.98,
                "severity": "CRITICAL",
                "weight": 40,
                "file_path": fpath,
                "sha256": sha256,
                "timestamp": fs.get("scanned_at") or now_iso(),
                "summary": f"File SHA-256 matches known malicious indicator ({KNOWN_SUSPICIOUS_HASHES[sha256]}).",
                "evidence": {"file_path": fpath, "sha256": sha256, "signature": KNOWN_SUSPICIOUS_HASHES[sha256]}
            })

        if yara_list:
            findings.append({
                "domain": "file",
                "detector": "FILE_YARA_MATCH",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.94,
                "confidence": 0.92,
                "severity": "CRITICAL",
                "weight": 35,
                "file_path": fpath,
                "sha256": sha256,
                "timestamp": fs.get("scanned_at") or now_iso(),
                "summary": f"YARA signature match(es) triggered on '{fpath}' ({len(yara_list)} rule(s)).",
                "evidence": {"file_path": fpath, "yara_matches": yara_list}
            })

        if isinstance(clam_dict, dict) and str(clam_dict.get("status", "")).upper() in {"INFECTED", "MALICIOUS", "FOUND"}:
            findings.append({
                "domain": "file",
                "detector": "FILE_CLAMAV_MATCH",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.97,
                "confidence": 0.96,
                "severity": "CRITICAL",
                "weight": 38,
                "file_path": fpath,
                "sha256": sha256,
                "timestamp": fs.get("scanned_at") or now_iso(),
                "summary": f"ClamAV engine flagged '{fpath}' as infected ({clam_dict.get('signature', 'MALWARE')}).",
                "evidence": {"file_path": fpath, "clamav": clam_dict}
            })

        if any(marker in fpath_low for marker in PERSISTENCE_PATH_MARKERS):
            findings.append({
                "domain": "file",
                "detector": "FILE_PERSISTENCE_INDICATOR",
                "classification": "HEURISTIC_FLAG",
                "is_weak_heuristic": False,
                "reliability": 0.84,
                "confidence": 0.80,
                "severity": "HIGH",
                "weight": 26,
                "file_path": fpath,
                "sha256": sha256,
                "timestamp": fs.get("scanned_at") or now_iso(),
                "summary": f"Potential startup/persistence binary staged at '{fpath}'.",
                "evidence": {"file_path": fpath, "sha256": sha256}
            })

        if verdict not in {"CLEAN", "CLEAN_ADMIN_UTILITY"} or entropy >= 7.2:
            if not (yara_list or has_double_ext or (sha256 in KNOWN_SUSPICIOUS_HASHES)):
                findings.append({
                    "domain": "file",
                    "detector": "FILE_THREAT_FINDING",
                    "classification": "HEURISTIC_FLAG",
                    "is_weak_heuristic": verdict in {"CLEAN", "CLEAN_ADMIN_UTILITY"},
                    "reliability": 0.80,
                    "confidence": 0.75,
                    "severity": "HIGH" if verdict not in {"CLEAN", "CLEAN_ADMIN_UTILITY"} else "LOW",
                    "weight": 24 if verdict not in {"CLEAN", "CLEAN_ADMIN_UTILITY"} else 14,
                    "file_path": fpath,
                    "sha256": sha256,
                    "timestamp": fs.get("scanned_at") or now_iso(),
                    "summary": f"File finding '{fpath}' (Verdict: {verdict}, Entropy: {entropy:.2f}).",
                    "evidence": {"file_path": fpath, "sha256": sha256, "entropy": entropy, "verdict": verdict}
                })

    failed_auth = [e for e in auth_events if "FAIL" in str(e.get("action", "")).upper() or "DENIED" in str(e.get("action", "")).upper()]
    if len(failed_auth) >= 3:
        findings.append({
            "domain": "system",
            "detector": "AUTH_FAILURE_BURST",
            "classification": "OBSERVED_FACT",
            "is_weak_heuristic": False,
            "reliability": 0.90,
            "confidence": 0.86,
            "severity": "MEDIUM",
            "weight": 18,
            "timestamp": failed_auth[0].get("timestamp") or now_iso(),
            "summary": f"Detected {len(failed_auth)} authentication failures or access denials in AgentShield logs.",
            "evidence": {"failure_count": len(failed_auth), "recent_actors": list({e.get("actor") for e in failed_auth[:5]})}
        })

    return findings


def detect_system_threats(
    system_events: List[Dict[str, Any]],
    device_alerts: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """System Security Detector: firewall config changes, unexpected service changes, startup entries, Windows security events."""
    findings: List[Dict[str, Any]] = []
    for ev in system_events:
        act = str(ev.get("action") or "").upper()
        det = str(ev.get("details_json") or "").lower()
        if any(k in act or k in det for k in ("SERVICE_CHANGED", "NEW_SERVICE", "STARTUP_ENTRY", "RUN_KEY", "SECURITY_EVENT_4625", "FIREWALL_CONFIG_CHANGE")):
            findings.append({
                "domain": "system",
                "detector": "SYSTEM_CONFIGURATION_ANOMALY",
                "classification": "OBSERVED_FACT",
                "is_weak_heuristic": False,
                "reliability": 0.88,
                "confidence": 0.84,
                "severity": "HIGH",
                "weight": 25,
                "timestamp": ev.get("timestamp") or now_iso(),
                "summary": f"System/service/startup event detected: {act}.",
                "evidence": {"action": act, "details": ev.get("details_json"), "timestamp": ev.get("timestamp")}
            })

    for al in device_alerts:
        cat = str(al.get("category") or "").upper()
        if cat in {"SERVICE_CHANGE", "STARTUP_ENTRY", "FIREWALL_CHANGE", "WINDOWS_SECURITY_EVENT"} and str(al.get("status", "OPEN")).upper() == "OPEN":
            findings.append({
                "domain": "system",
                "detector": f"SYSTEM_{cat}",
                "classification": str(al.get("classification") or "OBSERVED_FACT").upper(),
                "is_weak_heuristic": False,
                "reliability": 0.85,
                "confidence": 0.80,
                "severity": str(al.get("severity") or "MEDIUM").upper(),
                "weight": 22,
                "timestamp": al.get("created_at") or now_iso(),
                "summary": al.get("title") or f"Open system alert ({cat}).",
                "evidence": {"alert_id": al.get("id"), "category": cat, "description": al.get("description")}
            })

    return findings


def map_score_to_severity(score: int) -> str:
    """5-tier severity mapping: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL."""
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "INFORMATIONAL"


# =============================================================================
# 3. CORRELATION, 5-TIER EXPLAINABLE RISK SCORING & INCIDENT LIFECYCLE
# =============================================================================

def run_defense_center_scan(device_id: Optional[str] = None, user_id: str = "secops-operator") -> Dict[str, Any]:
    """Executes unified monitoring, 4-domain detection, correlation, 5-tier risk scoring, and incident creation."""
    telemetry = collect_unified_security_telemetry(device_id)
    if telemetry.get("status") != "OK":
        return telemetry

    resolved_dev_id = telemetry["device_id"]
    p_findings = detect_process_threats(telemetry["processes"], telemetry["connections"])
    n_findings = detect_network_and_firewall_threats(telemetry["connections"], telemetry["listening_ports"], telemetry["firewall"])
    f_findings = detect_file_and_auth_threats(telemetry["file_scans"], telemetry["auth_events"])
    s_findings = detect_system_threats(telemetry["system_events"], telemetry["device_alerts"])
    all_findings = p_findings + n_findings + f_findings + s_findings

    # Anti-weak-heuristic rule: do not escalate a lone weak heuristic into a high/malicious verdict
    only_single_weak = len(all_findings) == 1 and bool(all_findings[0].get("is_weak_heuristic"))

    avg_conf = round(sum(f.get("confidence", 0.7) for f in all_findings) / max(1, len(all_findings)), 2) if all_findings else 0.90
    avg_rel = round(sum(f.get("reliability", 0.7) for f in all_findings) / max(1, len(all_findings)), 2) if all_findings else 0.90
    raw_host_score = min(100, sum(f.get("weight", 10) for f in all_findings)) if all_findings else 5
    if only_single_weak:
        raw_host_score = min(raw_host_score, 14)

    posture_sev = map_score_to_severity(raw_host_score)

    score_reasons = {
        "evidence_reliability": avg_rel,
        "threat_intelligence_matches": sum(1 for f in all_findings if "HASH" in f["detector"] or "MALICIOUS_IP" in f["detector"] or "YARA" in f["detector"] or "CLAMAV" in f["detector"]),
        "asset_importance": "HIGH (Primary Enrolled Endpoint)",
        "event_frequency": len(all_findings),
        "correlated_indicators": len({f.get("pid") or f.get("remote_ip") or f.get("domain") for f in all_findings}),
        "detection_confidence": avg_conf,
        "is_ai_risk_estimate": True,
        "verification_disclaimer": "AI-assisted analytical risk estimate for human review; not a standalone verified fact."
    }

    factor_weights = [
        {
            "factor": f["detector"],
            "domain": f.get("domain", "system"),
            "score": f["weight"],
            "confidence": f.get("confidence", 0.75),
            "description": f["summary"],
            "classification": f["classification"]
        }
        for f in all_findings[:12]
    ]

    xai_summary = generate_security_explanation(
        action="DEFENSE_POSTURE_SCAN",
        target=f"device:{resolved_dev_id}",
        decision="ASK_HUMAN" if raw_host_score >= 55 else "ALLOW",
        risk_score=raw_host_score,
        reasons=[f["summary"] for f in all_findings[:4]] or ["No suspicious host or network indicators observed"],
        inspection_signals={"is_injection": False},
        dlp_findings={"has_sensitive_data": False},
        agent_info={"trust_score": 85}
    )

    correlations: List[Dict[str, Any]] = []
    if all_findings and not only_single_weak:
        buckets: Dict[str, List[Dict[str, Any]]] = {}
        for f in all_findings:
            key = f"pid:{f['pid']}" if f.get("pid") else (f"ip:{f['remote_ip']}" if f.get("remote_ip") else (f"file:{f['file_path']}" if f.get("file_path") else f"cat:{f['detector']}"))
            buckets.setdefault(key, []).append(f)

        now = now_iso()
        with connect() as db:
            for b_key, items in buckets.items():
                # Suppress isolated lone weak heuristic inside bucket as well
                if len(items) == 1 and items[0].get("is_weak_heuristic"):
                    continue
                detectors = sorted(list({i["detector"] for i in items}))
                corr_score = min(100, sum(i["weight"] for i in items))
                corr_sev = map_score_to_severity(corr_score)
                confidence = min(0.98, round(sum(i.get("confidence", 0.7) for i in items) / len(items) + 0.08 * (len(items) - 1), 2))
                title = f"[{resolved_dev_id}] Multi-Signal Threat ({' + '.join(detectors[:3])})" if len(items) > 1 else items[0]["summary"][:120]
                corr_hash = hashlib.sha256(f"{resolved_dev_id}:{b_key}:{'|'.join(detectors)}".encode("utf-8")).hexdigest()[:24]
                ev_refs = [{"timestamp": i.get("timestamp", now), "source": i["detector"], "evidence": i["evidence"]} for i in items]

                existing = db.execute("SELECT correlation_id, incident_id FROM defense_correlations WHERE corr_hash = ?", (corr_hash,)).fetchone()
                if existing:
                    corr_id = existing["correlation_id"]
                    inc_id = existing["incident_id"]
                    db.execute(
                        """UPDATE defense_correlations
                           SET severity = ?, risk_score = ?, confidence = ?, factors_json = ?, evidence_chain_json = ?, updated_at = ?
                           WHERE correlation_id = ?""",
                        (corr_sev, corr_score, confidence, json.dumps(items), json.dumps(ev_refs), now, corr_id)
                    )
                else:
                    corr_id = f"corr-{secrets.token_hex(6)}"
                    inc_num = f"INC-DEF-{secrets.token_hex(3).upper()}"
                    cur_inc = db.execute(
                        """INSERT INTO incidents (
                               incident_number, title, severity, status, agent_id, summary,
                               root_cause, attack_vector, evidence_json, response_playbook,
                               grouped_alert_ids_json, analyst_notes_json, remediation_progress_json,
                               created_at, updated_at
                           ) VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?)""",
                        (
                            inc_num, title, corr_sev, "agent-windows-laptop",
                            f"Correlated {len(items)} signal(s) on {resolved_dev_id} (Estimated Risk {corr_score}/100, Confidence {confidence}).",
                            detectors[0], " + ".join(detectors),
                            json.dumps({"correlation_id": corr_id, "device_id": resolved_dev_id, "evidence_references": ev_refs}),
                            "Requires Human Operator Review before Staging Containment",
                            json.dumps([corr_id]),
                            json.dumps({"stage": "TRIAGE", "percent": 15, "steps": ["Telemetry collected", "Correlated signals grouped"]}),
                            now, now
                        )
                    )
                    inc_id = cur_inc.lastrowid
                    db.execute(
                        """INSERT INTO defense_correlations (
                               correlation_id, corr_hash, device_id, incident_id, title, severity,
                               risk_score, confidence, factors_json, evidence_chain_json, status, created_at, updated_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)""",
                        (corr_id, corr_hash, resolved_dev_id, inc_id, title, corr_sev, corr_score, confidence, json.dumps(items), json.dumps(ev_refs), now, now)
                    )

                correlations.append({
                    "correlation_id": corr_id,
                    "incident_id": inc_id,
                    "title": title,
                    "severity": corr_sev,
                    "risk_score": corr_score,
                    "confidence": confidence,
                    "signals_count": len(items),
                    "evidence_references": ev_refs,
                    "factors": items
                })

    snapshot_id = f"snap-{secrets.token_hex(6)}"
    summary_payload = {
        "process_count": len(telemetry["processes"]),
        "connection_count": len(telemetry["connections"]),
        "listening_port_count": len(telemetry["listening_ports"]),
        "firewall_enabled": bool(telemetry["firewall"].get("is_enabled")) if telemetry["firewall"] else True,
        "findings_count": len(all_findings),
        "correlations_count": len(correlations),
        "weak_heuristic_suppressed": only_single_weak,
        "xai_factors": factor_weights
    }
    with connect() as db:
        db.execute(
            """INSERT INTO defense_telemetry_snapshots (snapshot_id, device_id, user_id, risk_score, posture_level, summary_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (snapshot_id, resolved_dev_id, user_id, raw_host_score, posture_sev, json.dumps(summary_payload), now_iso())
        )
        record_audit_entry(db, user_id, "DEFENSE_CENTER_SCAN", f"device:{resolved_dev_id}", {"risk_score": raw_host_score, "severity": posture_sev, "correlations": len(correlations)})

    return {
        "status": "COMPLETED",
        "snapshot_id": snapshot_id,
        "device_id": resolved_dev_id,
        "risk_score": raw_host_score,
        "severity": posture_sev,
        "posture_level": posture_sev,
        "is_ai_risk_estimate": True,
        "score_reasons": score_reasons,
        "xai_explanation": xai_summary,
        "risk_factors": factor_weights,
        "telemetry_summary": summary_payload,
        "findings_by_domain": {
            "process": p_findings,
            "network": [n for n in n_findings if n.get("domain") == "network"],
            "file": [f for f in f_findings if f.get("domain") == "file"],
            "system": [f for f in f_findings if f.get("domain") == "system"] + [n for n in n_findings if n.get("domain") == "system"] + s_findings
        },
        "findings": all_findings,
        "correlations": correlations
    }


def list_defense_correlations(device_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    with connect() as db:
        sql = "SELECT * FROM defense_correlations"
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
            d["factors"] = json.loads(d.pop("factors_json", "[]"))
            d["evidence_chain"] = json.loads(d.pop("evidence_chain_json", "[]"))
            out.append(d)
        return out


def get_defense_correlation(correlation_id: str) -> Optional[Dict[str, Any]]:
    with connect() as db:
        r = db.execute("SELECT * FROM defense_correlations WHERE correlation_id = ?", (correlation_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["factors"] = json.loads(d.pop("factors_json", "[]"))
        d["evidence_chain"] = json.loads(d.pop("evidence_chain_json", "[]"))
        return d
