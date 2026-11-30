# backend/app/engines/traffic_anomaly_engine.py
"""Traffic Anomaly & DNS Intelligence Engine for AgentShield Stage 18.
Detects beaconing regularity, connection rate bursts, unexpected protocol/port usage,
and Domain Generation Algorithm (DGA) entropy anomalies using metadata-only analysis.
Strictly respects privacy: zero packet payload inspection.
"""

import math
import re
import secrets
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from ..db.database import connect, now_iso
from ..services.threat_intel_service import lookup_indicator_reputation
from ..engines.geolocation import get_ip_geolocation, is_private_or_local_ip

logger = logging.getLogger("agentshield.traffic_anomaly")

SUSPICIOUS_TLDS = {
    "biz", "top", "xyz", "cc", "tk", "pw", "work", "click", "rest", "surf"
}

ADMIN_LATERAL_PORTS = {
    445: ("SMB / Admin Share Pivot", "T1021.002"),
    3389: ("Remote Desktop Pivot", "T1021.001"),
    22: ("SSH Administrative Pivot", "T1021.004"),
    5985: ("WinRM HTTP Remote Management", "T1021.006"),
    5986: ("WinRM HTTPS Remote Management", "T1021.006"),
    135: ("RPC / WMI Lateral Execution", "T1047")
}


def compute_shannon_entropy(domain: str) -> float:
    """Computes character Shannon entropy on a domain label.
    Higher entropy (> 3.5) indicates pseudo-random algorithmic generation (DGA).
    """
    clean = domain.strip().lower()
    # Strip TLD and trailing dot
    parts = clean.rstrip(".").split(".")
    label = parts[0] if parts else clean
    if not label:
        return 0.0

    length = len(label)
    counts = Counter(label)
    entropy = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
    return round(entropy, 2)


def detect_dga_domain(domain: str) -> Dict[str, Any]:
    """Evaluates whether a domain name displays algorithmic generation characteristics.
    Factors: Shannon entropy, label length, vowel-consonant distribution, digit density, and TLD reputation.
    """
    clean = domain.strip().lower().rstrip(".")
    parts = clean.split(".")
    label = parts[0] if parts else clean
    tld = parts[-1] if len(parts) > 1 else ""

    entropy = compute_shannon_entropy(domain)
    label_len = len(label)
    digits_count = sum(1 for c in label if c.isdigit())
    vowels_count = sum(1 for c in label if c in "aeiou")
    consonants_count = sum(1 for c in label if c.isalpha() and c not in "aeiou")

    is_dga = False
    threat_category = "BENIGN_DOMAIN"
    confidence = 0.50
    reasons = []

    # Rule 1: High entropy randomized label
    if entropy >= 3.8 and label_len >= 8:
        is_dga = True
        threat_category = "DGA_DOMAIN"
        confidence = 0.88
        reasons.append(f"High Shannon entropy ({entropy} >= 3.8)")

    # Rule 2: Low vowel ratio with mixed digits
    if label_len >= 10 and digits_count >= 3 and (vowels_count / max(1, consonants_count)) < 0.2:
        is_dga = True
        threat_category = "DGA_DOMAIN"
        confidence = max(confidence, 0.85)
        reasons.append("Abnormally low vowel-to-consonant ratio with mixed digits")

    # Rule 3: Suspicious TLD with elevated entropy
    if tld in SUSPICIOUS_TLDS and entropy >= 3.2:
        is_dga = True
        threat_category = "SUSPICIOUS_TLD_DGA"
        confidence = max(confidence, 0.80)
        reasons.append(f"Suspicious top-level domain '.{tld}' with elevated entropy")

    # Rule 4: Known threat intel match
    rep = lookup_indicator_reputation(clean)
    if rep.get("is_malicious"):
        is_dga = True
        threat_category = rep.get("threat_category", "C2_DOMAIN")
        confidence = max(confidence, float(rep.get("confidence", 0.90)))
        reasons.append(f"Matched threat intelligence registry: {rep.get('details')}")

    explanation = "; ".join(reasons) if reasons else "Domain morphology matches benign naming conventions."

    return {
        "domain": clean,
        "is_dga": is_dga,
        "entropy": entropy,
        "confidence": confidence,
        "threat_category": threat_category,
        "reasons": reasons,
        "explanation": explanation
    }


def record_dns_query(
    device_id: str,
    query_domain: str,
    query_type: str = "A",
    resolved_ips: Optional[List[str]] = None
) -> Dict[str, Any]:
    """Records and analyzes an observed DNS resolution request."""
    clean_domain = query_domain.strip().lower()
    analysis = detect_dga_domain(clean_domain)
    now = now_iso()
    query_id = f"dns-{secrets.token_hex(6)}"
    ips_json = json.dumps(resolved_ips or [])

    with connect() as db:
        db.execute(
            """INSERT INTO network_dns_queries (
                   query_id, device_id, query_domain, query_type, resolved_ips_json,
                   entropy_score, is_dga, is_suspicious, threat_category, observed_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                query_id, device_id, clean_domain, query_type.upper(), ips_json,
                analysis["entropy"], 1 if analysis["is_dga"] else 0,
                1 if analysis["is_dga"] else 0, analysis["threat_category"], now
            )
        )

    return {
        "query_id": query_id,
        "device_id": device_id,
        "query_domain": clean_domain,
        "query_type": query_type.upper(),
        "resolved_ips": resolved_ips or [],
        "entropy_score": analysis["entropy"],
        "is_dga": analysis["is_dga"],
        "threat_category": analysis["threat_category"],
        "explanation": analysis["explanation"],
        "observed_at": now
    }


def detect_beaconing(flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Analyzes repeated outbound connection flows to detect low-jitter C2 beaconing heartbeats."""
    grouped = defaultdict(list)
    for f in flows:
        if f.get("direction") == "OUTBOUND" and f.get("dst_ip"):
            key = (f.get("device_id"), f.get("src_ip"), f.get("dst_ip"), f.get("dst_port"))
            grouped[key].append(f)

    beaconing_findings = []
    for (dev_id, src_ip, dst_ip, dst_port), items in grouped.items():
        if len(items) < 4:
            continue

        timestamps = []
        for it in items:
            t_str = it.get("last_seen") or it.get("first_seen")
            if t_str:
                try:
                    timestamps.append(datetime.fromisoformat(t_str).timestamp())
                except Exception:
                    pass

        if len(timestamps) < 4:
            continue

        timestamps.sort()
        intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
        mean_int = sum(intervals) / len(intervals)
        if mean_int <= 0:
            continue

        # Standard deviation of intervals
        variance = sum((x - mean_int) ** 2 for x in intervals) / len(intervals)
        std_dev = math.sqrt(variance)
        jitter_pct = (std_dev / mean_int) * 100.0

        # Beaconing signal: Low jitter (< 18%) across >= 4 repeated connection attempts
        if jitter_pct <= 18.0:
            rep = lookup_indicator_reputation(dst_ip)
            beaconing_findings.append({
                "anomaly_type": "BEACONING",
                "device_id": dev_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "sample_count": len(items),
                "mean_interval_seconds": round(mean_int, 2),
                "jitter_percent": round(jitter_pct, 2),
                "anomaly_score": 85 if rep.get("is_malicious") else 72,
                "confidence": 0.88,
                "reputation": rep.get("reputation", "UNKNOWN"),
                "threat_category": rep.get("threat_category", "UNKNOWN"),
                "explanation": (
                    f"Periodic network callback observed from {src_ip} to {dst_ip}:{dst_port} "
                    f"every ~{mean_int:.1f}s with low jitter ({jitter_pct:.1f}%). Characteristic of automated C2 beaconing."
                )
            })

    return beaconing_findings


def detect_connection_bursts(flows: List[Dict[str, Any]], burst_threshold: int = 15) -> List[Dict[str, Any]]:
    """Flags sudden spikes in outbound connection attempts exceeding normal operating baseline."""
    grouped = defaultdict(list)
    for f in flows:
        if f.get("direction") == "OUTBOUND":
            key = (f.get("device_id"), f.get("process_name") or "unknown")
            grouped[key].append(f)

    burst_findings = []
    for (dev_id, proc_name), items in grouped.items():
        if len(items) >= burst_threshold:
            unique_dests = len({f.get("dst_ip") for f in items})
            burst_findings.append({
                "anomaly_type": "CONNECTION_BURST",
                "device_id": dev_id,
                "process_name": proc_name,
                "connection_count": len(items),
                "unique_destinations": unique_dests,
                "anomaly_score": 65 if unique_dests > 10 else 45,
                "confidence": 0.78,
                "explanation": f"Process '{proc_name}' generated a burst of {len(items)} connections across {unique_dests} unique endpoints."
            })

    return burst_findings


def ingest_network_flow(
    device_id: str,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    protocol: str = "tcp",
    process_name: Optional[str] = None,
    pid: Optional[int] = None,
    bytes_sent: int = 0,
    bytes_recv: int = 0,
    duration_seconds: float = 0.0
) -> Dict[str, Any]:
    """Ingests, enriches, and persists a consent-authorized network flow record.
    Enriches with authentic threat reputation, geographic coordinates (public only),
    and anomalous indicator scores.
    """
    clean_src = src_ip.strip()
    clean_dst = dst_ip.strip()
    now = now_iso()
    flow_id = f"flow-{secrets.token_hex(6)}"

    src_is_pvt = is_private_or_local_ip(clean_src)
    dst_is_pvt = is_private_or_local_ip(clean_dst)

    if src_is_pvt and dst_is_pvt:
        direction = "INTERNAL"
    elif src_is_pvt and not dst_is_pvt:
        direction = "OUTBOUND"
    else:
        direction = "INBOUND"

    # Threat reputation lookup on destination
    rep = lookup_indicator_reputation(clean_dst)
    rep_score = rep.get("threat_score", 0)

    # Geolocation resolution for public destination
    geo = get_ip_geolocation(clean_dst)

    # Anomaly evaluation
    is_anom = 0
    anom_type = ""
    anom_score = 0

    if rep.get("is_malicious"):
        is_anom = 1
        anom_type = f"MALICIOUS_DESTINATION_{rep.get('threat_category')}"
        anom_score = max(75, rep_score)
    elif dst_port in (4444, 1337, 6667, 8888, 31337):
        is_anom = 1
        anom_type = "HIGH_RISK_PORT"
        anom_score = 65
    elif direction == "INTERNAL" and dst_port in ADMIN_LATERAL_PORTS:
        is_anom = 1
        anom_type = "INTERNAL_LATERAL_PORT"
        anom_score = 55

    with connect() as db:
        db.execute(
            """INSERT INTO network_traffic_flows (
                   flow_id, device_id, src_ip, src_port, dst_ip, dst_port, protocol,
                   direction, process_name, pid, bytes_sent, bytes_recv, packets_count,
                   duration_seconds, is_anomalous, anomaly_type, anomaly_score,
                   reputation_score, geolocation_json, first_seen, last_seen
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                flow_id, device_id, clean_src, src_port, clean_dst, dst_port, protocol.lower(),
                direction, process_name, pid, bytes_sent, bytes_recv, duration_seconds,
                is_anom, anom_type, anom_score, rep_score, json.dumps(geo), now, now
            )
        )

    return {
        "flow_id": flow_id,
        "device_id": device_id,
        "src_ip": clean_src,
        "src_port": src_port,
        "dst_ip": clean_dst,
        "dst_port": dst_port,
        "protocol": protocol.lower(),
        "direction": direction,
        "process_name": process_name,
        "pid": pid,
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "is_anomalous": bool(is_anom),
        "anomaly_type": anom_type,
        "anomaly_score": anom_score,
        "reputation_score": rep_score,
        "threat_category": rep.get("threat_category", "UNKNOWN"),
        "geolocation": geo,
        "observed_at": now
    }
