# backend/app/engines/network_attack_path_engine.py
"""Network Attack Path & Lateral Movement Correlation Engine for AgentShield Stage 18.
Traces multi-hop pivot trajectories between internal enclaves and external C2 egress points.
Maps network attack paths to MITRE ATT&CK techniques and correlates with Stage 16/17 incidents.
"""

import json
import secrets
import logging
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso
from ..core.audit import record_audit_entry
from .traffic_anomaly_engine import ADMIN_LATERAL_PORTS
from ..services.threat_intel_service import lookup_indicator_reputation

logger = logging.getLogger("agentshield.network_attack_path")


def detect_lateral_movement_hops(flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Identifies internal-to-internal pivot connections over administrative ports."""
    lateral_hops = []
    for f in flows:
        if f.get("direction") == "INTERNAL":
            dst_port = int(f.get("dst_port") or 0)
            if dst_port in ADMIN_LATERAL_PORTS:
                desc, mitre_tech = ADMIN_LATERAL_PORTS[dst_port]
                lateral_hops.append({
                    "src_ip": f.get("src_ip"),
                    "dst_ip": f.get("dst_ip"),
                    "dst_port": dst_port,
                    "protocol": f.get("protocol", "tcp"),
                    "process_name": f.get("process_name"),
                    "pid": f.get("pid"),
                    "technique_id": mitre_tech,
                    "description": desc,
                    "timestamp": f.get("last_seen") or f.get("first_seen")
                })
    return lateral_hops


def trace_network_attack_paths(device_id: Optional[str] = None, user_id: str = "secops-operator") -> List[Dict[str, Any]]:
    """Correlates lateral movement hops and external malicious egress flows into end-to-end attack paths.
    Persists reconstructed paths in `network_attack_paths` and links to incidents.
    """
    with connect() as db:
        sql = "SELECT * FROM network_traffic_flows"
        params = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT 200"

        rows = db.execute(sql, tuple(params)).fetchall()
        flows = [dict(r) for r in rows]

    if not flows:
        return []

    lateral_hops = detect_lateral_movement_hops(flows)
    outbound_malicious = [
        f for f in flows
        if f.get("direction") == "OUTBOUND" and (f.get("is_anomalous") or int(f.get("reputation_score") or 0) >= 60)
    ]

    correlated_paths: List[Dict[str, Any]] = []
    now = now_iso()

    # Scenario 1: Multi-hop lateral pivot leading to external egress
    for lat in lateral_hops:
        pivot_target = lat["dst_ip"]
        matching_egress = [
            eg for eg in outbound_malicious
            if eg.get("src_ip") == pivot_target or eg.get("device_id") == lat.get("device_id")
        ]

        hops = [{
            "hop": 1,
            "stage": "Lateral Movement",
            "src": lat["src_ip"],
            "dst": lat["dst_ip"],
            "port": lat["dst_port"],
            "technique": lat["technique_id"],
            "detail": lat["description"],
            "process": lat.get("process_name")
        }]

        if matching_egress:
            eg = matching_egress[0]
            rep = lookup_indicator_reputation(eg["dst_ip"])
            hops.append({
                "hop": 2,
                "stage": "Command and Control / Egress",
                "src": eg["src_ip"],
                "dst": eg["dst_ip"],
                "port": eg["dst_port"],
                "technique": "T1071.001",
                "detail": f"Outbound connection to {rep.get('threat_category', 'C2')} ({eg['dst_ip']})",
                "process": eg.get("process_name")
            })
            sev = "CRITICAL"
            mitre_tactics = ["Lateral Movement", "Command and Control", "Exfiltration"]
            summary = f"Multi-hop attack path: {lat['src_ip']} pivoted to {lat['dst_ip']} via {lat['description']}, followed by external egress to {eg['dst_ip']}."
            target_out = eg["dst_ip"]
        else:
            sev = "HIGH"
            mitre_tactics = ["Lateral Movement"]
            summary = f"Internal administrative pivot from {lat['src_ip']} to {lat['dst_ip']} via {lat['description']}."
            target_out = lat["dst_ip"]

        path_id = f"path-{secrets.token_hex(6)}"

        # Link to an existing open incident or record new
        with connect() as db:
            inc_row = db.execute("SELECT id FROM incidents WHERE status = 'OPEN' ORDER BY id DESC LIMIT 1").fetchone()
            inc_id = inc_row["id"] if inc_row else None

            db.execute(
                """INSERT INTO network_attack_paths (
                       path_id, device_id, incident_id, entry_point_ip, target_ip,
                       hops_json, threat_level, mitre_tactics_json, summary, status,
                       created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)""",
                (
                    path_id, device_id or "network-gateway", inc_id, lat["src_ip"], target_out,
                    json.dumps(hops), sev, json.dumps(mitre_tactics), summary, now, now
                )
            )
            record_audit_entry(
                db,
                actor=user_id,
                action="NETWORK_ATTACK_PATH_CORRELATED",
                resource=f"path:{path_id}",
                details={"hops": len(hops), "severity": sev, "target": target_out}
            )

        correlated_paths.append({
            "path_id": path_id,
            "device_id": device_id or "network-gateway",
            "incident_id": inc_id,
            "entry_point_ip": lat["src_ip"],
            "target_ip": target_out,
            "hops": hops,
            "threat_level": sev,
            "mitre_tactics": mitre_tactics,
            "summary": summary,
            "status": "ACTIVE",
            "created_at": now
        })

    # Scenario 2: Direct High-Risk C2 Outbound without internal pivot
    if not correlated_paths and outbound_malicious:
        for eg in outbound_malicious[:3]:
            rep = lookup_indicator_reputation(eg["dst_ip"])
            path_id = f"path-{secrets.token_hex(6)}"
            hops = [{
                "hop": 1,
                "stage": "Command and Control",
                "src": eg["src_ip"],
                "dst": eg["dst_ip"],
                "port": eg["dst_port"],
                "technique": "T1071.001",
                "detail": f"Direct outbound callback to verified {rep.get('threat_category', 'C2')}",
                "process": eg.get("process_name")
            }]
            summary = f"Direct egress attack path from {eg['src_ip']} to verified {rep.get('threat_category', 'C2')} ({eg['dst_ip']}:{eg['dst_port']})."
            with connect() as db:
                db.execute(
                    """INSERT INTO network_attack_paths (
                           path_id, device_id, incident_id, entry_point_ip, target_ip,
                           hops_json, threat_level, mitre_tactics_json, summary, status,
                           created_at, updated_at
                       ) VALUES (?, ?, NULL, ?, ?, ?, 'HIGH', '["Command and Control"]', ?, 'ACTIVE', ?, ?)""",
                    (path_id, eg["device_id"], eg["src_ip"], eg["dst_ip"], json.dumps(hops), summary, now, now)
                )
            correlated_paths.append({
                "path_id": path_id,
                "device_id": eg["device_id"],
                "incident_id": None,
                "entry_point_ip": eg["src_ip"],
                "target_ip": eg["dst_ip"],
                "hops": hops,
                "threat_level": "HIGH",
                "mitre_tactics": ["Command and Control"],
                "summary": summary,
                "status": "ACTIVE",
                "created_at": now
            })

    return correlated_paths


def get_network_attack_path(path_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves specific attack path record with deserialized hop sequence."""
    with connect() as db:
        row = db.execute("SELECT * FROM network_attack_paths WHERE path_id = ?", (path_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["hops"] = json.loads(d.pop("hops_json", "[]"))
        d["mitre_tactics"] = json.loads(d.pop("mitre_tactics_json", "[]"))
        return d


def list_network_attack_paths(device_id: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
    """Lists recent network attack paths with optional device filter."""
    with connect() as db:
        sql = "SELECT * FROM network_attack_paths"
        params = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = db.execute(sql, tuple(params)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["hops"] = json.loads(d.pop("hops_json", "[]"))
            d["mitre_tactics"] = json.loads(d.pop("mitre_tactics_json", "[]"))
            out.append(d)
        return out
