"""
AgentShield Cross-Device Threat Correlation Engine
Identifies fleet-wide coordinated attack campaigns across multiple enrolled endpoints:
- Shared suspicious malware file hashes
- Coordinated C2 beaconing to identical external IPs
- Multi-device lateral movement pivot chains
"""

import json
import secrets
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional

from ..db.database import connect, now_iso


def correlate_cross_device_threats(limit: int = 200) -> List[Dict[str, Any]]:
    """
    Scan endpoint observations across all enrolled devices to detect fleet-level threat campaigns.
    Populates and updates `cross_device_threat_correlations`.
    """
    now = now_iso()
    new_correlations: List[Dict[str, Any]] = []

    with connect() as db:
        # 1. Detect Shared Suspicious File Hashes across multiple devices
        hash_rows = db.execute(
            """SELECT file_hash, GROUP_CONCAT(DISTINCT device_id) as device_ids,
                      COUNT(DISTINCT device_id) as dev_count,
                      GROUP_CONCAT(DISTINCT name) as process_names
               FROM device_processes
               WHERE is_suspicious = 1 AND file_hash IS NOT NULL AND file_hash != ''
               GROUP BY file_hash
               HAVING dev_count >= 2"""
        ).fetchall()

        for h in hash_rows:
            f_hash = h["file_hash"]
            dev_ids = h["device_ids"].split(",")
            procs = h["process_names"].split(",")
            corr_id = f"corr-hash-{f_hash[:10]}"

            existing = db.execute(
                "SELECT correlation_id FROM cross_device_threat_correlations WHERE correlation_id = ?",
                (corr_id,)
            ).fetchone()

            if not existing:
                evidence = {
                    "file_hash": f_hash,
                    "process_names": procs,
                    "device_count": len(dev_ids),
                    "devices": dev_ids,
                    "detection_type": "SHARED_MALWARE_HASH"
                }
                db.execute(
                    """INSERT INTO cross_device_threat_correlations (
                        correlation_id, campaign_name, threat_type, severity,
                        affected_device_ids_json, indicator_value, evidence_json,
                        confidence_score, status, created_at
                    ) VALUES (?, ?, 'SHARED_MALWARE_HASH', 'CRITICAL', ?, ?, ?, 0.95, 'OPEN', ?)""",
                    (
                        corr_id,
                        f"Fleet Malware Propagation: {procs[0]} ({f_hash[:8]}...)",
                        json.dumps(dev_ids),
                        f_hash,
                        json.dumps(evidence),
                        now
                    )
                )

        # 2. Detect Coordinated C2 Beaconing to identical external destinations
        c2_rows = db.execute(
            """SELECT dst_ip, dst_port, GROUP_CONCAT(DISTINCT device_id) as device_ids,
                      COUNT(DISTINCT device_id) as dev_count
               FROM network_traffic_flows
               WHERE direction = 'OUTBOUND' AND (is_anomalous = 1 OR anomaly_score >= 50)
               GROUP BY dst_ip, dst_port
               HAVING dev_count >= 2"""
        ).fetchall()

        for c in c2_rows:
            dst_ip = c["dst_ip"]
            dst_port = c["dst_port"]
            dev_ids = c["device_ids"].split(",")
            corr_id = f"corr-c2-{dst_ip.replace('.', '_')}-{dst_port}"

            existing = db.execute(
                "SELECT correlation_id FROM cross_device_threat_correlations WHERE correlation_id = ?",
                (corr_id,)
            ).fetchone()

            if not existing:
                evidence = {
                    "destination_ip": dst_ip,
                    "destination_port": dst_port,
                    "device_count": len(dev_ids),
                    "devices": dev_ids,
                    "detection_type": "COORDINATED_C2_BEACON"
                }
                db.execute(
                    """INSERT INTO cross_device_threat_correlations (
                        correlation_id, campaign_name, threat_type, severity,
                        affected_device_ids_json, indicator_value, evidence_json,
                        confidence_score, status, created_at
                    ) VALUES (?, ?, 'COORDINATED_C2_BEACON', 'HIGH', ?, ?, ?, 0.90, 'OPEN', ?)""",
                    (
                        corr_id,
                        f"Coordinated Fleet C2 Beaconing: {dst_ip}:{dst_port}",
                        json.dumps(dev_ids),
                        dst_ip,
                        json.dumps(evidence),
                        now
                    )
                )

        # 3. Detect Multi-Device Lateral Movement Pivot Chains
        lateral_paths = db.execute(
            """SELECT path_id, device_id, entry_point_ip, target_ip, hops_json, threat_level
               FROM network_attack_paths
               WHERE status = 'ACTIVE'"""
        ).fetchall()

        for p in lateral_paths:
            hops = json.loads(p["hops_json"] or "[]")
            if len(hops) >= 2:
                corr_id = f"corr-pivot-{p['path_id']}"
                existing = db.execute(
                    "SELECT correlation_id FROM cross_device_threat_correlations WHERE correlation_id = ?",
                    (corr_id,)
                ).fetchone()

                if not existing:
                    dev_ids = [p["device_id"]]
                    evidence = {
                        "path_id": p["path_id"],
                        "entry_point": p["entry_point_ip"],
                        "target_ip": p["target_ip"],
                        "hop_count": len(hops),
                        "hops": hops,
                        "detection_type": "MULTI_HOP_PIVOT"
                    }
                    db.execute(
                        """INSERT INTO cross_device_threat_correlations (
                            correlation_id, campaign_name, threat_type, severity,
                            affected_device_ids_json, indicator_value, evidence_json,
                            confidence_score, status, created_at
                        ) VALUES (?, ?, 'MULTI_HOP_PIVOT', ?, ?, ?, ?, 0.88, 'OPEN', ?)""",
                        (
                            corr_id,
                            f"Multi-Hop Lateral Movement: {p['entry_point_ip']} -> {p['target_ip']}",
                            p["threat_level"],
                            json.dumps(dev_ids),
                            p["target_ip"],
                            json.dumps(evidence),
                            now
                        )
                    )

    # Return list of all active correlations after committing transaction
    return list_cross_device_correlations(status="OPEN", limit=limit)


def list_cross_device_correlations(status: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    """List cross-device threat correlations prioritized by severity and recency."""
    with connect() as db:
        sql = "SELECT * FROM cross_device_threat_correlations"
        args: List[Any] = []
        if status:
            sql += " WHERE status = ?"
            args.append(status)
        sql += """ ORDER BY 
                   CASE severity
                       WHEN 'CRITICAL' THEN 1
                       WHEN 'HIGH' THEN 2
                       WHEN 'MEDIUM' THEN 3
                       ELSE 4
                   END ASC, id DESC LIMIT ?"""
        args.append(limit)

        rows = db.execute(sql, tuple(args)).fetchall()
        result = []
        for r in rows:
            rd = dict(r)
            rd["affected_device_ids"] = json.loads(rd.get("affected_device_ids_json") or "[]")
            rd["evidence"] = json.loads(rd.get("evidence_json") or "{}")
            result.append(rd)
        return result
