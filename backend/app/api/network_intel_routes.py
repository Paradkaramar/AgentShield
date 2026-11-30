# backend/app/api/network_intel_routes.py
"""Stage 18 Advanced Network Intelligence & Live Threat Map REST API Router.
Provides high-performance endpoints for 3D/2D live threat map telemetry,
traffic flow ingestion, threat reputation, DNS analytics, and approval-gated mitigation staging.
Operator RBAC enforced; autonomous AI agents (role == 'agent') strictly rejected with HTTP 403.
"""

import json
from typing import Dict, Any, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ..db.database import connect, now_iso
from ..core.auth import get_current_user
from ..core.audit import record_audit_entry
from ..services.threat_intel_service import (
    lookup_indicator_reputation,
    list_threat_indicators,
    batch_lookup_reputations
)
from ..engines.traffic_anomaly_engine import (
    ingest_network_flow,
    detect_beaconing,
    detect_connection_bursts,
    record_dns_query
)
from ..engines.network_attack_path_engine import (
    trace_network_attack_paths,
    list_network_attack_paths,
    get_network_attack_path
)
from ..services.defense_response import stage_defensive_mitigation

router = APIRouter(prefix="/api/network-intel", tags=["Stage 18 Advanced Network Intelligence"])


def require_network_operator(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    """Strictly rejects autonomous AI agent tokens from control plane network endpoints."""
    role = str(current_user.get("role", "operator")).lower()
    uname = str(current_user.get("username") or current_user.get("sub") or "")
    if role == "agent" or "agent" in uname.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Zero-Trust Violation: Autonomous AI agents cannot access Network Intelligence control endpoints."
        )
    return current_user


# --- Pydantic Request Models ---
class FlowIngestRequest(BaseModel):
    device_id: str = Field(..., min_length=2)
    src_ip: str = Field(...)
    src_port: int = Field(..., ge=1, le=65535)
    dst_ip: str = Field(...)
    dst_port: int = Field(..., ge=1, le=65535)
    protocol: str = Field("tcp")
    process_name: Optional[str] = None
    pid: Optional[int] = None
    bytes_sent: int = Field(0, ge=0)
    bytes_recv: int = Field(0, ge=0)
    duration_seconds: float = Field(0.0, ge=0.0)


class DNSQueryRecordRequest(BaseModel):
    device_id: str = Field(..., min_length=2)
    query_domain: str = Field(..., min_length=3)
    query_type: str = Field("A")
    resolved_ips: Optional[List[str]] = Field(default_factory=list)


class StageMitigationRequest(BaseModel):
    action_type: str = Field("BLOCK_MALICIOUS_INDICATOR", description="BLOCK_MALICIOUS_INDICATOR or STAGE_FIREWALL_RULE")
    target: str = Field(..., min_length=2, description="Target IP, domain, or port")
    reason: str = Field(..., min_length=5, description="Justification for operator approval queue")
    device_id: Optional[str] = None


# --- Endpoints ---

@router.get("/threat-map")
def get_live_threat_map(
    device_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Returns consolidated 3D/2D live threat map telemetry."""
    with connect() as db:
        sql = "SELECT * FROM network_traffic_flows"
        params: List[Any] = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT 100"
        rows = db.execute(sql, tuple(params)).fetchall()

    nodes: Dict[str, Dict[str, Any]] = {}
    arcs: List[Dict[str, Any]] = []

    for r in rows:
        f = dict(r)
        geo = json.loads(f.get("geolocation_json") or "{}")
        src = f["src_ip"]
        dst = f["dst_ip"]
        score = int(f.get("anomaly_score") or f.get("reputation_score") or 0)

        # Classify node color & severity
        if score >= 80:
            sev = "CRITICAL"
            color = "#ef4444"
        elif score >= 50:
            sev = "HIGH"
            color = "#f97316"
        elif score >= 20:
            sev = "MEDIUM"
            color = "#eab308"
        else:
            sev = "LOW"
            color = "#22c55e"

        if severity and sev != severity.upper():
            continue

        # Add Source Node
        if src not in nodes:
            nodes[src] = {
                "ip": src,
                "is_private": True,
                "label": f"Internal Node ({src})",
                "lat": None,
                "lng": None,
                "threat_score": 0,
                "color": "#3b82f6"
            }

        # Add Destination Node (geolocated if public)
        if dst not in nodes:
            nodes[dst] = {
                "ip": dst,
                "is_private": geo.get("is_private", False),
                "label": f"{geo.get('city', 'Host')} ({dst})",
                "lat": geo.get("latitude"),
                "lng": geo.get("longitude"),
                "threat_score": score,
                "country": geo.get("country", "Unknown"),
                "color": color
            }

        # Add Connection Arc
        arcs.append({
            "flow_id": f["flow_id"],
            "src_ip": src,
            "dst_ip": dst,
            "src_port": f["src_port"],
            "dst_port": f["dst_port"],
            "protocol": f["protocol"],
            "direction": f["direction"],
            "severity": sev,
            "color": color,
            "process_name": f.get("process_name"),
            "is_anomalous": bool(f.get("is_anomalous")),
            "anomaly_type": f.get("anomaly_type")
        })

    # Summary metrics
    active_threats_count = sum(1 for a in arcs if a["severity"] in ("CRITICAL", "HIGH"))

    return {
        "status": "OK",
        "nodes": list(nodes.values()),
        "arcs": arcs,
        "summary": {
            "total_nodes": len(nodes),
            "total_active_flows": len(arcs),
            "active_threats": active_threats_count,
            "anomalous_flows": sum(1 for a in arcs if a["is_anomalous"])
        }
    }


@router.get("/flows")
def get_traffic_flows(
    device_id: Optional[str] = Query(default=None),
    direction: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    is_anomalous: Optional[bool] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Returns paginated live network traffic flows."""
    with connect() as db:
        clauses = []
        params: List[Any] = []
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        if direction:
            clauses.append("direction = ?")
            params.append(direction.upper())
        if protocol:
            clauses.append("protocol = ?")
            params.append(protocol.lower())
        if is_anomalous is not None:
            clauses.append("is_anomalous = ?")
            params.append(1 if is_anomalous else 0)

        sql = "SELECT * FROM network_traffic_flows"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = db.execute(sql, tuple(params)).fetchall()
        flows = []
        for r in rows:
            d = dict(r)
            d["geolocation"] = json.loads(d.pop("geolocation_json", "{}"))
            d["is_anomalous"] = bool(d["is_anomalous"])
            flows.append(d)

    return {"count": len(flows), "flows": flows}


@router.post("/flows/ingest")
def post_flow_ingest(
    payload: FlowIngestRequest,
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Ingests, enriches, and stores a consent-authorized flow record."""
    res = ingest_network_flow(
        device_id=payload.device_id,
        src_ip=payload.src_ip,
        src_port=payload.src_port,
        dst_ip=payload.dst_ip,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        process_name=payload.process_name,
        pid=payload.pid,
        bytes_sent=payload.bytes_sent,
        bytes_recv=payload.bytes_recv,
        duration_seconds=payload.duration_seconds
    )
    return {"status": "INGESTED", "flow": res}


@router.get("/reputation/{indicator}")
def get_reputation(
    indicator: str,
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Retrieves authentic threat intelligence reputation for an IP or domain."""
    return lookup_indicator_reputation(indicator)


@router.get("/anomalies")
def get_network_anomalies(
    device_id: Optional[str] = Query(default=None),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Runs beaconing and traffic burst anomaly detection across recent flows."""
    with connect() as db:
        sql = "SELECT * FROM network_traffic_flows"
        params: List[Any] = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT 200"
        rows = db.execute(sql, tuple(params)).fetchall()
        flows = [dict(r) for r in rows]

    beacons = detect_beaconing(flows)
    bursts = detect_connection_bursts(flows)

    return {
        "status": "OK",
        "beaconing_count": len(beacons),
        "bursts_count": len(bursts),
        "beaconing_anomalies": beacons,
        "burst_anomalies": bursts
    }


@router.get("/dns-analytics")
def get_dns_analytics(
    device_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Returns DNS queries, Shannon entropy outliers, and DGA detections."""
    with connect() as db:
        sql = "SELECT * FROM network_dns_queries"
        params: List[Any] = []
        if device_id:
            sql += " WHERE device_id = ?"
            params.append(device_id)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = db.execute(sql, tuple(params)).fetchall()
        queries = []
        dga_count = 0
        for r in rows:
            d = dict(r)
            d["resolved_ips"] = json.loads(d.pop("resolved_ips_json", "[]"))
            d["is_dga"] = bool(d["is_dga"])
            d["is_suspicious"] = bool(d["is_suspicious"])
            if d["is_dga"]:
                dga_count += 1
            queries.append(d)

    return {
        "count": len(queries),
        "dga_detected_count": dga_count,
        "dns_queries": queries
    }


@router.post("/dns-analytics/record")
def post_dns_record(
    payload: DNSQueryRecordRequest,
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Records an observed DNS query and evaluates algorithmic generation (DGA)."""
    return record_dns_query(
        device_id=payload.device_id,
        query_domain=payload.query_domain,
        query_type=payload.query_type,
        resolved_ips=payload.resolved_ips
    )


@router.get("/attack-paths")
def get_attack_paths(
    device_id: Optional[str] = Query(default=None),
    correlate_now: bool = Query(default=False),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Lists recent lateral movement attack paths or runs active correlation."""
    uname = str(user.get("username") or "operator")
    if correlate_now:
        paths = trace_network_attack_paths(device_id, user_id=uname)
    else:
        paths = list_network_attack_paths(device_id)
    return {"count": len(paths), "attack_paths": paths}


@router.get("/attack-paths/{path_id}")
def get_single_attack_path(
    path_id: str,
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Retrieves specific multi-hop attack path details."""
    p = get_network_attack_path(path_id)
    if not p:
        raise HTTPException(status_code=404, detail="Attack path not found")
    return p


@router.post("/mitigations/stage")
def post_stage_mitigation(
    payload: StageMitigationRequest,
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Stages a defensive network mitigation into the approvals queue. Never executes automatically."""
    res = stage_defensive_mitigation(
        user=user,
        action_type=payload.action_type,
        target=payload.target,
        reason=payload.reason,
        device_id=payload.device_id
    )
    if res.get("status") in ("BLOCKED", "ACCESS_DENIED", "ERROR"):
        raise HTTPException(status_code=403, detail=res.get("message"))
    return res


@router.get("/timeline")
def get_network_timeline(
    device_id: Optional[str] = Query(default=None),
    limit: int = Query(default=40, ge=1, le=100),
    user: Dict[str, Any] = Depends(require_network_operator)
):
    """Retrieves chronological network security event history."""
    events = []
    with connect() as db:
        # 1. Anomalous Flows
        f_rows = db.execute(
            "SELECT * FROM network_traffic_flows WHERE is_anomalous = 1 ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        for r in f_rows:
            f = dict(r)
            events.append({
                "type": "TRAFFIC_ANOMALY",
                "timestamp": f["last_seen"],
                "severity": "HIGH" if f["anomaly_score"] >= 70 else "MEDIUM",
                "entity": f"{f['src_ip']} -> {f['dst_ip']}:{f['dst_port']}",
                "detail": f"{f['anomaly_type']} (Score: {f['anomaly_score']}/100)"
            })

        # 2. DGA Queries
        d_rows = db.execute(
            "SELECT * FROM network_dns_queries WHERE is_dga = 1 ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        for r in d_rows:
            d = dict(r)
            events.append({
                "type": "DNS_DGA_ANOMALY",
                "timestamp": d["observed_at"],
                "severity": "HIGH",
                "entity": d["query_domain"],
                "detail": f"DGA entropy {d['entropy_score']} ({d['threat_category']})"
            })

        # 3. Network Alerts
        a_rows = db.execute(
            "SELECT * FROM network_security_alerts ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        for r in a_rows:
            a = dict(r)
            events.append({
                "type": "NETWORK_ALERT",
                "timestamp": a["created_at"],
                "severity": a["severity"],
                "entity": f"{a['target_ip']}:{a.get('target_port') or '*'}",
                "detail": a["title"]
            })

    events.sort(key=lambda x: x["timestamp"], reverse=True)
    return {"count": len(events), "timeline": events[:limit]}
