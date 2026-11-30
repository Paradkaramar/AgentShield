import React, { useEffect, useState } from "react";
import {
  Activity, AlertTriangle, ArrowRight, CheckCircle2, Clock,
  Filter, GitBranch, Globe, Radio, RefreshCw, Search, ShieldAlert,
  ShieldCheck, Terminal, Wifi, XCircle, Zap
} from "lucide-react";
import {
  getDnsAnalyticsApi,
  getIndicatorReputationApi,
  getLiveThreatMapApi,
  getNetworkAnomaliesApi,
  getNetworkAttackPathsApi,
  getNetworkFlowsApi,
  getNetworkTimelineApi,
  stageNetworkMitigationApi
} from "../api";

type TabId = "threat-map" | "flows" | "dns-analytics" | "attack-paths" | "timeline";

export const LiveThreatMapPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>("threat-map");
  const [threatMap, setThreatMap] = useState<any>(null);
  const [flows, setFlows] = useState<any[]>([]);
  const [dnsData, setDnsData] = useState<any>(null);
  const [attackPaths, setAttackPaths] = useState<any[]>([]);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [selectedNode, setSelectedNode] = useState<any>(null);

  // Filters
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [directionFilter, setDirectionFilter] = useState<string>("");
  const [protocolFilter, setProtocolFilter] = useState<string>("");
  const [anomalousOnly, setAnomalousOnly] = useState<boolean>(false);

  // Mitigation modal
  const [targetIndicator, setTargetIndicator] = useState("");
  const [mitigationReason, setMitigationReason] = useState("Malicious network indicator triage");

  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [tm, fl, dns, paths, tl] = await Promise.all([
        getLiveThreatMapApi(undefined, severityFilter || undefined),
        getNetworkFlowsApi({
          direction: directionFilter || undefined,
          protocol: protocolFilter || undefined,
          isAnomalous: anomalousOnly ? true : undefined,
          limit: 60
        }),
        getDnsAnalyticsApi(undefined, 50).catch(() => null),
        getNetworkAttackPathsApi(undefined, false).catch(() => ({ attack_paths: [] })),
        getNetworkTimelineApi(undefined, 40).catch(() => ({ timeline: [] }))
      ]);

      setThreatMap(tm);
      setFlows(fl?.flows || []);
      setDnsData(dns);
      setAttackPaths(paths?.attack_paths || []);
      setTimeline(tl?.timeline || []);
    } catch (err: any) {
      setError(err?.message || "Failed to load network intelligence telemetry");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    const interval = window.setInterval(loadData, 8000);
    return () => window.clearInterval(interval);
  }, [severityFilter, directionFilter, protocolFilter, anomalousOnly]);

  const handleCorrelateAttackPaths = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getNetworkAttackPathsApi(undefined, true);
      setAttackPaths(res.attack_paths || []);
      setNotice(`Reconstructed ${res.attack_paths?.length || 0} lateral movement & C2 attack paths.`);
    } catch (err: any) {
      setError(err?.message || "Attack path correlation failed");
    } finally {
      setLoading(false);
    }
  };

  const handleInspectReputation = async (ip: string) => {
    try {
      const rep = await getIndicatorReputationApi(ip);
      setSelectedNode(rep);
      setNotice(`Reputation for ${ip}: ${rep.reputation} (Score: ${rep.threat_score}/100, Category: ${rep.threat_category}).`);
    } catch (err: any) {
      setError(err?.message || "Reputation query failed");
    }
  };

  const handleStageMitigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetIndicator.trim()) return;
    try {
      const res = await stageNetworkMitigationApi({
        action_type: "BLOCK_MALICIOUS_INDICATOR",
        target: targetIndicator.trim(),
        reason: mitigationReason.trim()
      });
      setNotice(`Mitigation Ticket #${res.approval_id} staged for ${targetIndicator}. Requires operator approval.`);
      setTargetIndicator("");
      loadData();
    } catch (err: any) {
      setError(err?.message || "Mitigation staging failed");
    }
  };

  const nodes: any[] = threatMap?.nodes || [];
  const arcs: any[] = threatMap?.arcs || [];
  const summary = threatMap?.summary || {};

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      {/* Top Banner */}
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
            <Globe size={22} /> Stage 18 — Advanced Network Intelligence & Live Threat Map
          </h2>
          <p style={{ margin: "6px 0 0", opacity: 0.8, fontSize: "0.9rem" }}>
            Real-time connection monitoring, authentic threat reputation, DNS DGA analytics, lateral movement path tracing, and approval-gated containment.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button className="btn primary" onClick={handleCorrelateAttackPaths} disabled={loading}>
            <GitBranch size={15} /> Trace Attack Paths
          </button>
          <button className="btn" onClick={() => loadData()} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))", gap: "12px" }}>
        <div className="card" style={{ padding: "14px" }}>
          <span style={{ fontSize: "0.85rem", opacity: 0.75 }}>Total Network Nodes</span>
          <h3 style={{ margin: "6px 0 0" }}>{summary.total_nodes ?? nodes.length}</h3>
        </div>
        <div className="card" style={{ padding: "14px" }}>
          <span style={{ fontSize: "0.85rem", opacity: 0.75 }}>Active Network Flows</span>
          <h3 style={{ margin: "6px 0 0" }}>{summary.total_active_flows ?? arcs.length}</h3>
        </div>
        <div className="card" style={{ padding: "14px", borderLeft: "4px solid #ef4444" }}>
          <span style={{ fontSize: "0.85rem", opacity: 0.75 }}>Critical & High Threats</span>
          <h3 style={{ margin: "6px 0 0", color: "#ef4444" }}>{summary.active_threats ?? 0}</h3>
        </div>
        <div className="card" style={{ padding: "14px", borderLeft: "4px solid #eab308" }}>
          <span style={{ fontSize: "0.85rem", opacity: 0.75 }}>DGA Anomalies Detected</span>
          <h3 style={{ margin: "6px 0 0", color: "#eab308" }}>{dnsData?.dga_detected_count ?? 0}</h3>
        </div>
      </div>

      {notice && (
        <div className="alert success" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span>{notice}</span>
          <button onClick={() => setNotice(null)}>×</button>
        </div>
      )}
      {error && (
        <div className="alert error" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span>{error}</span>
          <button onClick={() => setError(null)}>×</button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
        {(["threat-map", "flows", "dns-analytics", "attack-paths", "timeline"] as TabId[]).map(t => (
          <button
            key={t}
            className={`btn ${activeTab === t ? "primary" : ""}`}
            onClick={() => setActiveTab(t)}
          >
            {t === "threat-map" && `Live Threat Map (${nodes.length} Nodes)`}
            {t === "flows" && `Traffic Flows (${flows.length})`}
            {t === "dns-analytics" && `DNS & DGA Analytics (${dnsData?.count ?? 0})`}
            {t === "attack-paths" && `Attack Paths (${attackPaths.length})`}
            {t === "timeline" && `Network Timeline (${timeline.length})`}
          </button>
        ))}
      </div>

      {/* TAB 1: Live Threat Map View */}
      {activeTab === "threat-map" && (
        <div style={{ display: "grid", gridTemplateColumns: selectedNode ? "2fr 1fr" : "1fr", gap: "16px" }}>
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
              <h3 style={{ margin: 0 }}>Active Tactical Network Map</h3>
              <div style={{ display: "flex", gap: "8px" }}>
                <select value={severityFilter} onChange={e => setSeverityFilter(e.target.value)} style={{ padding: "6px" }}>
                  <option value="">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
            </div>

            {/* Tactical Grid Visualization */}
            <div style={{ background: "rgba(0,0,0,0.3)", borderRadius: "8px", padding: "16px", minHeight: "360px" }}>
              <div style={{ fontSize: "0.85rem", opacity: 0.8, marginBottom: "12px" }}>
                Visualizing {nodes.length} active nodes and {arcs.length} live traffic arcs:
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))", gap: "10px" }}>
                {nodes.map(n => (
                  <div
                    key={n.ip}
                    onClick={() => handleInspectReputation(n.ip)}
                    style={{
                      border: `1px solid ${n.color || "#444"}`,
                      borderRadius: "6px",
                      padding: "10px",
                      background: "rgba(255,255,255,0.02)",
                      cursor: "pointer"
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong>{n.ip}</strong>
                      <span className="badge" style={{ backgroundColor: `${n.color}22`, color: n.color }}>
                        {n.threat_score ? `Threat ${n.threat_score}` : (n.is_private ? "Internal" : "Clean")}
                      </span>
                    </div>
                    <div style={{ fontSize: "0.82rem", opacity: 0.8, marginTop: "4px" }}>
                      {n.label} {n.country ? `• ${n.country}` : ""}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Node Inspector Drawer */}
          {selectedNode && (
            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <h4 style={{ margin: 0 }}>Entity Intelligence</h4>
                <button className="btn" onClick={() => setSelectedNode(null)}>Close</button>
              </div>
              <div style={{ marginTop: "12px", display: "flex", flexDirection: "column", gap: "8px", fontSize: "0.9rem" }}>
                <div><strong>Indicator:</strong> {selectedNode.indicator}</div>
                <div><strong>Classification:</strong> {selectedNode.is_private ? "Internal LAN Enclave (RFC 1918)" : "Public Internet Endpoint"}</div>
                <div><strong>Reputation:</strong> <span className="badge">{selectedNode.reputation}</span></div>
                <div><strong>Threat Score:</strong> {selectedNode.threat_score}/100</div>
                <div><strong>Category:</strong> {selectedNode.threat_category}</div>
                <div><strong>Source:</strong> {selectedNode.source}</div>
                <p style={{ margin: "8px 0 0", opacity: 0.85 }}>{selectedNode.details}</p>
                <div style={{ marginTop: "12px" }}>
                  <button
                    className="btn primary"
                    onClick={() => {
                      setTargetIndicator(selectedNode.indicator);
                      setActiveTab("flows");
                    }}
                  >
                    Stage Mitigation on Entity
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Traffic Flows */}
      {activeTab === "flows" && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
            <h3 style={{ margin: 0 }}>Consent-Authorized Network Flows</h3>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <select value={directionFilter} onChange={e => setDirectionFilter(e.target.value)} style={{ padding: "6px" }}>
                <option value="">All Directions</option>
                <option value="OUTBOUND">Outbound</option>
                <option value="INBOUND">Inbound</option>
                <option value="INTERNAL">Internal</option>
              </select>
              <select value={protocolFilter} onChange={e => setProtocolFilter(e.target.value)} style={{ padding: "6px" }}>
                <option value="">All Protocols</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
              <label style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "0.85rem", cursor: "pointer" }}>
                <input type="checkbox" checked={anomalousOnly} onChange={e => setAnomalousOnly(e.target.checked)} />
                Anomalies Only
              </label>
            </div>
          </div>

          <div style={{ overflowX: "auto" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.88rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid rgba(255,255,255,0.1)", textAlign: "left" }}>
                  <th style={{ padding: "8px" }}>Process</th>
                  <th style={{ padding: "8px" }}>Source</th>
                  <th style={{ padding: "8px" }}>Destination</th>
                  <th style={{ padding: "8px" }}>Direction</th>
                  <th style={{ padding: "8px" }}>Protocol</th>
                  <th style={{ padding: "8px" }}>Status</th>
                  <th style={{ padding: "8px" }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {flows.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ padding: "16px", textAlign: "center", opacity: 0.7 }}>
                      No network flows match the selected filter.
                    </td>
                  </tr>
                ) : (
                  flows.map(f => (
                    <tr key={f.flow_id} style={{ borderBottom: "1px solid rgba(255,255,255,0.05)" }}>
                      <td style={{ padding: "8px" }}>{f.process_name || "kernel"} {f.pid ? `(${f.pid})` : ""}</td>
                      <td style={{ padding: "8px" }}>{f.src_ip}:{f.src_port}</td>
                      <td style={{ padding: "8px" }}>{f.dst_ip}:{f.dst_port}</td>
                      <td style={{ padding: "8px" }}><span className="badge">{f.direction}</span></td>
                      <td style={{ padding: "8px" }}>{f.protocol?.toUpperCase()}</td>
                      <td style={{ padding: "8px" }}>
                        {f.is_anomalous ? (
                          <span className="badge" style={{ color: "#ef4444" }}>{f.anomaly_type || "ANOMALY"}</span>
                        ) : (
                          <span className="badge">HEALTHY</span>
                        )}
                      </td>
                      <td style={{ padding: "8px" }}>
                        <button className="btn" style={{ padding: "4px 8px", fontSize: "0.78rem" }} onClick={() => handleInspectReputation(f.dst_ip)}>
                          Reputation
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: DNS Analytics */}
      {activeTab === "dns-analytics" && (
        <div className="card">
          <h3>DNS Query Intelligence & DGA Anomaly Detection</h3>
          <p style={{ fontSize: "0.85rem", opacity: 0.8 }}>
            Metadata-only DNS inspection computing Shannon character entropy. Identifies algorithmic generation (DGA) without inspecting user payloads.
          </p>
          <div style={{ overflowX: "auto", marginTop: "12px" }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.88rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid rgba(255,255,255,0.1)", textAlign: "left" }}>
                  <th style={{ padding: "8px" }}>Query Domain</th>
                  <th style={{ padding: "8px" }}>Type</th>
                  <th style={{ padding: "8px" }}>Entropy</th>
                  <th style={{ padding: "8px" }}>DGA Verdict</th>
                  <th style={{ padding: "8px" }}>Category</th>
                  <th style={{ padding: "8px" }}>Observed At</th>
                </tr>
              </thead>
              <tbody>
                {(dnsData?.dns_queries || []).length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ padding: "16px", textAlign: "center", opacity: 0.7 }}>
                      No DNS queries logged yet.
                    </td>
                  </tr>
                ) : (
                  (dnsData?.dns_queries || []).map((q: any) => (
                    <tr key={q.query_id} style={{ borderBottom: "1px solid rgba(255,255,255,0.05)" }}>
                      <td style={{ padding: "8px" }}><code>{q.query_domain}</code></td>
                      <td style={{ padding: "8px" }}>{q.query_type}</td>
                      <td style={{ padding: "8px" }}>{q.entropy_score}</td>
                      <td style={{ padding: "8px" }}>
                        {q.is_dga ? <span className="badge" style={{ color: "#ef4444" }}>DGA ALGORITHM</span> : <span className="badge">BENIGN</span>}
                      </td>
                      <td style={{ padding: "8px" }}>{q.threat_category}</td>
                      <td style={{ padding: "8px" }}>{q.observed_at}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: Attack Paths */}
      {activeTab === "attack-paths" && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px", flexWrap: "wrap", gap: "8px" }}>
            <div>
              <h3 style={{ margin: 0 }}>Correlated Network Attack Paths & Lateral Pivots</h3>
              <p style={{ margin: "4px 0 0", fontSize: "0.85rem", opacity: 0.8 }}>
                Reconstructed internal administrative pivots (SMB, RDP, WinRM) and egress trajectories mapped to MITRE ATT&CK.
              </p>
            </div>
            <button className="btn primary" onClick={handleCorrelateAttackPaths} disabled={loading}>
              <GitBranch size={15} /> Re-Correlate Now
            </button>
          </div>

          {attackPaths.length === 0 ? (
            <p style={{ opacity: 0.75, padding: "16px 0" }}>No multi-hop lateral movement attack paths detected.</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              {attackPaths.map(p => (
                <div key={p.path_id} style={{ border: "1px solid rgba(255,255,255,0.1)", borderRadius: "8px", padding: "14px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                    <strong>{p.summary}</strong>
                    <div style={{ display: "flex", gap: "6px" }}>
                      <span className="badge">{p.threat_level}</span>
                      <span className="badge">{p.status}</span>
                    </div>
                  </div>
                  <div style={{ marginTop: "10px", display: "flex", flexDirection: "column", gap: "6px" }}>
                    {(p.hops || []).map((h: any) => (
                      <div key={h.hop} style={{ fontSize: "0.85rem", padding: "6px", background: "rgba(255,255,255,0.03)", borderRadius: "4px" }}>
                        <strong>Hop #{h.hop} [{h.stage}]</strong>: <code>{h.src}</code> → <code>{h.dst}:{h.port}</code> via {h.detail} ({h.technique})
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 5: Timeline */}
      {activeTab === "timeline" && (
        <div className="card">
          <h3>Historical Network Security Timeline</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginTop: "12px" }}>
            {timeline.length === 0 ? (
              <p style={{ opacity: 0.75 }}>No historical network events recorded.</p>
            ) : (
              timeline.map((ev, i) => (
                <div key={i} style={{ borderBottom: "1px solid rgba(255,255,255,0.06)", padding: "8px 0", fontSize: "0.88rem" }}>
                  <span className="badge">{ev.type}</span> <strong>{ev.entity}</strong> — {ev.detail}
                  <div style={{ fontSize: "0.78rem", opacity: 0.65, marginTop: "2px" }}>{ev.timestamp}</div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Mitigation Staging Drawer */}
      <div className="card" style={{ borderTop: "2px solid #3b82f6" }}>
        <h4>Stage Defensive Network Mitigation (Human-in-the-Loop)</h4>
        <p style={{ fontSize: "0.85rem", opacity: 0.8, margin: "4px 0 12px" }}>
          In accordance with AgentShield zero-trust policy, defensive mitigations (firewall drops, indicator blocking) are never executed automatically. They require explicit human operator approval.
        </p>
        <form onSubmit={handleStageMitigation} style={{ display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center" }}>
          <input
            type="text"
            placeholder="Target IP or Domain (e.g. 198.51.100.66)..."
            value={targetIndicator}
            onChange={e => setTargetIndicator(e.target.value)}
            style={{ padding: "8px", width: "260px" }}
          />
          <input
            type="text"
            placeholder="Mitigation justification..."
            value={mitigationReason}
            onChange={e => setMitigationReason(e.target.value)}
            style={{ padding: "8px", width: "320px" }}
          />
          <button type="submit" className="btn primary" disabled={!targetIndicator.trim() || loading}>
            <ShieldAlert size={14} /> Stage for Operator Approval
          </button>
        </form>
      </div>
    </div>
  );
};
