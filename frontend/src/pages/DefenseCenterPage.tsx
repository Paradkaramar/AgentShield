import React, { useState, useEffect } from "react";
import {
  ShieldAlert, ShieldCheck, Activity, Cpu, Wifi, Flame, FileWarning,
  Lock, Play, RefreshCw, AlertTriangle, CheckCircle2, FileText, RotateCcw
} from "lucide-react";
import {
  getDefenseOverview,
  runDefenseScan,
  stageDefenseMitigation,
  executeDefenseMitigation,
  getIncidentsList,
  addIncidentNote,
  closeIncident,
  reopenIncident
} from "../api";

type TabId = "overview" | "detection" | "incidents" | "recommendations";

export const DefenseCenterPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [overview, setOverview] = useState<any>(null);
  const [scanResult, setScanResult] = useState<any>(null);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<any>(null);
  const [noteInput, setNoteInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [actionType, setActionType] = useState("BLOCK_MALICIOUS_INDICATOR");
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("Verified Defense Center anomaly triage");

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [ov, incList] = await Promise.all([
        getDefenseOverview(),
        getIncidentsList().catch(() => [])
      ]);
      setOverview(ov);
      setIncidents(incList);
      if (selectedIncident) {
        const refreshed = incList.find((x: any) => x.id === selectedIncident.id);
        if (refreshed) setSelectedIncident(refreshed);
      } else if (incList.length > 0) {
        setSelectedIncident(incList[0]);
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load Defense Center data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRunScan = async () => {
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const res = await runDefenseScan(overview?.device_id || undefined);
      setScanResult(res);
      setNotice(`Unified Defense Scan finished. Estimated Host Risk: ${res.risk_score}/100 (${res.severity}).`);
      loadData();
    } catch (err: any) {
      setError(err?.message || "Defense scan rejected");
    } finally {
      setLoading(false);
    }
  };

  const handleStageMitigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim()) return;
    setError(null);
    try {
      const res = await stageDefenseMitigation({
        action_type: actionType,
        target: target.trim(),
        reason: reason.trim(),
        device_id: overview?.device_id
      });
      setNotice(res.message);
      setTarget("");
      loadData();
    } catch (err: any) {
      setError(err?.message || "Mitigation staging blocked");
    }
  };

  const handleExecuteMitigation = async (actionId: string) => {
    setError(null);
    try {
      const res = await executeDefenseMitigation(actionId);
      setNotice(`Action '${actionId}' status: ${res.status} (${res.message || "Completed safely"}).`);
      loadData();
    } catch (err: any) {
      setError(err?.message || "Mitigation execution denied");
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident || !noteInput.trim()) return;
    try {
      await addIncidentNote(selectedIncident.id, noteInput.trim());
      setNoteInput("");
      setNotice(`Analyst note saved on Incident #${selectedIncident.id}.`);
      loadData();
    } catch (err: any) {
      setError(err?.message || "Failed to add analyst note");
    }
  };

  const byDomain = scanResult?.findings_by_domain || { process: [], network: [], file: [], system: [] };
  const correlations = overview?.correlations || [];
  const recommendations = overview?.recommendations || [];
  const mitigations = overview?.mitigations || [];

  return (
    <div className="page-wrapper">
      <div className="page-heading">
        <div>
          <div className="eyebrow">STAGE 16 // ADVANCED AI DEFENSE CENTER</div>
          <h1>Advanced AI Defense Center</h1>
          <p>Centralized endpoint, network, file & system security triage with transparent risk estimation and Zero-Trust approval enforcement.</p>
        </div>
        <div className="action-row">
          <button className="primary-button" onClick={handleRunScan} disabled={loading}>
            <ShieldAlert size={15} /> {loading ? "Scanning..." : "Run Unified Threat Scan"}
          </button>
          <button className="secondary-button" onClick={loadData} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="alert error">
          <span>{error}</span>
          <button onClick={() => setError(null)}>×</button>
        </div>
      )}
      {notice && (
        <div className="alert success">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)}>×</button>
        </div>
      )}

      <div className="tab-bar" style={{ display: "flex", gap: "8px", marginBottom: "16px", flexWrap: "wrap" }}>
        {([
          { id: "overview", label: "Security Overview", icon: Activity },
          { id: "detection", label: `Threat Detection (${scanResult?.findings?.length ?? correlations.length})`, icon: AlertTriangle },
          { id: "incidents", label: `Incident Center (${incidents.length})`, icon: FileText },
          { id: "recommendations", label: `Defense Recommendations (${mitigations.length})`, icon: Lock }
        ] as const).map(tab => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              className={activeTab === tab.id ? "primary-button" : "secondary-button"}
              onClick={() => setActiveTab(tab.id)}
            >
              <Icon size={14} /> {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === "overview" && overview && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Security Status & Monitored Endpoints</h2>
              <p>Analytical AI Risk Score (for analyst review, not treated as verified fact)</p>
            </div>
            <div className="stats-grid">
              <div className="stat-card">
                <div className="stat-label"><ShieldCheck size={14} /> Estimated Host Risk</div>
                <div className="stat-value">{overview.host_risk_score} / 100</div>
                <small>{overview.posture_level}</small>
              </div>
              <div className="stat-card">
                <div className="stat-label"><AlertTriangle size={14} /> Open / Critical Incidents</div>
                <div className="stat-value">{overview.open_incidents_count} / {overview.critical_incidents_count}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label"><Cpu size={14} /> Processes / Connections</div>
                <div className="stat-value">{overview.process_count} / {overview.connection_count}</div>
              </div>
              <div className="stat-card">
                <div className="stat-label"><Flame size={14} /> Firewall Status</div>
                <div className="stat-value">{overview.firewall?.is_enabled ? "ACTIVE" : "DEGRADED"}</div>
              </div>
            </div>

            <h3 style={{ marginTop: "14px" }}>Authorized Monitored Endpoints ({(overview.monitored_endpoints || []).length})</h3>
            {(overview.monitored_endpoints || []).map((ep: any) => (
              <div key={ep.id} className="list-row">
                <span><strong>{ep.device_name}</strong> ({ep.hostname} • {ep.os_type})</span>
                <span className="badge">{ep.monitoring_status}</span>
              </div>
            ))}
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Recent Security Events</h2>
              <p>Real audit & telemetry events — never fabricated</p>
            </div>
            {(overview.recent_events || []).map((ev: any) => (
              <div key={ev.id} className="list-row">
                <span><strong>{ev.action}</strong> ({ev.resource})</span>
                <small className="muted">{ev.actor} • {ev.timestamp}</small>
              </div>
            ))}
          </section>
        </div>
      )}

      {activeTab === "detection" && (
        <div className="grid-two">
          {([
            { key: "process", title: "Process Security Findings", icon: Cpu },
            { key: "network", title: "Network Security Findings", icon: Wifi },
            { key: "file", title: "File Security Findings", icon: FileWarning },
            { key: "system", title: "System & Auth Findings", icon: Flame }
          ] as const).map(sec => {
            const Icon = sec.icon;
            const list = byDomain[sec.key] || [];
            return (
              <section key={sec.key} className="panel">
                <div className="panel-heading">
                  <h2><Icon size={15} /> {sec.title} ({list.length})</h2>
                </div>
                {list.length === 0 ? (
                  <p className="muted">Run Unified Threat Scan to evaluate {sec.key} telemetry.</p>
                ) : (
                  list.map((f: any, idx: number) => (
                    <div key={idx} className="card" style={{ marginBottom: "8px", padding: "10px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between" }}>
                        <strong>{f.detector}</strong>
                        <span className="badge">{f.severity} • Conf {Math.round((f.confidence || 0.7) * 100)}%</span>
                      </div>
                      <p style={{ fontSize: "13px", margin: "4px 0" }}>{f.summary}</p>
                      <small className="muted">Classification: {f.classification}</small>
                    </div>
                  ))
                )}
              </section>
            );
          })}
        </div>
      )}

      {activeTab === "incidents" && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Unified Incident Center ({incidents.length})</h2>
              <p>Grouped correlated alerts, severity, investigation status & remediation progress</p>
            </div>
            {incidents.map((inc: any) => (
              <div
                key={inc.id}
                className="card"
                style={{ marginBottom: "8px", padding: "10px", cursor: "pointer", borderColor: selectedIncident?.id === inc.id ? "#38bdf8" : undefined }}
                onClick={() => setSelectedIncident(inc)}
              >
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{inc.incident_number}: {inc.title}</strong>
                  <span className="badge">{inc.severity} • {inc.status}</span>
                </div>
                <small className="muted">{inc.summary}</small>
              </div>
            ))}
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Incident Investigation & Analyst Notes</h2>
              <p>{selectedIncident ? selectedIncident.incident_number : "Select an incident"}</p>
            </div>
            {selectedIncident ? (
              <div>
                <div style={{ display: "flex", gap: "8px", marginBottom: "10px" }}>
                  {selectedIncident.status !== "CLOSED" ? (
                    <button className="secondary-button" onClick={() => closeIncident(selectedIncident.id).then(() => loadData())}>
                      <CheckCircle2 size={13} /> Close Incident
                    </button>
                  ) : (
                    <button className="secondary-button" onClick={() => reopenIncident(selectedIncident.id).then(() => loadData())}>
                      <RotateCcw size={13} /> Reopen Incident
                    </button>
                  )}
                </div>
                <h3>Evidence References</h3>
                <pre style={{ fontSize: "11px", padding: "8px", background: "rgba(0,0,0,0.25)", borderRadius: "6px" }}>
                  {JSON.stringify(selectedIncident.evidence, null, 2)}
                </pre>
                <h3 style={{ marginTop: "10px" }}>Analyst Notes ({(selectedIncident.analyst_notes || []).length})</h3>
                {(selectedIncident.analyst_notes || []).map((n: any, i: number) => (
                  <div key={i} className="list-row">
                    <span>{n.note}</span>
                    <small className="muted">{n.author}</small>
                  </div>
                ))}
                <form onSubmit={handleAddNote} style={{ display: "flex", gap: "6px", marginTop: "10px" }}>
                  <input required placeholder="Add investigation or remediation note..." value={noteInput} onChange={e => setNoteInput(e.target.value)} style={{ flex: 1 }} />
                  <button className="primary-button" type="submit">Add Note</button>
                </form>
              </div>
            ) : (
              <p className="muted">No incident selected.</p>
            )}
          </section>
        </div>
      )}

      {activeTab === "recommendations" && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Controlled Defense Recommendations</h2>
              <p>Explains expected impact; sensitive actions require explicit operator approval.</p>
            </div>
            {recommendations.map((rec: any) => (
              <div key={rec.recommendation_id} className="card" style={{ marginBottom: "10px", padding: "10px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{rec.title}</strong>
                  <span className="badge">{rec.severity}</span>
                </div>
                <p style={{ fontSize: "12px", margin: "4px 0" }}><strong>Expected Impact:</strong> {rec.expected_impact}</p>
                <button
                  className="secondary-button"
                  onClick={() => {
                    setActionType(rec.recommended_sensitive_action);
                    setTarget(rec.device_id);
                  }}
                >
                  Prepare Approval Request
                </button>
              </div>
            ))}

            <form onSubmit={handleStageMitigation} className="form-grid" style={{ marginTop: "12px" }}>
              <label>
                Defensive Action (Approval Required)
                <select value={actionType} onChange={e => setActionType(e.target.value)}>
                  <option value="BLOCK_MALICIOUS_INDICATOR">Block Confirmed Malicious Indicator</option>
                  <option value="ISOLATE_SUSPICIOUS_FILE">Isolate Suspicious File</option>
                  <option value="STAGE_FIREWALL_RULE">Firewall Rule Change (Lockout Guarded)</option>
                  <option value="STAGE_PROCESS_TERMINATE">Investigate / Terminate Process PID</option>
                  <option value="STAGE_FILE_QUARANTINE">Quarantine Suspicious File</option>
                  <option value="STAGE_DEVICE_ISOLATION">Isolate Enrolled Device</option>
                  <option value="STAGE_AGENT_CONTAINMENT">Contain Compromised AI Agent</option>
                </select>
              </label>
              <label>
                Target (PID, IP/Port, Path, or Device ID)
                <input required placeholder="e.g. 198.51.100.66 or pid:9101" value={target} onChange={e => setTarget(e.target.value)} />
              </label>
              <label>
                Justification
                <input required value={reason} onChange={e => setReason(e.target.value)} />
              </label>
              <button className="primary-button" type="submit">
                <Lock size={14} /> Request Operator Approval
              </button>
            </form>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Approval Status & Execution Results</h2>
              <p>Permissions & policy revalidated right before executing approved requests.</p>
            </div>
            {mitigations.length === 0 && <p className="muted">No defensive actions staged yet.</p>}
            {mitigations.map((m: any) => (
              <div key={m.action_id} className="card" style={{ marginBottom: "10px", padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{m.action_type} → {m.target}</strong>
                  <span className="badge">{m.status}</span>
                </div>
                <small className="muted">Action: {m.action_id} • Approval #{m.approval_id}</small>
                {m.status === "WAITING_FOR_APPROVAL" && (
                  <div style={{ marginTop: "8px" }}>
                    <button className="secondary-button" onClick={() => handleExecuteMitigation(m.action_id)}>
                      <Play size={12} /> Revalidate & Execute
                    </button>
                  </div>
                )}
              </div>
            ))}
          </section>
        </div>
      )}
    </div>
  );
};
