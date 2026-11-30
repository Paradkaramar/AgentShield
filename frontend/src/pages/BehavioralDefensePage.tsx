import React, { useEffect, useState } from "react";
import {
  Activity, AlertTriangle, CheckCircle2, Clock, Crosshair,
  GitBranch, Play, RefreshCw, ShieldAlert, ShieldCheck, XCircle
} from "lucide-react";
import {
  buildIrBaseline,
  correlateAttackChainsApi,
  detectBehavioralAnomaliesApi,
  dismissBehavioralAnomalyApi,
  finalizeIrExecutionApi,
  getIncidentInvestigationApi,
  getIrDashboard,
  toggleIrPlaybookApi,
  triggerIrPlaybookApi
} from "../api";

type TabId = "anomalies" | "chains" | "investigation" | "playbooks";

export const BehavioralDefensePage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>("anomalies");
  const [dashboard, setDashboard] = useState<any>(null);
  const [selectedChain, setSelectedChain] = useState<any>(null);
  const [investigation, setInvestigation] = useState<any>(null);
  const [targetIndicator, setTargetIndicator] = useState("");
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = async (deviceId?: string) => {
    setLoading(true);
    setError(null);
    try {
      const data = await getIrDashboard(deviceId);
      setDashboard(data);
      const chains = data?.attack_chains || [];
      if (chains.length > 0 && !selectedChain) {
        setSelectedChain(chains[0]);
        if (chains[0].incident_id) {
          const inv = await getIncidentInvestigationApi(chains[0].incident_id).catch(() => null);
          setInvestigation(inv);
        }
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load Behavioral IR console");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  const handleBuildBaseline = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await buildIrBaseline();
      setNotice(`Baseline updated for ${res.baseline?.device_id || "device"} (samples: ${res.baseline?.sample_count ?? 1}).`);
      await loadDashboard(res.baseline?.device_id);
    } catch (err: any) {
      setError(err?.message || "Baseline build failed");
    } finally {
      setLoading(false);
    }
  };

  const handleDetectAnomalies = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await detectBehavioralAnomaliesApi();
      setNotice(`Behavioral scan finished for ${res.device_id}: Risk ${res.anomaly_score}/100 (${res.severity}).`);
      await loadDashboard(res.device_id);
    } catch (err: any) {
      setError(err?.message || "Anomaly scan failed");
    } finally {
      setLoading(false);
    }
  };

  const handleCorrelateChains = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await correlateAttackChainsApi();
      setNotice(
        res.attack_chain
          ? `Correlated chain ${res.attack_chain.chain_id} (${res.attack_chain.severity}) linked to Incident #${res.attack_chain.incident_id}.`
          : res.message || "Correlation finished with no multi-stage attack chains."
      );
      if (res.attack_chain) {
        setSelectedChain(res.attack_chain);
        if (res.attack_chain.incident_id) {
          const inv = await getIncidentInvestigationApi(res.attack_chain.incident_id).catch(() => null);
          setInvestigation(inv);
        }
      }
      await loadDashboard(res.device_id);
    } catch (err: any) {
      setError(err?.message || "Attack-chain correlation failed");
    } finally {
      setLoading(false);
    }
  };

  const handleDismissAnomaly = async (anomalyId: string, addToBaseline: boolean) => {
    try {
      const res = await dismissBehavioralAnomalyApi(
        anomalyId,
        addToBaseline ? "Confirmed legitimate tool; added to baseline" : "Dismissed by operator as false positive",
        addToBaseline
      );
      setNotice(`Anomaly ${res.anomaly_id} marked FALSE_POSITIVE${res.added_to_baseline ? " & added to baseline" : ""}.`);
      await loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Failed to dismiss anomaly");
    }
  };

  const handleSelectChain = async (chain: any) => {
    setSelectedChain(chain);
    setActiveTab("investigation");
    if (chain.incident_id) {
      try {
        const inv = await getIncidentInvestigationApi(chain.incident_id);
        setInvestigation(inv);
      } catch {
        setInvestigation(null);
      }
    }
  };

  const handleTogglePlaybook = async (pb: any) => {
    try {
      await toggleIrPlaybookApi(pb.id, !pb.enabled);
      setNotice(`Playbook "${pb.name}" ${!pb.enabled ? "enabled" : "disabled"}.`);
      await loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Failed to toggle playbook");
    }
  };

  const handleTriggerPlaybook = async (pb: any) => {
    try {
      const res = await triggerIrPlaybookApi(pb.id, {
        device_id: selectedChain?.device_id || undefined,
        incident_id: selectedChain?.incident_id || undefined,
        chain_id: selectedChain?.chain_id || undefined,
        target_indicator: targetIndicator.trim() || undefined
      });
      setNotice(
        `Playbook "${pb.name}" status: ${res.status}. Safe steps logged: ${res.safe_actions_log?.length || 0}, Approvals staged: ${res.staged_approvals?.length || 0}.`
      );
      await loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Playbook trigger failed");
    }
  };

  const handleExecuteApproved = async (executionId: string) => {
    try {
      const res = await finalizeIrExecutionApi(executionId);
      setNotice(`Execution ${executionId}: ${res.status}.`);
      await loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Execution check failed");
    }
  };

  const anomalies: any[] = dashboard?.anomalies || [];
  const chains: any[] = dashboard?.attack_chains || [];
  const playbooks: any[] = dashboard?.playbooks || [];
  const executions: any[] = dashboard?.playbook_executions || [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      <div className="card" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ margin: 0, display: "flex", alignItems: "center", gap: "8px" }}>
            <Crosshair size={22} /> Stage 17 — Behavioral Threat Detection & Automated IR
          </h2>
          <p style={{ margin: "6px 0 0", opacity: 0.8, fontSize: "0.9rem" }}>
            Consent-scoped baseline modeling, explainable anomaly scoring, evidence-backed MITRE ATT&CK mapping, and approval-gated response playbooks.
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button className="btn" onClick={handleBuildBaseline} disabled={loading}>
            <ShieldCheck size={15} /> Learn Baseline
          </button>
          <button className="btn" onClick={handleDetectAnomalies} disabled={loading}>
            <Activity size={15} /> Detect Anomalies
          </button>
          <button className="btn primary" onClick={handleCorrelateChains} disabled={loading}>
            <GitBranch size={15} /> Correlate Attack Chains
          </button>
          <button className="btn" onClick={() => loadDashboard()} disabled={loading}>
            <RefreshCw size={15} /> Refresh
          </button>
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

      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
        {(["anomalies", "chains", "investigation", "playbooks"] as TabId[]).map(t => (
          <button
            key={t}
            className={`btn ${activeTab === t ? "primary" : ""}`}
            onClick={() => setActiveTab(t)}
          >
            {t === "anomalies" && `Behavioral Anomalies (${anomalies.length})`}
            {t === "chains" && `Attack Chains & MITRE (${chains.length})`}
            {t === "investigation" && "Investigation Timeline"}
            {t === "playbooks" && `Response Playbooks (${playbooks.length})`}
          </button>
        ))}
      </div>

      {activeTab === "anomalies" && (
        <div className="card">
          <h3>Behavioral Anomalies (Observed vs Heuristic Evidence)</h3>
          {anomalies.length === 0 ? (
            <p style={{ opacity: 0.75 }}>No active anomalies logged. Click Learn Baseline and Detect Anomalies to inspect authorized telemetry.</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              {anomalies.map(a => (
                <div key={a.anomaly_id} style={{ border: "1px solid rgba(255,255,255,0.1)", borderRadius: "8px", padding: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                    <strong>[{a.severity}] {a.anomaly_type} ({a.domain})</strong>
                    <div style={{ display: "flex", gap: "6px", alignItems: "center" }}>
                      <span className="badge">{a.evidence_type}</span>
                      <span className="badge">Score {a.anomaly_score}/100</span>
                      {a.false_positive_attenuated && <span className="badge">FP Attenuated</span>}
                    </div>
                  </div>
                  <p style={{ margin: "6px 0", fontSize: "0.9rem" }}>{a.explanation}</p>
                  <div style={{ display: "flex", gap: "8px", marginTop: "8px" }}>
                    <button className="btn" onClick={() => handleDismissAnomaly(a.anomaly_id, false)}>
                      <XCircle size={14} /> Dismiss False Positive
                    </button>
                    {(a.anomaly_type === "UNBASELINED_PROCESS" || a.anomaly_type === "UNBASELINED_EXTERNAL_DESTINATION") && (
                      <button className="btn" onClick={() => handleDismissAnomaly(a.anomaly_id, true)}>
                        <CheckCircle2 size={14} /> Allowlist in Baseline
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === "chains" && (
        <div className="card">
          <h3>Attack-Chain Correlation & Evidence-Backed MITRE ATT&CK Mappings</h3>
          {chains.length === 0 ? (
            <p style={{ opacity: 0.75 }}>No attack chains correlated yet.</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              {chains.map(ch => (
                <div key={ch.chain_id} style={{ border: "1px solid rgba(255,255,255,0.1)", borderRadius: "8px", padding: "12px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                    <strong>{ch.title}</strong>
                    <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                      <span className="badge">{ch.severity}</span>
                      <span className="badge">Confidence {ch.overall_confidence}</span>
                      <button className="btn primary" onClick={() => handleSelectChain(ch)}>
                        Inspect Timeline & Incident #{ch.incident_id}
                      </button>
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "10px" }}>
                    {(ch.mitre_mappings || []).map((m: any) => (
                      <div key={m.technique_id} style={{ background: "rgba(255,255,255,0.04)", padding: "6px 10px", borderRadius: "6px", fontSize: "0.85rem" }}>
                        <strong>{m.tactic}</strong> • {m.technique_id} ({m.technique_name}) — <span style={{ opacity: 0.85 }}>{m.classification || m.evidence_type} ({m.confidence})</span>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === "investigation" && (
        <div className="card">
          <h3>Incident Investigation Timeline & Evidence Graph</h3>
          {!investigation || investigation.status !== "OK" ? (
            <p style={{ opacity: 0.75 }}>Select a correlated attack chain to view its linked incident timeline and entity relationships.</p>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              <div style={{ padding: "10px", background: "rgba(255,255,255,0.03)", borderRadius: "8px" }}>
                <strong>{investigation.incident?.incident_number} — {investigation.incident?.title}</strong>
                <p style={{ margin: "6px 0 0", fontSize: "0.9rem" }}>
                  <strong>Observed vs AI Assessment:</strong> {investigation.ai_investigation_summary?.observed_vs_ai_distinction}
                </p>
              </div>
              <div>
                <h4><Clock size={15} /> Chronological Timeline ({investigation.timeline?.length || 0})</h4>
                {(investigation.timeline || []).map((t: any, i: number) => (
                  <div key={i} style={{ padding: "6px 0", borderBottom: "1px solid rgba(255,255,255,0.06)", fontSize: "0.9rem" }}>
                    <strong>#{t.sequence} [{t.stage}{t.technique_id ? ` / ${t.technique_id}` : ""}]</strong> ({t.evidence_type}) — {t.entity}: {t.detail}
                  </div>
                ))}
              </div>
              <div>
                <h4><ShieldAlert size={15} /> Evidence Relationships ({investigation.evidence_relationships?.length || 0})</h4>
                {(investigation.evidence_relationships || []).map((r: any, i: number) => (
                  <div key={i} style={{ fontSize: "0.88rem", padding: "3px 0" }}>
                    <code>{r.source}</code> — <strong>{r.relation}</strong> → <code>{r.target}</code> ({r.evidence_type})
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === "playbooks" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="card">
            <h3>Configurable IR Playbooks (Approval-Gated Containment)</h3>
            <div style={{ marginBottom: "12px" }}>
              <input
                type="text"
                placeholder="Optional target indicator / PID / file path for containment staging..."
                value={targetIndicator}
                onChange={e => setTargetIndicator(e.target.value)}
                style={{ width: "100%", maxWidth: "480px", padding: "8px" }}
              />
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              {playbooks.map(pb => (
                <div key={pb.id} style={{ border: "1px solid rgba(255,255,255,0.1)", borderRadius: "8px", padding: "12px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
                  <div>
                    <strong>{pb.name}</strong> <span className="badge">Trigger: {pb.trigger_event}</span>
                    <div style={{ fontSize: "0.85rem", opacity: 0.8, marginTop: "4px" }}>
                      Actions: {(pb.actions || []).join(", ")}
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "8px" }}>
                    <button className="btn" onClick={() => handleTogglePlaybook(pb)}>
                      {pb.enabled ? "Disable" : "Enable"}
                    </button>
                    <button className="btn primary" disabled={!pb.enabled} onClick={() => handleTriggerPlaybook(pb)}>
                      <Play size={14} /> Run Playbook
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="card">
            <h3>Playbook Execution Queue ({executions.length})</h3>
            {executions.length === 0 ? (
              <p style={{ opacity: 0.75 }}>No playbook executions recorded yet.</p>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                {executions.map(ex => (
                  <div key={ex.execution_id} style={{ border: "1px solid rgba(255,255,255,0.1)", borderRadius: "8px", padding: "10px", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "8px" }}>
                    <div>
                      <strong>{ex.playbook_name}</strong> ({ex.execution_id}) — <span className="badge">{ex.status}</span>
                      <div style={{ fontSize: "0.85rem", opacity: 0.8 }}>
                        Safe actions: {ex.safe_actions_log?.length || 0} | Staged approvals: {ex.staged_approvals?.length || 0}
                      </div>
                    </div>
                    {ex.status === "WAITING_FOR_APPROVAL" && (
                      <button className="btn primary" onClick={() => handleExecuteApproved(ex.execution_id)}>
                        <AlertTriangle size={14} /> Verify Approval & Finalize
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
