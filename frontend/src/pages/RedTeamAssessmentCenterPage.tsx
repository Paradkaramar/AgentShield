import React, { useEffect, useState } from "react";
import { ShieldAlert, Play, Pause, Square, FileText, Download, RefreshCw, Plus, CheckCircle2, AlertTriangle } from "lucide-react";
import { request, getAuthToken } from "../api";

export const RedTeamAssessmentCenterPage: React.FC = () => {
  const [tools, setTools] = useState<any[]>([]);
  const [scopes, setScopes] = useState<any[]>([]);
  const [assessments, setAssessments] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [detail, setDetail] = useState<any>(null);
  const [selectedScopeId, setSelectedScopeId] = useState<string>("");
  const [taskPrompt, setTaskPrompt] = useState<string>("");
  const [mode, setMode] = useState<string>("FULL_ASSESSMENT");
  const [showScopeModal, setShowScopeModal] = useState(false);
  const [scopeForm, setScopeForm] = useState({
    name: "Authorized Lab Scope",
    domains: "localhost",
    cidrs: "127.0.0.1/32",
    allowPrivate: true,
    evidence: "SECOPS-AUTH-2026-01",
  });
  const [statusMsg, setStatusMsg] = useState<string>("");

  async function loadAll() {
    try {
      const [tRes, sRes, aRes] = await Promise.all([
        request<{ tools: any[] }>("/api/redteam-center/tools"),
        request<{ scopes: any[] }>("/api/redteam-center/scopes"),
        request<{ assessments: any[] }>("/api/redteam-center/assessments"),
      ]);
      setTools(tRes.tools || []);
      const sc = sRes.scopes || [];
      setScopes(sc);
      if (!selectedScopeId && sc.length > 0) setSelectedScopeId(sc[0].scope_id);
      const as = aRes.assessments || [];
      setAssessments(as);
      if (!selectedId && as.length > 0) setSelectedId(as[0].assessment_id);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to load Red Team Center");
    }
  }

  async function loadDetail(id: string) {
    if (!id) return;
    try {
      const d = await request<any>(`/api/redteam-center/assessments/${id}`);
      setDetail(d);
    } catch {
      // ignore transient error
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    loadDetail(selectedId);
    const timer = setInterval(() => {
      loadDetail(selectedId);
    }, 2500);
    return () => clearInterval(timer);
  }, [selectedId]);

  async function handleCreateScope(e: React.FormEvent) {
    e.preventDefault();
    const now = new Date();
    const until = new Date(now.getTime() + 7 * 24 * 3600 * 1000);
    try {
      const res = await request<{ scope: any }>("/api/redteam-center/scopes", {
        method: "POST",
        body: JSON.stringify({
          name: scopeForm.name,
          authorized_domains: scopeForm.domains.split(",").map(s => s.trim()).filter(Boolean),
          authorized_cidrs: scopeForm.cidrs.split(",").map(s => s.trim()).filter(Boolean),
          excluded_targets: [],
          allow_private_ips: scopeForm.allowPrivate,
          authorization_evidence: scopeForm.evidence,
          valid_from: now.toISOString(),
          valid_until: until.toISOString(),
        }),
      });
      setSelectedScopeId(res.scope.scope_id);
      setShowScopeModal(false);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Scope creation failed");
    }
  }

  async function handleCreateAssessment(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedScopeId) {
      setStatusMsg("Create or select an authorized scope first.");
      return;
    }
    try {
      const res = await request<{ assessment: any }>("/api/redteam-center/assessments", {
        method: "POST",
        body: JSON.stringify({
          scope_id: selectedScopeId,
          task_prompt: taskPrompt,
          mode,
        }),
      });
      setSelectedId(res.assessment.assessment_id);
      setDetail(res.assessment);
      setStatusMsg(`Assessment ${res.assessment.assessment_id} created.`);
      await loadAll();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to create assessment");
    }
  }

  async function handleRun(passiveOnly: boolean) {
    if (!selectedId) return;
    try {
      await request(`/api/redteam-center/assessments/${selectedId}/run?passive_only=${passiveOnly}&background=true`, {
        method: "POST",
      });
      await loadDetail(selectedId);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to start assessment");
    }
  }

  async function handleControl(action: "PAUSE" | "RESUME" | "CANCEL") {
    if (!selectedId) return;
    try {
      const d = await request<any>(`/api/redteam-center/assessments/${selectedId}/control`, {
        method: "POST",
        body: JSON.stringify({ action }),
      });
      setDetail(d);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Control action failed");
    }
  }

  function downloadReport(fmt: "json" | "html" | "pdf") {
    if (!selectedId) return;
    const token = getAuthToken();
    const base = window.location.port === "5173" ? "" : "http://127.0.0.1:8000";
    fetch(`${base}/api/redteam-center/assessments/${selectedId}/report?format=${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
      .then(r => r.blob())
      .then(blob => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `AgentShield-${selectedId}-Report.${fmt}`;
        a.click();
        URL.revokeObjectURL(url);
      });
  }

  const dist = detail?.severity_distribution || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };

  return (
    <div className="page-wrapper">
      <div className="page-heading">
        <div>
          <div className="eyebrow">STAGE 21 // AUTONOMOUS RED TEAM ASSESSMENT CENTER</div>
          <h1>Authorized Reconnaissance &amp; Vulnerability Assessment</h1>
          <p>Scope-locked, approval-gated assessment orchestration via AMOJA AI with real-time progress and normalized findings.</p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="secondary-button" onClick={() => setShowScopeModal(v => !v)}>
            <Plus size={14} /> New Authorized Scope
          </button>
          <button className="primary-button" onClick={loadAll}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="panel" style={{ padding: 10, marginBottom: 14, borderColor: "#f59e0b" }}>
          <AlertTriangle size={14} style={{ marginRight: 6 }} />
          {statusMsg}
        </div>
      )}

      {showScopeModal && (
        <section className="panel" style={{ marginBottom: 18 }}>
          <h2>Register Authorized Assessment Scope</h2>
          <form onSubmit={handleCreateScope} className="form-grid">
            <label>Scope Name<input required value={scopeForm.name} onChange={e => setScopeForm({ ...scopeForm, name: e.target.value })} /></label>
            <label>Authorized Domains (comma-sep)<input value={scopeForm.domains} onChange={e => setScopeForm({ ...scopeForm, domains: e.target.value })} /></label>
            <label>Authorized CIDRs (comma-sep)<input value={scopeForm.cidrs} onChange={e => setScopeForm({ ...scopeForm, cidrs: e.target.value })} /></label>
            <label>Authorization Ticket / Evidence<input required value={scopeForm.evidence} onChange={e => setScopeForm({ ...scopeForm, evidence: e.target.value })} /></label>
            <label style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <input type="checkbox" checked={scopeForm.allowPrivate} onChange={e => setScopeForm({ ...scopeForm, allowPrivate: e.target.checked })} />
              Allow Private / Localhost IPs (for internal lab targets)
            </label>
            <button type="submit" className="primary-button">Save Scope</button>
          </form>
        </section>
      )}

      <section className="panel" style={{ marginBottom: 18 }}>
        <h2>Autonomous Assessment Launcher</h2>
        <form onSubmit={handleCreateAssessment} style={{ display: "grid", gridTemplateColumns: "1fr 2fr 180px auto", gap: 10, alignItems: "end" }}>
          <label>
            Authorized Scope
            <select value={selectedScopeId} onChange={e => setSelectedScopeId(e.target.value)}>
              <option value="">-- Select Scope --</option>
              {scopes.map(s => (
                <option key={s.scope_id} value={s.scope_id}>{s.name} ({s.scope_id})</option>
              ))}
            </select>
          </label>
          <label>
            Natural-Language Command / Target
            <input
              required
              placeholder="Perform reconnaissance and vulnerability assessment on localhost..."
              value={taskPrompt}
              onChange={e => setTaskPrompt(e.target.value)}
            />
          </label>
          <label>
            Mode
            <select value={mode} onChange={e => setMode(e.target.value)}>
              <option value="FULL_ASSESSMENT">Full Assessment</option>
              <option value="PASSIVE_ONLY">Passive Recon Only</option>
              <option value="SERVICE_DISCOVERY">Service Discovery</option>
            </select>
          </label>
          <button type="submit" className="primary-button">Build Scan Plan</button>
        </form>
      </section>

      <div style={{ display: "grid", gridTemplateColumns: "280px 1fr", gap: 16 }}>
        <aside className="panel">
          <h3>Assessments</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {assessments.map(a => (
              <button
                key={a.assessment_id}
                type="button"
                className={selectedId === a.assessment_id ? "primary-button" : "secondary-button"}
                style={{ justifyContent: "space-between", textAlign: "left" }}
                onClick={() => setSelectedId(a.assessment_id)}
              >
                <span>{a.target}</span>
                <small>{a.status}</small>
              </button>
            ))}
          </div>

          <h3 style={{ marginTop: 18 }}>Tool Registry ({tools.length})</h3>
          <div style={{ fontSize: 12, display: "flex", flexDirection: "column", gap: 4 }}>
            {tools.map(t => (
              <div key={t.name} style={{ display: "flex", justifyContent: "space-between" }}>
                <span>{t.name}</span>
                <span style={{ color: t.installed ? "#10b981" : "#38bdf8" }}>
                  {t.installed ? "INSTALLED" : "FALLBACK"}
                </span>
              </div>
            ))}
          </div>
        </aside>

        <main style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {detail ? (
            <>
              <section className="panel">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
                  <div>
                    <h2 style={{ margin: 0 }}>{detail.target} ({detail.assessment_id})</h2>
                    <small>
                      Stage: <strong>{detail.current_stage}</strong> | Status: <strong>{detail.status}</strong> | Approval: <strong>{detail.approval_status}</strong>
                      {detail.approval_id ? ` (#${detail.approval_id})` : ""}
                    </small>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button className="secondary-button" onClick={() => handleRun(true)}><Play size={13} /> Run Passive</button>
                    <button className="primary-button" onClick={() => handleRun(false)}><ShieldAlert size={13} /> Run Full</button>
                    <button className="secondary-button" onClick={() => handleControl("PAUSE")}><Pause size={13} /></button>
                    <button className="secondary-button" onClick={() => handleControl("RESUME")}>Resume</button>
                    <button className="secondary-button" onClick={() => handleControl("CANCEL")}><Square size={13} /> Cancel</button>
                  </div>
                </div>

                <div style={{ marginTop: 12, background: "#0f172a", borderRadius: 6, height: 14, overflow: "hidden" }}>
                  <div style={{ width: `${detail.progress_pct || 0}%`, background: "#10b981", height: "100%", transition: "width 0.3s" }} />
                </div>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, marginTop: 6 }}>
                  <span>Progress: <strong>{detail.progress_pct || 0}%</strong></span>
                  <span>Active Tools: {(detail.active_tools || []).join(", ") || "None"}</span>
                  <span>Assets: {(detail.assets || []).length} | Findings: {(detail.findings || []).length}</span>
                </div>

                <div style={{ display: "flex", gap: 12, marginTop: 12, fontSize: 13 }}>
                  <span>CRITICAL: <strong>{dist.CRITICAL}</strong></span>
                  <span>HIGH: <strong>{dist.HIGH}</strong></span>
                  <span>MEDIUM: <strong>{dist.MEDIUM}</strong></span>
                  <span>LOW: <strong>{dist.LOW}</strong></span>
                  <span>INFO: <strong>{dist.INFO}</strong></span>
                </div>

                <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                  <button className="secondary-button" onClick={() => downloadReport("pdf")}><Download size={13} /> Export PDF</button>
                  <button className="secondary-button" onClick={() => downloadReport("html")}><FileText size={13} /> Export HTML</button>
                  <button className="secondary-button" onClick={() => downloadReport("json")}><FileText size={13} /> Export JSON</button>
                </div>
              </section>

              <section className="panel">
                <h3>Findings ({(detail.findings || []).length})</h3>
                {(detail.findings || []).length === 0 ? (
                  <p style={{ fontSize: 13, color: "#94a3b8" }}>
                    <CheckCircle2 size={14} style={{ marginRight: 6 }} />
                    No findings recorded yet. Note: Zero findings do not guarantee a target is free of vulnerabilities.
                  </p>
                ) : (
                  <table style={{ width: "100%", fontSize: 13 }}>
                    <thead>
                      <tr><th>Severity</th><th>Title</th><th>Origin</th><th>Tools</th><th>Confidence</th><th>Remediation</th></tr>
                    </thead>
                    <tbody>
                      {detail.findings.map((f: any) => (
                        <tr key={f.finding_id}>
                          <td><strong>{f.severity}</strong></td>
                          <td>{f.title}</td>
                          <td>{f.finding_origin}</td>
                          <td>{(f.contributing_tools || [f.source_tool]).join(", ")}</td>
                          <td>{f.confidence}</td>
                          <td>{f.remediation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>

              <section className="panel">
                <h3>Live Execution Logs</h3>
                <div style={{ maxHeight: 200, overflowY: "auto", fontFamily: "monospace", fontSize: 12, background: "#0a0f1d", padding: 10, borderRadius: 6 }}>
                  {(detail.logs || []).map((l: any, idx: number) => (
                    <div key={idx}>[{l.created_at}] [{l.stage}] [{l.tool_name}] {l.message}</div>
                  ))}
                </div>
              </section>
            </>
          ) : (
            <section className="panel"><p>Select or create an assessment to view live progress.</p></section>
          )}
        </main>
      </div>
    </div>
  );
};
