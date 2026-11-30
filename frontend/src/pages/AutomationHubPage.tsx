import React, { useState, useEffect } from "react";
import {
  Bot, Activity, Bell, Sliders, History, Layers, Play, Pause, XCircle,
  CheckCircle2, ShieldAlert, RefreshCw, Plus, Users, Clock, Lock
} from "lucide-react";
import {
  getAutonomousDashboard,
  updatePersonalizationProfile,
  resetPersonalizationProfile,
  createAutonomousTask,
  runAutonomousTask,
  pauseAutonomousTask,
  resumeAutonomousTask,
  cancelAutonomousTask,
  runCollaborativeSecurityReport,
  createProactiveMonitorRule,
  toggleProactiveMonitorRule,
  evaluateProactiveRules,
  ackProactiveAlert,
  createAutonomousWorkflow,
  toggleAutonomousWorkflow,
  runAutonomousWorkflow
} from "../api";

type TabId = "tasks" | "library" | "agents" | "notifications" | "personalization" | "audit";

export const AutomationHubPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabId>("tasks");
  const [dashboard, setDashboard] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Task Builder State
  const [objective, setObjective] = useState("");
  const [selectedAgent, setSelectedAgent] = useState("agent-windows-laptop");
  const [scheduleMins, setScheduleMins] = useState(0);
  const [taskConsent, setTaskConsent] = useState(false);

  // Proactive Monitor State
  const [monCat, setMonCat] = useState("SECURITY_ADVISORY");
  const [monTitle, setMonTitle] = useState("Monitor Critical Security Advisories");
  const [monFreq, setMonFreq] = useState(30);
  const [monConsent, setMonConsent] = useState(false);

  // Workflow Builder State
  const [wfName, setWfName] = useState("Daily Security Briefing");
  const [wfTemplate, setWfTemplate] = useState("DAILY_SECURITY_BRIEFING");
  const [wfConsent, setWfConsent] = useState(false);

  // Personalization Local State
  const [prefsDraft, setPrefsDraft] = useState<any>(null);
  const [newGoal, setNewGoal] = useState("");

  // Collaborative Report Result
  const [collabReport, setCollabReport] = useState<any>(null);

  const loadDashboard = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getAutonomousDashboard();
      setDashboard(data);
      setPrefsDraft(data.personalization || null);
    } catch (err: any) {
      setError(err?.message || "Failed to load Autonomous Agents Dashboard");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!objective.trim()) return;
    setError(null);
    setNotice(null);
    try {
      const res = await createAutonomousTask({
        objective,
        selected_agent_id: selectedAgent,
        schedule_interval_minutes: Number(scheduleMins),
        user_consent: taskConsent
      });
      if (res.status === "CONSENT_REQUIRED") {
        setNotice(res.message);
      } else {
        setNotice(`Autonomous task '${res.task_id}' created with status ${res.status}.`);
        setObjective("");
      }
      loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Task creation blocked");
    }
  };

  const handleCollabReport = async () => {
    setError(null);
    try {
      const res = await runCollaborativeSecurityReport("Local Windows Laptop");
      setCollabReport(res);
      setNotice("Multi-agent collaborative security report compiled and audited.");
      loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Collaboration failed");
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await createProactiveMonitorRule({
        category: monCat,
        title: monTitle,
        frequency_minutes: Number(monFreq),
        user_consent: monConsent
      });
      setNotice(res.message || `Proactive rule '${monTitle}' saved (${res.status}).`);
      loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Failed to create rule");
    }
  };

  const handleCreateWorkflow = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await createAutonomousWorkflow({
        name: wfName,
        template_key: wfTemplate,
        trigger_type: "SCHEDULED",
        user_consent: wfConsent
      });
      setNotice(res.message || `Workflow '${wfName}' saved (${res.status}).`);
      loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Failed to create workflow");
    }
  };

  const handleSavePrefs = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prefsDraft) return;
    setError(null);
    try {
      const res = await updatePersonalizationProfile({
        personalization_enabled: prefsDraft.personalization_enabled,
        preferred_language: prefsDraft.preferred_language,
        response_style: prefsDraft.response_style,
        preferred_ai_provider: prefsDraft.preferred_ai_provider,
        preferred_model: prefsDraft.preferred_model,
        quiet_hours_start: prefsDraft.quiet_hours_start,
        quiet_hours_end: prefsDraft.quiet_hours_end,
        notification_prefs: prefsDraft.notification_prefs,
        automation_prefs: prefsDraft.automation_prefs,
        user_goals: prefsDraft.user_goals
      });
      setNotice(`Personalization settings ${res.status}.`);
      loadDashboard();
    } catch (err: any) {
      setError(err?.message || "Failed to save personalization");
    }
  };

  const tasks = dashboard?.tasks || [];
  const workflows = dashboard?.workflows || [];
  const templates = dashboard?.workflow_templates || [];
  const agents = dashboard?.agents || [];
  const rules = dashboard?.proactive_rules || [];
  const alerts = dashboard?.proactive_alerts || [];
  const pendingApprovals = dashboard?.pending_approvals || [];
  const auditHistory = dashboard?.audit_history || [];
  const workflowRuns = dashboard?.workflow_runs || [];

  return (
    <div className="page-wrapper">
      <div className="page-heading">
        <div>
          <div className="eyebrow">STAGE 15 // CONTROLLED AUTONOMY</div>
          <h1>Autonomous Agents & Personalization Hub</h1>
          <p>User-consented autonomous tasks, multi-agent collaboration, proactive intelligence, workflows, and Zero-Trust approval enforcement.</p>
        </div>
        <div className="action-row">
          <button className="secondary-button" onClick={handleCollabReport}>
            <Users size={15} /> Multi-Agent Security Report
          </button>
          <button className="primary-button" onClick={loadDashboard} disabled={loading}>
            <RefreshCw size={15} /> {loading ? "Syncing..." : "Refresh Hub"}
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

      <div className="tab-bar" style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "16px" }}>
        {([
          { id: "tasks", label: `Active Tasks (${tasks.length})`, icon: Activity },
          { id: "library", label: `Automation Library (${workflows.length})`, icon: Layers },
          { id: "agents", label: `Agent Status (${agents.length})`, icon: Bot },
          { id: "notifications", label: `Notifications (${alerts.length})`, icon: Bell },
          { id: "personalization", label: "Personalization", icon: Sliders },
          { id: "audit", label: `Audit History (${auditHistory.length})`, icon: History }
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

      {activeTab === "tasks" && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Create & Schedule Autonomous Task</h2>
              <p>Requires verified enabled agent & explicit consent for scheduled background execution.</p>
            </div>
            <form onSubmit={handleCreateTask} className="form-grid">
              <label>
                Objective
                <input
                  required
                  placeholder="e.g. Inspect Windows security posture and DLP alerts"
                  value={objective}
                  onChange={e => setObjective(e.target.value)}
                />
              </label>
              <label>
                Assigned Verified Agent
                <select value={selectedAgent} onChange={e => setSelectedAgent(e.target.value)}>
                  {agents.map((a: any) => (
                    <option key={a.id} value={a.id}>{a.name} ({a.health_status})</option>
                  ))}
                  {agents.length === 0 && <option value="agent-windows-laptop">Windows Laptop Agent</option>}
                </select>
              </label>
              <label>
                Schedule Interval (Minutes, 0 = manual run)
                <input type="number" min={0} max={1440} value={scheduleMins} onChange={e => setScheduleMins(Number(e.target.value))} />
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <input type="checkbox" checked={taskConsent} onChange={e => setTaskConsent(e.target.checked)} />
                Explicit Activation Consent (required before background scheduling)
              </label>
              <button className="primary-button" type="submit">
                <Plus size={14} /> Create Task
              </button>
            </form>

            {pendingApprovals.length > 0 && (
              <div style={{ marginTop: "16px" }}>
                <h3><Lock size={14} /> Pending Human Approvals ({pendingApprovals.length})</h3>
                {pendingApprovals.slice(0, 5).map((ap: any) => (
                  <div key={ap.id} className="list-row">
                    <span>#{ap.id} — {ap.action} ({ap.target})</span>
                    <span className="badge warn">WAITING APPROVAL</span>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Managed Task Lifecycle Queue</h2>
              <p>Running, Paused, Waiting Approvals, Scheduled, and Completed Tasks</p>
            </div>
            {tasks.length === 0 && <p className="muted">No autonomous tasks created yet.</p>}
            {tasks.map((t: any) => (
              <div key={t.task_id} className="card" style={{ marginBottom: "10px", padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong>{t.objective}</strong>
                  <span className="badge">{t.status}</span>
                </div>
                <small className="muted">
                  ID: {t.task_id} • Agent: {t.selected_agent_id} • Perms: {(t.required_permissions || []).join(", ")}
                </small>
                {t.next_run_at && (
                  <div style={{ fontSize: "12px", marginTop: "4px" }}>
                    <Clock size={12} /> Next Run: {t.next_run_at}
                  </div>
                )}
                {t.error_message && <div style={{ color: "#f87171", fontSize: "12px", marginTop: "4px" }}>{t.error_message}</div>}
                <div style={{ display: "flex", gap: "6px", marginTop: "8px" }}>
                  <button className="secondary-button" onClick={() => runAutonomousTask(t.task_id).then(() => loadDashboard())}>
                    <Play size={12} /> Run
                  </button>
                  {t.status !== "PAUSED" ? (
                    <button className="secondary-button" onClick={() => pauseAutonomousTask(t.task_id).then(() => loadDashboard())}>
                      <Pause size={12} /> Pause
                    </button>
                  ) : (
                    <button className="secondary-button" onClick={() => resumeAutonomousTask(t.task_id).then(() => loadDashboard())}>
                      <Play size={12} /> Resume
                    </button>
                  )}
                  {t.status !== "CANCELLED" && (
                    <button className="secondary-button" onClick={() => cancelAutonomousTask(t.task_id).then(() => loadDashboard())}>
                      <XCircle size={12} /> Cancel
                    </button>
                  )}
                </div>
              </div>
            ))}
          </section>

          {collabReport && (
            <section className="panel" style={{ gridColumn: "1 / -1" }}>
              <div className="panel-heading">
                <h2>Multi-Agent Collaborative Security Report ({collabReport.target})</h2>
                <p>Consolidated by {collabReport.consolidated_by} • Audited by {collabReport.audited_by}</p>
              </div>
              {(collabReport.agent_contributions || []).map((c: any, idx: number) => (
                <div key={idx} className="list-row">
                  <div>
                    <strong>Source: {c.source_agent_id}</strong> — {c.step_description}
                    <pre style={{ fontSize: "11px", marginTop: "4px" }}>{JSON.stringify(c.data || c.summary, null, 2)}</pre>
                  </div>
                  <span className="badge">{c.status}</span>
                </div>
              ))}
            </section>
          )}
        </div>
      )}

      {activeTab === "library" && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Autonomous Workflow Builder</h2>
              <p>Create scheduled or event-driven workflows from verified templates.</p>
            </div>
            <form onSubmit={handleCreateWorkflow} className="form-grid">
              <label>
                Workflow Name
                <input required value={wfName} onChange={e => setWfName(e.target.value)} />
              </label>
              <label>
                Template
                <select value={wfTemplate} onChange={e => setWfTemplate(e.target.value)}>
                  {templates.map((tpl: any) => (
                    <option key={tpl.template_key} value={tpl.template_key}>{tpl.name}</option>
                  ))}
                </select>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <input type="checkbox" checked={wfConsent} onChange={e => setWfConsent(e.target.checked)} />
                Grant Explicit Activation Consent
              </label>
              <button className="primary-button" type="submit">
                <Plus size={14} /> Save Workflow
              </button>
            </form>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Configured Automations & Workflows</h2>
              <p>Enable, pause, or run existing workflows</p>
            </div>
            {workflows.length === 0 && <p className="muted">No workflows created yet.</p>}
            {workflows.map((wf: any) => (
              <div key={wf.workflow_id} className="card" style={{ marginBottom: "10px", padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{wf.name}</strong>
                  <span className="badge">{wf.enabled ? (wf.paused ? "PAUSED" : "ENABLED") : "DISABLED"}</span>
                </div>
                <small className="muted">{wf.description}</small>
                <div style={{ display: "flex", gap: "6px", marginTop: "8px" }}>
                  <button
                    className="secondary-button"
                    onClick={() => toggleAutonomousWorkflow(wf.workflow_id, { enabled: !wf.enabled, user_consent: true }).then(() => loadDashboard())}
                  >
                    {wf.enabled ? "Disable" : "Enable (Consent)"}
                  </button>
                  <button
                    className="primary-button"
                    onClick={() => runAutonomousWorkflow(wf.workflow_id).then(res => { setNotice(`Workflow run: ${res.status}`); loadDashboard(); })}
                  >
                    <Play size={12} /> Run Now
                  </button>
                </div>
              </div>
            ))}
          </section>
        </div>
      )}

      {activeTab === "agents" && (
        <section className="panel">
          <div className="panel-heading">
            <h2>Registered Specialized Agents</h2>
            <p>Health status, verified capabilities, permissions, and last activity</p>
          </div>
          <div className="grid-two">
            {agents.map((ag: any) => (
              <div key={ag.id} className="card" style={{ padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong>{ag.name}</strong>
                  <span className="badge">{ag.health_status} • {ag.enabled ? "ENABLED" : "DISABLED"}</span>
                </div>
                <small className="muted">ID: {ag.id} • Role: {ag.role}</small>
                <div style={{ marginTop: "6px", fontSize: "12px" }}>
                  <strong>Capabilities:</strong> {(ag.capabilities || []).join(", ") || "Standard"}
                </div>
                <div style={{ marginTop: "4px", fontSize: "12px" }}>
                  <strong>Last Activity:</strong> {ag.last_activity || "Never"}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {activeTab === "notifications" && (
        <div className="grid-two">
          <section className="panel">
            <div className="panel-heading">
              <h2>Opt-In Proactive Monitoring Rules</h2>
              <p>Categories remain disabled until you explicitly consent and activate them.</p>
            </div>
            <form onSubmit={handleCreateRule} className="form-grid">
              <label>
                Category
                <select value={monCat} onChange={e => setMonCat(e.target.value)}>
                  <option value="SECURITY_ADVISORY">Cybersecurity Advisories</option>
                  <option value="OVERDUE_TASK">Overdue Scheduled Tasks</option>
                  <option value="APPROACHING_MEETING">Approaching Meetings</option>
                  <option value="SOFTWARE_UPDATE">Software Updates</option>
                  <option value="SERVICE_HEALTH">Monitored Service Health</option>
                  <option value="FOLLOW_UP_DUE">Follow-Up Due</option>
                </select>
              </label>
              <label>
                Rule Label
                <input required value={monTitle} onChange={e => setMonTitle(e.target.value)} />
              </label>
              <label>
                Check Frequency (Minutes)
                <input type="number" min={5} max={1440} value={monFreq} onChange={e => setMonFreq(Number(e.target.value))} />
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <input type="checkbox" checked={monConsent} onChange={e => setMonConsent(e.target.checked)} />
                Explicit Opt-In Consent for Proactive Monitoring
              </label>
              <div style={{ display: "flex", gap: "8px" }}>
                <button className="primary-button" type="submit"><Plus size={14} /> Add Monitor Rule</button>
                <button className="secondary-button" type="button" onClick={() => evaluateProactiveRules(true).then(() => loadDashboard())}>
                  Evaluate Active Rules Now
                </button>
              </div>
            </form>

            <div style={{ marginTop: "14px" }}>
              {rules.map((r: any) => (
                <div key={r.rule_id} className="list-row">
                  <span>{r.title} ({r.category}, every {r.frequency_minutes}m)</span>
                  <button
                    className="secondary-button"
                    onClick={() => toggleProactiveMonitorRule(r.rule_id, { paused: !r.paused, user_consent: true }).then(() => loadDashboard())}
                  >
                    {r.paused ? "Resume" : "Pause"}
                  </button>
                </div>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="panel-heading">
              <h2>Proactive Alerts & Explanations</h2>
              <p>Shows exact justification and quiet-hours deferral state.</p>
            </div>
            {alerts.length === 0 && <p className="muted">No proactive alerts recorded yet.</p>}
            {alerts.map((al: any) => (
              <div key={al.alert_id} className="card" style={{ marginBottom: "10px", padding: "12px" }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}>
                  <strong><ShieldAlert size={13} /> {al.title}</strong>
                  <span className="badge">{al.quiet_hours_deferred ? "QUIET DEFERRED" : al.severity}</span>
                </div>
                <p style={{ fontSize: "13px", margin: "6px 0" }}>{al.summary}</p>
                <small className="muted">Why generated: {al.explanation}</small>
                <div style={{ marginTop: "8px" }}>
                  {!al.acknowledged ? (
                    <button className="secondary-button" onClick={() => ackProactiveAlert(al.alert_id).then(() => loadDashboard())}>
                      <CheckCircle2 size={12} /> Acknowledge
                    </button>
                  ) : (
                    <span className="badge">Acknowledged</span>
                  )}
                </div>
              </div>
            ))}
          </section>
        </div>
      )}

      {activeTab === "personalization" && prefsDraft && (
        <section className="panel">
          <div className="panel-heading">
            <h2>User-Controlled Personalization & Quiet Hours</h2>
            <p>No credentials or sensitive personal attributes are ever stored. Toggle personalization off cleanly anytime.</p>
          </div>
          <form onSubmit={handleSavePrefs} className="form-grid">
            <label style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <input
                type="checkbox"
                checked={!!prefsDraft.personalization_enabled}
                onChange={e => setPrefsDraft({ ...prefsDraft, personalization_enabled: e.target.checked })}
              />
              Enable Personalization (Master Control)
            </label>
            <label>
              Preferred Language
              <select value={prefsDraft.preferred_language} onChange={e => setPrefsDraft({ ...prefsDraft, preferred_language: e.target.value })}>
                <option value="auto">Auto Detect</option>
                <option value="en">English</option>
                <option value="hi">Hindi</option>
                <option value="mr">Marathi</option>
                <option value="hinglish">Hinglish</option>
              </select>
            </label>
            <label>
              Response Style
              <select value={prefsDraft.response_style} onChange={e => setPrefsDraft({ ...prefsDraft, response_style: e.target.value })}>
                <option value="concise">Concise</option>
                <option value="balanced">Balanced</option>
                <option value="detailed">Detailed</option>
                <option value="technical">Technical</option>
              </select>
            </label>
            <label>
              Preferred AI Provider
              <select value={prefsDraft.preferred_ai_provider} onChange={e => setPrefsDraft({ ...prefsDraft, preferred_ai_provider: e.target.value })}>
                <option value="auto">Auto Hybrid</option>
                <option value="local">Local Ollama Only</option>
                <option value="online">Online Cloud Provider</option>
              </select>
            </label>
            <label>
              Preferred Model
              <input value={prefsDraft.preferred_model} onChange={e => setPrefsDraft({ ...prefsDraft, preferred_model: e.target.value })} />
            </label>
            <label>
              Quiet Hours Start (HH:MM)
              <input value={prefsDraft.quiet_hours_start} onChange={e => setPrefsDraft({ ...prefsDraft, quiet_hours_start: e.target.value })} />
            </label>
            <label>
              Quiet Hours End (HH:MM)
              <input value={prefsDraft.quiet_hours_end} onChange={e => setPrefsDraft({ ...prefsDraft, quiet_hours_end: e.target.value })} />
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <input
                type="checkbox"
                checked={!!prefsDraft.notification_prefs?.quiet_hours_enabled}
                onChange={e => setPrefsDraft({
                  ...prefsDraft,
                  notification_prefs: { ...(prefsDraft.notification_prefs || {}), quiet_hours_enabled: e.target.checked }
                })}
              />
              Enforce Quiet Hours Deferral
            </label>
            <label>
              User Goals (Add Goal)
              <div style={{ display: "flex", gap: "6px" }}>
                <input
                  placeholder="e.g. Zero critical endpoint vulnerabilities"
                  value={newGoal}
                  onChange={e => setNewGoal(e.target.value)}
                />
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => {
                    if (newGoal.trim()) {
                      setPrefsDraft({ ...prefsDraft, user_goals: [...(prefsDraft.user_goals || []), newGoal.trim()] });
                      setNewGoal("");
                    }
                  }}
                >
                  Add
                </button>
              </div>
              <small className="muted">{(prefsDraft.user_goals || []).join(" • ") || "No active goals configured."}</small>
            </label>
            <div style={{ display: "flex", gap: "8px" }}>
              <button className="primary-button" type="submit">Save Personalization</button>
              <button
                className="secondary-button"
                type="button"
                onClick={() => resetPersonalizationProfile().then(() => { setNotice("Personalization reset to defaults."); loadDashboard(); })}
              >
                Reset Defaults
              </button>
            </div>
          </form>
        </section>
      )}

      {activeTab === "audit" && (
        <section className="panel">
          <div className="panel-heading">
            <h2>Autonomous Audit & Workflow Execution History</h2>
            <p>Cryptographic audit records, workflow runs, and approval enforcement decisions</p>
          </div>
          {workflowRuns.length > 0 && (
            <div style={{ marginBottom: "14px" }}>
              <h3>Recent Workflow Runs</h3>
              {workflowRuns.map((wr: any) => (
                <div key={wr.run_id} className="list-row">
                  <span>{wr.run_id} (Workflow {wr.workflow_id})</span>
                  <span className="badge">{wr.status} • {wr.started_at}</span>
                </div>
              ))}
            </div>
          )}
          <h3>AgentShield Audit Trail</h3>
          {auditHistory.map((log: any) => (
            <div key={log.id} className="list-row">
              <span><strong>{log.action}</strong> — {log.resource} (by {log.actor})</span>
              <small className="muted">{log.created_at}</small>
            </div>
          ))}
        </section>
      )}
    </div>
  );
};
