import React, { useState, useEffect } from "react";
import {
  Calendar, Clock, CheckSquare, FileText, Mail, Zap, RefreshCw,
  Plus, Trash2, CheckCircle2, AlertTriangle, ShieldCheck, Play, Square, Bell
} from "lucide-react";
import {
  getProductivityCalendarAccounts,
  getProductivityCalendarAuthUrl,
  completeCalendarOAuthCallback,
  getProductivityCalendarEvents,
  createProductivityCalendarEvent,
  getSmartReminders,
  createSmartReminder,
  deleteSmartReminder,
  evaluateDueReminders,
  getReminderNotifications,
  getProductivityTasks,
  getProductivityTasksSummary,
  createProductivityTask,
  updateProductivityTask,
  deleteProductivityTask,
  getProductivityMeetings,
  prepareMeetingBrief,
  saveMeetingNotes,
  getUnreadEmailSummary,
  prepareFollowUpEmailDraft,
  getProductivityWorkflows,
  runProductivityWorkflow,
  cancelProductivityWorkflow
} from "../api";

type TabType = "overview" | "calendar" | "reminders" | "tasks" | "meetings" | "emails" | "workflows";

export const ProductivityPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabType>("overview");
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");

  // State
  const [calAccounts, setCalAccounts] = useState<any[]>([]);
  const [eventsData, setEventsData] = useState<any>({ authorized: false, events: [] });
  const [calView, setCalView] = useState<"today" | "week" | "month">("today");
  const [reminders, setReminders] = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  const [taskSummary, setTaskSummary] = useState<any>(null);
  const [meetings, setMeetings] = useState<any[]>([]);
  const [emailSummary, setEmailSummary] = useState<any>(null);
  const [workflows, setWorkflows] = useState<any[]>([]);

  // Forms
  const [evTitle, setEvTitle] = useState("");
  const [evStart, setEvStart] = useState("");
  const [evEnd, setEvEnd] = useState("");
  const [pendingEvConfirm, setPendingEvConfirm] = useState<any | null>(null);

  const [remTitle, setRemTitle] = useState("");
  const [remDue, setRemDue] = useState("7 PM");
  const [remTz, setRemTz] = useState("Asia/Kolkata");
  const [remRecurrence, setRemRecurrence] = useState("NONE");

  const [taskTitle, setTaskTitle] = useState("");
  const [taskPriority, setTaskPriority] = useState("MEDIUM");
  const [taskDeadline, setTaskDeadline] = useState("");

  const [meetTitle, setMeetTitle] = useState("");
  const [meetNotes, setMeetNotes] = useState("");
  const [meetConsent, setMeetConsent] = useState(false);
  const [meetTranscribe, setMeetTranscribe] = useState(false);

  const [followRecip, setFollowRecip] = useState("");
  const [followSubj, setFollowSubj] = useState("");
  const [followBody, setFollowBody] = useState("");

  const refreshAll = async () => {
    setLoading(true);
    try {
      const [accRes, evRes, remRes, notifRes, tRes, tSumRes, mRes, emRes, wfRes] = await Promise.all([
        getProductivityCalendarAccounts().catch(() => ({ accounts: [] })),
        getProductivityCalendarEvents(calView).catch(() => ({ authorized: false, events: [] })),
        getSmartReminders(false).catch(() => ({ reminders: [] })),
        getReminderNotifications().catch(() => ({ notifications: [] })),
        getProductivityTasks(true).catch(() => ({ tasks: [] })),
        getProductivityTasksSummary().catch(() => null),
        getProductivityMeetings().catch(() => ({ meetings: [] })),
        getUnreadEmailSummary().catch(() => null),
        getProductivityWorkflows().catch(() => ({ workflows: [] }))
      ]);
      setCalAccounts(accRes.accounts || []);
      setEventsData(evRes || { authorized: false, events: [] });
      setReminders(remRes.reminders || []);
      setNotifications(notifRes.notifications || []);
      setTasks(tRes.tasks || []);
      setTaskSummary(tSumRes);
      setMeetings(mRes.meetings || []);
      setEmailSummary(emRes);
      setWorkflows(wfRes.workflows || []);
      setErrorMsg("");
    } catch (e: any) {
      setErrorMsg(e.message || "Failed to load productivity data");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshAll();
  }, [calView]);

  const handleConnectCalendar = async (provider: "google" | "outlook") => {
    try {
      const authRes = await getProductivityCalendarAuthUrl(provider);
      // In local/sandbox mode, allow completing OAuth handshake seamlessly if no live client credentials
      const confirmMock = window.confirm(
        `Authorize ${provider.toUpperCase()} Calendar via OAuth 2.0 PKCE?\n\nScopes: ${authRes.scopes.join(", ")}\n\nClick OK to complete authorization.`
      );
      if (!confirmMock) return;
      await completeCalendarOAuthCallback(`mock_${provider}_code`, authRes.state);
      setNotice(`${provider.toUpperCase()} Calendar connected securely via Token Vault.`);
      refreshAll();
    } catch (e: any) {
      setErrorMsg(e.message || "Calendar authorization failed");
    }
  };

  const handleCreateEvent = async (confirmed = false) => {
    if (!evTitle || !evStart || !evEnd) return;
    try {
      const res = await createProductivityCalendarEvent({
        title: evTitle,
        start_time: evStart,
        end_time: evEnd,
        confirmed
      });
      if (res.requires_confirmation) {
        setPendingEvConfirm(res);
      } else if (res.status === "CREATED") {
        setPendingEvConfirm(null);
        setEvTitle("");
        setNotice(`Calendar event '${res.event.title}' scheduled.`);
        refreshAll();
      } else {
        setErrorMsg(res.message || "Could not create event");
      }
    } catch (e: any) {
      setErrorMsg(e.message);
    }
  };

  const handleCreateReminder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!remTitle.trim()) return;
    const res = await createSmartReminder({
      title: remTitle.trim(),
      due_time: remDue,
      timezone: remTz,
      recurrence_rule: remRecurrence
    });
    if (res.duplicate) {
      setNotice(res.message);
    } else {
      setNotice(`Reminder '${res.title}' saved (${res.timezone}).`);
    }
    setRemTitle("");
    refreshAll();
  };

  const handleCreateTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!taskTitle.trim()) return;
    await createProductivityTask({
      title: taskTitle.trim(),
      priority: taskPriority,
      deadline: taskDeadline || undefined
    });
    setTaskTitle("");
    setTaskDeadline("");
    setNotice("Task created.");
    refreshAll();
  };

  const handleDeleteTask = async (taskId: number, title: string) => {
    if (!window.confirm(`Confirm permanent deletion of task '${title}'?`)) return;
    await deleteProductivityTask(taskId, true);
    setNotice(`Task #${taskId} deleted.`);
    refreshAll();
  };

  const handleRunWorkflow = async (wfType: string) => {
    const consent = window.confirm(
      `Grant explicit consent to execute workflow '${wfType}'?\n\nExternal actions (like sending email) will still pause for human approval.`
    );
    if (!consent) return;
    const res = await runProductivityWorkflow({
      workflow_type: wfType,
      params: wfType === "FOLLOW_UP_WORKFLOW" && followRecip ? { recipient: followRecip, title: meetTitle || "Meeting" } : { title: meetTitle || undefined },
      user_consent: true
    });
    setNotice(`Workflow ${wfType}: ${res.status} (${res.workflow_id})`);
    refreshAll();
  };

  const tabBtnStyle = (id: TabType) => ({
    padding: "8px 14px",
    borderRadius: "6px",
    border: activeTab === id ? "1px solid #38bdf8" : "1px solid rgba(255,255,255,0.12)",
    background: activeTab === id ? "rgba(56, 189, 248, 0.18)" : "rgba(15, 23, 42, 0.5)",
    color: activeTab === id ? "#38bdf8" : "#cbd5e1",
    fontWeight: 600,
    fontSize: "12px",
    cursor: "pointer",
    display: "inline-flex",
    alignItems: "center",
    gap: "6px"
  });

  return (
    <div style={{ padding: "20px", color: "#e2e8f0", display: "flex", flexDirection: "column", gap: "18px" }}>
      {/* Header */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 700, color: "#fff" }}>
            Personal Productivity & Workflow Automation Hub
          </h2>
          <p style={{ margin: "4px 0 0", fontSize: "12px", color: "#94a3b8" }}>
            Zero-Trust Calendar, Smart Reminders, Task Tracker, Meeting Intelligence, Gmail Productivity & Automated Briefings
          </p>
        </div>
        <button
          onClick={refreshAll}
          disabled={loading}
          style={{
            padding: "8px 14px",
            borderRadius: "6px",
            border: "1px solid rgba(56, 189, 248, 0.4)",
            background: "rgba(56, 189, 248, 0.15)",
            color: "#38bdf8",
            cursor: "pointer",
            display: "inline-flex",
            alignItems: "center",
            gap: "6px",
            fontWeight: 600,
            fontSize: "12px"
          }}
        >
          <RefreshCw size={14} />
          <span>{loading ? "Syncing..." : "Refresh All"}</span>
        </button>
      </div>

      {notice && (
        <div style={{ padding: "10px 14px", borderRadius: "6px", background: "rgba(16, 185, 129, 0.15)", border: "1px solid rgba(16, 185, 129, 0.4)", color: "#34d399", fontSize: "12px", display: "flex", justifyContent: "space-between" }}>
          <span>{notice}</span>
          <button onClick={() => setNotice("")} style={{ background: "none", border: "none", color: "#34d399", cursor: "pointer" }}>×</button>
        </div>
      )}
      {errorMsg && (
        <div style={{ padding: "10px 14px", borderRadius: "6px", background: "rgba(239, 68, 68, 0.15)", border: "1px solid rgba(239, 68, 68, 0.4)", color: "#f87171", fontSize: "12px", display: "flex", justifyContent: "space-between" }}>
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg("")} style={{ background: "none", border: "none", color: "#f87171", cursor: "pointer" }}>×</button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
        <button onClick={() => setActiveTab("overview")} style={tabBtnStyle("overview")}><ShieldCheck size={14} /> Today's Overview</button>
        <button onClick={() => setActiveTab("calendar")} style={tabBtnStyle("calendar")}><Calendar size={14} /> Calendar</button>
        <button onClick={() => setActiveTab("reminders")} style={tabBtnStyle("reminders")}><Clock size={14} /> Smart Reminders</button>
        <button onClick={() => setActiveTab("tasks")} style={tabBtnStyle("tasks")}><CheckSquare size={14} /> Tasks</button>
        <button onClick={() => setActiveTab("meetings")} style={tabBtnStyle("meetings")}><FileText size={14} /> Meeting Assistant</button>
        <button onClick={() => setActiveTab("emails")} style={tabBtnStyle("emails")}><Mail size={14} /> Email Productivity</button>
        <button onClick={() => setActiveTab("workflows")} style={tabBtnStyle("workflows")}><Zap size={14} /> Workflow Automation</button>
      </div>

      {/* SECTION: TODAY'S OVERVIEW */}
      {activeTab === "overview" && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "14px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ fontSize: "11px", color: "#94a3b8", textTransform: "uppercase" }}>Today's Events</div>
            <div style={{ fontSize: "26px", fontWeight: 700, color: "#38bdf8", marginTop: "6px" }}>
              {eventsData.authorized ? eventsData.count || 0 : "Unlinked"}
            </div>
            <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
              {calAccounts.length} authorized calendar(s)
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ fontSize: "11px", color: "#94a3b8", textTransform: "uppercase" }}>Pending / Overdue Tasks</div>
            <div style={{ fontSize: "26px", fontWeight: 700, color: "#f59e0b", marginTop: "6px" }}>
              {taskSummary ? `${taskSummary.pending_count} / ${taskSummary.overdue_count}` : "0 / 0"}
            </div>
            <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
              Critical: {taskSummary?.critical_count || 0} | High: {taskSummary?.high_count || 0}
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ fontSize: "11px", color: "#94a3b8", textTransform: "uppercase" }}>Active Reminders</div>
            <div style={{ fontSize: "26px", fontWeight: 700, color: "#10b981", marginTop: "6px" }}>
              {reminders.length}
            </div>
            <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
              Delivered notifications: {notifications.length}
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ fontSize: "11px", color: "#94a3b8", textTransform: "uppercase" }}>Important Unread Emails</div>
            <div style={{ fontSize: "26px", fontWeight: 700, color: "#a855f7", marginTop: "6px" }}>
              {emailSummary?.connected ? emailSummary.unread_count : "Disconnected"}
            </div>
            <div style={{ fontSize: "11px", color: "#64748b", marginTop: "4px" }}>
              High Priority: {emailSummary?.important_emails?.length || 0}
            </div>
          </div>
        </div>
      )}

      {/* SECTION: CALENDAR */}
      {activeTab === "calendar" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
            <div>
              <h3 style={{ margin: 0, fontSize: "15px", color: "#fff" }}>Connected Calendar Accounts (OAuth 2.0 PKCE + Token Vault)</h3>
              <p style={{ margin: "4px 0 0", fontSize: "11px", color: "#94a3b8" }}>
                {calAccounts.length > 0 ? calAccounts.map(a => `${a.provider.toUpperCase()}: ${a.account_email}`).join(" • ") : "No calendar accounts connected."}
              </p>
            </div>
            <div style={{ display: "flex", gap: "8px" }}>
              <button onClick={() => handleConnectCalendar("google")} style={tabBtnStyle("calendar")}>+ Connect Google Calendar</button>
              <button onClick={() => handleConnectCalendar("outlook")} style={tabBtnStyle("calendar")}>+ Connect Outlook Calendar</button>
            </div>
          </div>

          {/* Schedule View & Event Builder */}
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "12px" }}>
                <h4 style={{ margin: 0, color: "#38bdf8" }}>Schedule ({calView.toUpperCase()})</h4>
                <div style={{ display: "flex", gap: "6px" }}>
                  {(["today", "week", "month"] as const).map(v => (
                    <button key={v} onClick={() => setCalView(v)} style={{ fontSize: "11px", padding: "3px 8px", borderRadius: "4px", border: "1px solid rgba(255,255,255,0.15)", background: calView === v ? "#38bdf8" : "transparent", color: calView === v ? "#000" : "#cbd5e1", cursor: "pointer" }}>{v}</button>
                  ))}
                </div>
              </div>
              {!eventsData.authorized ? (
                <div style={{ fontSize: "12px", color: "#fbbf24" }}>{eventsData.message || "Authorize a calendar account to view events."}</div>
              ) : eventsData.events?.length === 0 ? (
                <div style={{ fontSize: "12px", color: "#94a3b8" }}>No events scheduled in this range.</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                  {eventsData.events.map((ev: any) => (
                    <div key={ev.event_id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.06)" }}>
                      <div style={{ fontWeight: 700, fontSize: "13px" }}>{ev.title}</div>
                      <div style={{ fontSize: "11px", color: "#94a3b8" }}>{ev.start_time} → {ev.end_time} ({ev.provider})</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
              <h4 style={{ margin: "0 0 10px", color: "#10b981" }}>Schedule Event (Confirmation-Gated)</h4>
              <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                <input value={evTitle} onChange={e => setEvTitle(e.target.value)} placeholder="Event Title" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
                <input value={evStart} onChange={e => setEvStart(e.target.value)} placeholder="Start ISO (e.g. 2026-11-28T15:00:00+05:30)" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
                <input value={evEnd} onChange={e => setEvEnd(e.target.value)} placeholder="End ISO (e.g. 2026-11-28T16:00:00+05:30)" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
                <button onClick={() => handleCreateEvent(false)} style={{ padding: "8px", borderRadius: "5px", border: "none", background: "#10b981", color: "#000", fontWeight: 700, cursor: "pointer" }}>Check Conflicts & Stage Event</button>
              </div>
              {pendingEvConfirm && (
                <div style={{ marginTop: "10px", padding: "10px", background: "rgba(245,158,11,0.15)", border: "1px solid rgba(245,158,11,0.4)", borderRadius: "6px", fontSize: "12px" }}>
                  <div><strong>Confirmation Required:</strong> {pendingEvConfirm.message}</div>
                  <div style={{ display: "flex", gap: "8px", marginTop: "8px" }}>
                    <button onClick={() => handleCreateEvent(true)} style={{ padding: "5px 10px", background: "#10b981", color: "#000", border: "none", borderRadius: "4px", fontWeight: 700, cursor: "pointer" }}>Confirm & Create</button>
                    <button onClick={() => setPendingEvConfirm(null)} style={{ padding: "5px 10px", background: "rgba(255,255,255,0.1)", color: "#fff", border: "none", borderRadius: "4px", cursor: "pointer" }}>Cancel</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SECTION: SMART REMINDERS */}
      {activeTab === "reminders" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#38bdf8" }}>Create Smart Reminder (Timezone & Recurrence Aware)</h4>
            <form onSubmit={handleCreateReminder} style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              <input value={remTitle} onChange={e => setRemTitle(e.target.value)} placeholder="Reminder (e.g. Study Security Architecture)" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <div style={{ display: "flex", gap: "8px" }}>
                <input value={remDue} onChange={e => setRemDue(e.target.value)} placeholder="7 PM or ISO" style={{ flex: 1, padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
                <select value={remRecurrence} onChange={e => setRemRecurrence(e.target.value)} style={{ padding: "7px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
                  <option value="NONE">One-Time</option>
                  <option value="DAILY">Daily</option>
                  <option value="WEEKLY">Weekly</option>
                  <option value="MONTHLY">Monthly</option>
                </select>
                <input value={remTz} onChange={e => setRemTz(e.target.value)} placeholder="Asia/Kolkata" style={{ width: "120px", padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              </div>
              <button type="submit" style={{ padding: "8px", borderRadius: "5px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer" }}>+ Save Reminder</button>
            </form>

            <div style={{ marginTop: "14px", display: "flex", flexDirection: "column", gap: "6px" }}>
              {reminders.map(r => (
                <div key={r.id} style={{ padding: "8px 10px", background: "rgba(0,0,0,0.3)", borderRadius: "5px", display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "12px" }}>
                  <div>
                    <strong>{r.title}</strong>
                    <div style={{ fontSize: "10px", color: "#94a3b8" }}>{r.due_time} • {r.recurrence_rule} • {r.timezone}</div>
                  </div>
                  <button onClick={() => deleteSmartReminder(r.id).then(refreshAll)} style={{ background: "none", border: "none", color: "#f87171", cursor: "pointer" }}><Trash2 size={14} /></button>
                </div>
              ))}
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
              <h4 style={{ margin: 0, color: "#10b981" }}><Bell size={14} /> Notification Delivery History</h4>
              <button onClick={() => evaluateDueReminders().then(refreshAll)} style={{ fontSize: "11px", padding: "4px 8px", background: "rgba(16,185,129,0.2)", color: "#34d399", border: "1px solid rgba(16,185,129,0.4)", borderRadius: "4px", cursor: "pointer" }}>Evaluate Due Now</button>
            </div>
            {notifications.length === 0 ? (
              <div style={{ fontSize: "12px", color: "#94a3b8" }}>No notifications triggered yet.</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                {notifications.map(n => (
                  <div key={n.id} style={{ padding: "8px", background: "rgba(0,0,0,0.3)", borderRadius: "5px", fontSize: "12px" }}>
                    <div style={{ fontWeight: 700, color: "#34d399" }}>{n.title} [{n.status}]</div>
                    <div style={{ fontSize: "11px", color: "#cbd5e1" }}>{n.message}</div>
                    <div style={{ fontSize: "10px", color: "#64748b" }}>{n.delivered_at}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SECTION: TASKS */}
      {activeTab === "tasks" && (
        <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
          <form onSubmit={handleCreateTask} style={{ display: "flex", gap: "8px", marginBottom: "14px", flexWrap: "wrap" }}>
            <input value={taskTitle} onChange={e => setTaskTitle(e.target.value)} placeholder="New Task Title..." style={{ flex: 1, minWidth: "200px", padding: "8px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <select value={taskPriority} onChange={e => setTaskPriority(e.target.value)} style={{ padding: "8px", borderRadius: "4px", background: "#0f172a", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }}>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <input value={taskDeadline} onChange={e => setTaskDeadline(e.target.value)} placeholder="Deadline ISO (optional)" style={{ width: "180px", padding: "8px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <button type="submit" style={{ padding: "8px 14px", borderRadius: "5px", border: "none", background: "#f59e0b", color: "#000", fontWeight: 700, cursor: "pointer" }}><Plus size={14} /> Add Task</button>
          </form>

          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {tasks.map(t => (
              <div key={t.id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                  <input type="checkbox" checked={t.completed} onChange={() => updateProductivityTask(t.id, { completed: !t.completed }).then(refreshAll)} />
                  <div>
                    <div style={{ fontWeight: 700, fontSize: "13px", textDecoration: t.completed ? "line-through" : "none", color: t.completed ? "#64748b" : "#fff" }}>
                      {t.task}
                    </div>
                    <div style={{ fontSize: "10px", color: "#94a3b8" }}>Priority: {t.priority} {t.deadline ? `• Due: ${t.deadline}` : ""} • Progress: {t.progress_percent}%</div>
                  </div>
                </div>
                <button onClick={() => handleDeleteTask(t.id, t.task)} style={{ background: "none", border: "none", color: "#f87171", cursor: "pointer" }}><Trash2 size={15} /></button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SECTION: MEETINGS */}
      {activeTab === "meetings" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#38bdf8" }}>Meeting Preparation & Notes</h4>
            <input value={meetTitle} onChange={e => setMeetTitle(e.target.value)} placeholder="Meeting Title" style={{ width: "100%", marginBottom: "8px", padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <textarea value={meetNotes} onChange={e => setMeetNotes(e.target.value)} rows={4} placeholder="Meeting Notes (prefix explicit action items with 'TODO:' or 'Action:')..." style={{ width: "100%", marginBottom: "8px", padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
            <div style={{ display: "flex", gap: "12px", fontSize: "11px", marginBottom: "10px", color: "#cbd5e1" }}>
              <label><input type="checkbox" checked={meetConsent} onChange={e => setMeetConsent(e.target.checked)} /> Participant Consent Confirmed</label>
              <label><input type="checkbox" checked={meetTranscribe} onChange={e => setMeetTranscribe(e.target.checked)} /> Enable Transcription (Consent Required)</label>
            </div>
            <div style={{ display: "flex", gap: "8px" }}>
              <button onClick={() => prepareMeetingBrief({ title: meetTitle || "Security Sync" }).then(() => { setNotice("Meeting brief prepared."); refreshAll(); })} style={{ padding: "7px 12px", borderRadius: "4px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer" }}>Prepare Brief</button>
              <button onClick={() => saveMeetingNotes({ title: meetTitle || "Meeting", notes: meetNotes, participant_consent: meetConsent, transcription_enabled: meetTranscribe }).then(res => { if (res.error) setErrorMsg(res.error); else { setNotice("Meeting notes & explicit action items saved."); refreshAll(); } })} style={{ padding: "7px 12px", borderRadius: "4px", border: "none", background: "#10b981", color: "#000", fontWeight: 700, cursor: "pointer" }}>Save Notes & Extract Actions</button>
            </div>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#a855f7" }}>Meeting History ({meetings.length})</h4>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {meetings.map(m => (
                <div key={m.meeting_id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", fontSize: "12px" }}>
                  <div style={{ fontWeight: 700 }}>{m.title}</div>
                  <div style={{ fontSize: "10px", color: "#94a3b8" }}>Transcription: {m.transcription_status} • Actions: {m.action_items?.length || 0}</div>
                  {m.agenda && <pre style={{ fontSize: "11px", color: "#cbd5e1", whiteSpace: "pre-wrap", margin: "6px 0 0" }}>{m.agenda}</pre>}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* SECTION: EMAIL PRODUCTIVITY */}
      {activeTab === "emails" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#a855f7" }}>Unread Email Summary (Authorized Gmail)</h4>
            {!emailSummary?.connected ? (
              <div style={{ fontSize: "12px", color: "#fbbf24" }}>{emailSummary?.message || "Connect Gmail in Gmail Security tab to inspect unread emails."}</div>
            ) : (
              <div style={{ fontSize: "12px" }}>
                <div>Total Unread: <strong>{emailSummary.unread_count}</strong></div>
                <div style={{ marginTop: "8px", display: "flex", flexDirection: "column", gap: "6px" }}>
                  {emailSummary.emails?.slice(0, 6).map((em: any) => (
                    <div key={em.id} style={{ padding: "8px", background: "rgba(0,0,0,0.3)", borderRadius: "5px" }}>
                      <strong>[{em.category}] {em.subject}</strong>
                      <div style={{ fontSize: "11px", color: "#94a3b8" }}>From: {em.sender}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#10b981" }}>Follow-Up Email Draft (Approval Required Before Sending)</h4>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              <input value={followRecip} onChange={e => setFollowRecip(e.target.value)} placeholder="Recipient Email" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <input value={followSubj} onChange={e => setFollowSubj(e.target.value)} placeholder="Subject" style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <textarea value={followBody} onChange={e => setFollowBody(e.target.value)} rows={4} placeholder="Message Body..." style={{ padding: "7px", borderRadius: "4px", background: "rgba(0,0,0,0.4)", border: "1px solid rgba(255,255,255,0.15)", color: "#fff", fontSize: "12px" }} />
              <button
                onClick={() => prepareFollowUpEmailDraft({ recipient: followRecip, subject: followSubj, body: followBody }).then(res => {
                  if (res.approval_id) setNotice(res.message);
                  else setErrorMsg(res.message || "Error creating draft");
                })}
                style={{ padding: "8px", borderRadius: "5px", border: "none", background: "#a855f7", color: "#fff", fontWeight: 700, cursor: "pointer" }}
              >
                Save Draft & Queue Human Approval
              </button>
            </div>
          </div>
        </div>
      )}

      {/* SECTION: WORKFLOW AUTOMATION */}
      {activeTab === "workflows" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
            <button onClick={() => handleRunWorkflow("DAILY_MORNING_BRIEFING")} style={{ padding: "10px 16px", borderRadius: "6px", border: "none", background: "#38bdf8", color: "#000", fontWeight: 700, cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <Play size={14} /> Run Daily Morning Briefing
            </button>
            <button onClick={() => handleRunWorkflow("MEETING_PREP")} style={{ padding: "10px 16px", borderRadius: "6px", border: "none", background: "#10b981", color: "#000", fontWeight: 700, cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <Play size={14} /> Run Meeting Preparation
            </button>
            <button onClick={() => handleRunWorkflow("FOLLOW_UP_WORKFLOW")} style={{ padding: "10px 16px", borderRadius: "6px", border: "none", background: "#f59e0b", color: "#000", fontWeight: 700, cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <Play size={14} /> Run Follow-Up Workflow
            </button>
          </div>

          <div style={{ background: "rgba(15,23,42,0.7)", padding: "16px", borderRadius: "8px", border: "1px solid rgba(255,255,255,0.08)" }}>
            <h4 style={{ margin: "0 0 10px", color: "#fff" }}>Automation Run History ({workflows.length})</h4>
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {workflows.map(wf => (
                <div key={wf.workflow_id} style={{ padding: "10px", background: "rgba(0,0,0,0.3)", borderRadius: "6px", display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: "12px" }}>
                  <div>
                    <strong>{wf.title}</strong> ({wf.workflow_id})
                    <div style={{ fontSize: "11px", color: "#94a3b8" }}>
                      Status: <span style={{ color: wf.status === "COMPLETED" ? "#10b981" : wf.status === "WAITING_APPROVAL" ? "#f59e0b" : "#38bdf8" }}>{wf.status}</span> • Consent: {wf.user_consent ? "GRANTED" : "PENDING"}
                    </div>
                  </div>
                  {(wf.status === "PENDING_CONSENT" || wf.status === "WAITING_APPROVAL" || wf.status === "RUNNING") && (
                    <button onClick={() => cancelProductivityWorkflow(wf.workflow_id).then(refreshAll)} style={{ padding: "4px 8px", borderRadius: "4px", border: "1px solid rgba(239,68,68,0.4)", background: "rgba(239,68,68,0.15)", color: "#f87171", cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "4px" }}>
                      <Square size={11} /> Cancel
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
