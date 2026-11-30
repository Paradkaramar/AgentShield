import React, { useEffect, useState } from "react";
import { Newspaper, ShieldAlert, Sparkles, Clock, Volume2, RefreshCw, Bell, CheckCircle2, AlertTriangle } from "lucide-react";
import { request } from "../api";

export const AmojaIntelligenceCenterPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [language, setLanguage] = useState<string>("en");
  const [briefingTime, setBriefingTime] = useState<string>("08:30");
  const [loading, setLoading] = useState<boolean>(false);
  const [speaking, setSpeaking] = useState<boolean>(false);

  async function loadDashboard(langOverride?: string) {
    setLoading(true);
    try {
      const l = langOverride || language;
      const res = await request<any>(`/api/intelligence-center/dashboard?language=${l}`);
      setData(res);
      if (res?.preferences?.briefing_time) setBriefingTime(res.preferences.briefing_time);
    } catch {
      // ignore transient error
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDashboard();
  }, []);

  async function saveBriefingTime() {
    await request("/api/intelligence-center/preferences", {
      method: "POST",
      body: JSON.stringify({ briefing_time: briefingTime, preferred_language: language }),
    });
    await loadDashboard();
  }

  async function speakBriefing() {
    setSpeaking(true);
    try {
      const res = await request<any>(`/api/intelligence-center/briefing?language=${language}&include_audio=true`);
      if (res?.spoken_audio?.audio_base64) {
        const audio = new Audio(`data:audio/wav;base64,${res.spoken_audio.audio_base64}`);
        audio.onended = () => setSpeaking(false);
        audio.onerror = () => setSpeaking(false);
        await audio.play().catch(() => setSpeaking(false));
      } else {
        setSpeaking(false);
      }
    } catch {
      setSpeaking(false);
    }
  }

  const b = data?.briefing;
  const suggestions = data?.suggestions || [];
  const notifications = data?.notifications || [];

  return (
    <div className="page-wrapper">
      <div className="page-heading">
        <div>
          <div className="eyebrow">STAGE 25 // AMOJA PROACTIVE AI INTELLIGENCE CENTER</div>
          <h1>Proactive Security Intelligence &amp; Daily Briefing</h1>
          <p>Verified cybersecurity advisories, AI/tech updates, personalized daily briefings, and approval-aware suggestions.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <select value={language} onChange={e => { setLanguage(e.target.value); loadDashboard(e.target.value); }}>
            <option value="en">English</option>
            <option value="hi">Hindi</option>
            <option value="mr">Marathi</option>
            <option value="hinglish">Hinglish</option>
          </select>
          <button className="secondary-button" onClick={speakBriefing} disabled={speaking}>
            <Volume2 size={14} /> {speaking ? "Speaking..." : "Speak Briefing"}
          </button>
          <button className="primary-button" onClick={() => loadDashboard()} disabled={loading}>
            <RefreshCw size={14} /> Refresh
          </button>
        </div>
      </div>

      {/* Daily Briefing & Time Config */}
      <section className="panel" style={{ marginBottom: 16 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
          <div>
            <h2 style={{ margin: 0 }}><Sparkles size={16} /> Personalized Daily Briefing</h2>
            <p style={{ marginTop: 6, fontSize: 15, color: "#e2e8f0" }}>{b?.headline || "Loading briefing..."}</p>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <Clock size={14} />
            <input type="time" value={briefingTime} onChange={e => setBriefingTime(e.target.value)} />
            <button className="secondary-button" onClick={saveBriefingTime}>Save Schedule</button>
          </div>
        </div>
        {(b?.stale_sources?.length > 0 || b?.source_errors?.length > 0) && (
          <div style={{ marginTop: 8, fontSize: 12, color: "#f59e0b" }}>
            <AlertTriangle size={12} /> Stale/Offline notices: {[...(b?.stale_sources || []), ...(b?.source_errors || [])].join(" | ")}
          </div>
        )}
      </section>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, marginBottom: 16 }}>
        {/* Cybersecurity Alerts */}
        <section className="panel">
          <h3><ShieldAlert size={15} /> Cybersecurity &amp; CVE Advisories</h3>
          {(b?.cybersecurity_updates || []).length === 0 ? (
            <p style={{ fontSize: 13, color: "#94a3b8" }}>No live advisories cached/available right now.</p>
          ) : (
            <ul style={{ paddingLeft: 18, fontSize: 13 }}>
              {b.cybersecurity_updates.map((c: any, i: number) => (
                <li key={i} style={{ marginBottom: 8 }}>
                  <strong>{c.title}</strong>
                  <div style={{ fontSize: 11, color: "#94a3b8" }}>
                    Source: {c.source} | Confidence: {c.confidence} | Time: {c.published_at || c.timestamp_status}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* AI & Technology News */}
        <section className="panel">
          <h3><Newspaper size={15} /> AI &amp; Technology News</h3>
          {(b?.ai_and_tech_news || []).length === 0 ? (
            <p style={{ fontSize: 13, color: "#94a3b8" }}>No live tech articles cached/available right now.</p>
          ) : (
            <ul style={{ paddingLeft: 18, fontSize: 13 }}>
              {b.ai_and_tech_news.map((n: any, i: number) => (
                <li key={i} style={{ marginBottom: 8 }}>
                  <strong>{n.title}</strong>
                  <div style={{ fontSize: 11, color: "#94a3b8" }}>
                    Source: {n.source} | Confidence: {n.confidence} | Time: {n.published_at || n.timestamp_status}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        {/* Context-Aware Suggestions */}
        <section className="panel">
          <h3><CheckCircle2 size={15} /> Context-Aware Suggestions</h3>
          {suggestions.map((s: any) => (
            <div key={s.suggestion_id} style={{ padding: 10, marginBottom: 8, background: "rgba(15,23,42,0.55)", borderRadius: 6 }}>
              <strong>{s.title}</strong>
              <p style={{ margin: "4px 0", fontSize: 12, color: "#cbd5e1" }}>{s.reason}</p>
              <small style={{ color: s.requires_approval ? "#f59e0b" : "#10b981" }}>
                {s.requires_approval ? "Requires Operator Approval" : "Safe Read-Only Suggestion"}
              </small>
            </div>
          ))}
        </section>

        {/* Reminders & Proactive Notifications */}
        <section className="panel">
          <h3><Bell size={15} /> Upcoming Reminders &amp; Notifications</h3>
          <div style={{ fontSize: 13 }}>
            <strong>Reminders ({(b?.upcoming_reminders || []).length}):</strong>
            <ul style={{ paddingLeft: 18 }}>
              {(b?.upcoming_reminders || []).map((r: any, idx: number) => (
                <li key={idx}>{r.title} ({r.due_time || "Scheduled"})</li>
              ))}
            </ul>
            <strong>Recent Proactive Alerts ({notifications.length}):</strong>
            <ul style={{ paddingLeft: 18 }}>
              {notifications.slice(0, 5).map((n: any) => (
                <li key={n.notification_id}>[{n.severity}] {n.title}</li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
};
