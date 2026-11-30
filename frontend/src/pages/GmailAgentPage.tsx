import React, { useState, useEffect } from "react";
import {
  Mail, Shield, ShieldCheck, ShieldAlert, AlertTriangle, RefreshCw,
  Power, CheckCircle2, XCircle, Search, Activity, Lock, KeyRound,
  FileText, Send, Inbox, ExternalLink, Filter, AlertCircle, Clock,
  FileCheck, Sparkles, ChevronRight, Check, X
} from "lucide-react";
import {
  getGmailStatus,
  getGmailAuthUrl,
  syncGmailEmails,
  getGmailInbox,
  getGmailEmail,
  searchGmailEmails,
  createGmailDraft,
  sendGmailEmail,
  disconnectGmail,
  getGmailConsent,
  updateGmailConsent,
  decideGmailAction
} from "../api";

export const GmailAgentPage: React.FC = () => {
  const [status, setStatus] = useState<any>(null);
  const [emails, setEmails] = useState<any[]>([]);
  const [selectedEmail, setSelectedEmail] = useState<any | null>(null);
  const [consents, setConsents] = useState<any[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [activeTab, setActiveTab] = useState<"inbox" | "security" | "compose" | "consent" | "approvals">("inbox");
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [invoiceOnly, setInvoiceOnly] = useState(false);

  // Compose draft / send state
  const [composeTo, setComposeTo] = useState("");
  const [composeSubject, setComposeSubject] = useState("");
  const [composeBody, setComposeBody] = useState("");
  const [submittingAction, setSubmittingAction] = useState(false);

  async function loadData() {
    setLoading(true);
    try {
      const [st, inb, con] = await Promise.all([
        getGmailStatus(),
        getGmailInbox(unreadOnly),
        getGmailConsent()
      ]);
      setStatus(st);
      setEmails(inb.emails || []);
      setConsents(con.permissions || []);
      setPendingApprovals(st.pending_approvals || []);
      setError("");
    } catch (err: any) {
      setError(err.message || "Failed to load Gmail data");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 10000);
    return () => clearInterval(interval);
  }, [unreadOnly]);

  async function handleSync() {
    setSyncing(true);
    try {
      await syncGmailEmails(status?.email_address);
      setNotice("Gmail mailbox synced successfully.");
      await loadData();
    } catch (err: any) {
      setError(err.message || "Mailbox synchronization failed");
    } finally {
      setSyncing(false);
    }
  }

  async function handleConnect() {
    try {
      const auth = await getGmailAuthUrl();
      if (auth.auth_url) {
        // In local development or mock mode, prompt or open
        if (auth.auth_url.includes("mock-client-id")) {
          // Trigger mock code exchange
          const mockCode = `mock_auth_code_${Date.now()}`;
          const res = await fetch("/api/gmail/oauth/callback", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code: mockCode, state: auth.state })
          });
          const resData = await res.json();
          setNotice(`Connected demonstration account: ${resData.email}`);
          await loadData();
        } else {
          window.open(auth.auth_url, "_blank", "width=600,height=750");
        }
      }
    } catch (err: any) {
      setError(err.message || "Failed to start Google OAuth flow");
    }
  }

  async function handleDisconnect() {
    if (!status?.email_address) return;
    if (!window.confirm(`Disconnect Gmail account ${status.email_address} and revoke tokens?`)) return;
    try {
      await disconnectGmail(status.email_address);
      setNotice(`Gmail account ${status.email_address} disconnected.`);
      await loadData();
    } catch (err: any) {
      setError(err.message || "Failed to disconnect account");
    }
  }

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await searchGmailEmails(searchQuery, undefined, invoiceOnly);
      setEmails(res.emails || []);
    } catch (err: any) {
      setError(err.message || "Search failed");
    } finally {
      setLoading(false);
    }
  }

  async function handleCreateDraft(e: React.FormEvent) {
    e.preventDefault();
    if (!composeTo || !composeBody) {
      setError("Recipient and body are required to create a draft.");
      return;
    }
    setSubmittingAction(true);
    try {
      const res = await createGmailDraft(composeTo, composeSubject, composeBody);
      setNotice(`Draft successfully created in Gmail (ID: ${res.draft_id})`);
      setComposeTo("");
      setComposeSubject("");
      setComposeBody("");
      await loadData();
    } catch (err: any) {
      setError(err.message || "Failed to create draft");
    } finally {
      setSubmittingAction(false);
    }
  }

  async function handleSendEmail(e: React.FormEvent) {
    e.preventDefault();
    if (!composeTo || !composeBody) {
      setError("Recipient and body are required to send an email.");
      return;
    }
    setSubmittingAction(true);
    try {
      const res = await sendGmailEmail(composeTo, composeSubject, composeBody);
      if (res.status === "APPROVAL_REQUIRED") {
        setNotice(`⚠️ Sensitive Action Gated: Outbound email requires human authorization (Ticket #${res.approval_id}).`);
      } else {
        setNotice(`Email dispatched successfully!`);
      }
      setComposeTo("");
      setComposeSubject("");
      setComposeBody("");
      await loadData();
    } catch (err: any) {
      setError(err.message || "Failed to send email");
    } finally {
      setSubmittingAction(false);
    }
  }

  async function handleConsentToggle(permKey: string, currentGranted: boolean, requiresApproval: boolean) {
    try {
      await updateGmailConsent(permKey, !currentGranted, requiresApproval);
      setNotice(`Updated Zero-Trust permission: ${permKey}`);
      await loadData();
    } catch (err: any) {
      setError(err.message || "Failed to update permission");
    }
  }

  async function handleDecision(actionUuid: string, decision: "APPROVE" | "REJECT") {
    try {
      await decideGmailAction(actionUuid, decision, `Manual operator decision: ${decision}`);
      setNotice(`Action ${actionUuid} marked as ${decision}.`);
      await loadData();
    } catch (err: any) {
      setError(err.message || "Decision failed");
    }
  }

  const isConnected = Boolean(status?.connected);
  const threatsCount = status?.threat_count || 0;
  const unreadCount = status?.unread_count || 0;
  const totalCached = status?.total_cached || 0;

  return (
    <div className="page-container">
      {/* Header */}
      <div className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "20px" }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <div style={{ padding: "8px", background: "rgba(234, 67, 53, 0.15)", borderRadius: "8px", color: "#EA4335" }}>
              <Mail size={24} />
            </div>
            <div>
              <h1 style={{ margin: 0, fontSize: "1.6rem", fontWeight: 700 }}>Gmail AI Security Agent</h1>
              <p style={{ margin: "4px 0 0", color: "#8892b0", fontSize: "0.88rem" }}>
                Official Google OAuth 2.0 PKCE • Zero-Trust Human-in-the-Loop Safeguards • Phishing & DLP Defense
              </p>
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: "10px" }}>
          {isConnected ? (
            <>
              <button
                className="btn btn-secondary"
                onClick={handleSync}
                disabled={syncing}
                style={{ display: "flex", alignItems: "center", gap: "6px" }}
              >
                <RefreshCw size={14} className={syncing ? "animate-spin" : ""} />
                <span>{syncing ? "Syncing..." : "Sync Mailbox"}</span>
              </button>
              <button
                className="btn btn-danger"
                onClick={handleDisconnect}
                style={{ display: "flex", alignItems: "center", gap: "6px" }}
              >
                <Power size={14} />
                <span>Disconnect</span>
              </button>
            </>
          ) : (
            <button
              className="btn btn-primary"
              onClick={handleConnect}
              style={{ display: "flex", alignItems: "center", gap: "8px", background: "#EA4335", borderColor: "#EA4335" }}
            >
              <Mail size={16} />
              <span>Connect Google Account</span>
            </button>
          )}
        </div>
      </div>

      {/* Notices & Alerts */}
      {notice && (
        <div className="alert alert-info" style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between" }}>
          <span>{notice}</span>
          <button onClick={() => setNotice("")} style={{ background: "none", border: "none", cursor: "pointer", color: "inherit" }}><X size={14} /></button>
        </div>
      )}
      {error && (
        <div className="alert alert-danger" style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between" }}>
          <span>{error}</span>
          <button onClick={() => setError("")} style={{ background: "none", border: "none", cursor: "pointer", color: "inherit" }}><X size={14} /></button>
        </div>
      )}

      {/* Account Status Card */}
      <div className="card" style={{ marginBottom: "20px", borderLeft: isConnected ? "4px solid #10B981" : "4px solid #F59E0B" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
            {isConnected ? (
              <ShieldCheck size={28} style={{ color: "#10B981" }} />
            ) : (
              <ShieldAlert size={28} style={{ color: "#F59E0B" }} />
            )}
            <div>
              <div style={{ fontSize: "1.1rem", fontWeight: 600 }}>
                {isConnected ? `Connected: ${status?.email_address}` : "No Gmail Account Connected"}
              </div>
              <div style={{ fontSize: "0.82rem", color: "#8892b0", marginTop: "2px" }}>
                {isConnected
                  ? `Last synchronized: ${status?.last_synced_at ? new Date(status.last_synced_at).toLocaleString() : "Just now"} • Tokens secured with DPAPI`
                  : "Authorize with Google OAuth 2.0 PKCE to enable AI email intelligence and threat defense."}
              </div>
            </div>
          </div>
          <div>
            <span className={`badge ${isConnected ? "badge-success" : "badge-warning"}`}>
              {isConnected ? "OAUTH 2.0 ACTIVE" : "DISCONNECTED"}
            </span>
          </div>
        </div>
      </div>

      {/* Metrics Row */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: "16px", marginBottom: "24px" }}>
        <div className="card metric-card">
          <div style={{ color: "#8892b0", fontSize: "0.82rem", marginBottom: "6px" }}>Cached Messages</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700 }}>{totalCached}</div>
          <div style={{ fontSize: "0.75rem", color: "#10B981", marginTop: "4px" }}>DLP Scanned & Indexed</div>
        </div>

        <div className="card metric-card">
          <div style={{ color: "#8892b0", fontSize: "0.82rem", marginBottom: "6px" }}>Unread Messages</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: unreadCount > 0 ? "#3B82F6" : "inherit" }}>{unreadCount}</div>
          <div style={{ fontSize: "0.75rem", color: "#8892b0", marginTop: "4px" }}>Requiring Attention</div>
        </div>

        <div className="card metric-card">
          <div style={{ color: "#8892b0", fontSize: "0.82rem", marginBottom: "6px" }}>Phishing & Threats</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: threatsCount > 0 ? "#EF4444" : "#10B981" }}>{threatsCount}</div>
          <div style={{ fontSize: "0.75rem", color: threatsCount > 0 ? "#EF4444" : "#10B981", marginTop: "4px" }}>
            {threatsCount > 0 ? "Quarantine Recommended" : "Clean Posture"}
          </div>
        </div>

        <div className="card metric-card">
          <div style={{ color: "#8892b0", fontSize: "0.82rem", marginBottom: "6px" }}>Pending Approvals</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: pendingApprovals.length > 0 ? "#F59E0B" : "inherit" }}>
            {pendingApprovals.length}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#F59E0B", marginTop: "4px" }}>Human Sign-Off Required</div>
        </div>
      </div>

      {/* Tabs Navigation */}
      <div className="tabs-container" style={{ display: "flex", gap: "8px", borderBottom: "1px solid rgba(255,255,255,0.1)", marginBottom: "20px" }}>
        <button
          className={`tab-btn ${activeTab === "inbox" ? "active" : ""}`}
          onClick={() => setActiveTab("inbox")}
          style={{ padding: "10px 16px", background: "none", border: "none", borderBottom: activeTab === "inbox" ? "2px solid #EA4335" : "none", color: activeTab === "inbox" ? "#fff" : "#8892b0", cursor: "pointer", fontWeight: 600 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <Inbox size={15} />
            <span>Inbox & AI Summaries</span>
          </div>
        </button>

        <button
          className={`tab-btn ${activeTab === "security" ? "active" : ""}`}
          onClick={() => setActiveTab("security")}
          style={{ padding: "10px 16px", background: "none", border: "none", borderBottom: activeTab === "security" ? "2px solid #EA4335" : "none", color: activeTab === "security" ? "#fff" : "#8892b0", cursor: "pointer", fontWeight: 600 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <ShieldAlert size={15} />
            <span>Phishing & Threat Scan ({threatsCount})</span>
          </div>
        </button>

        <button
          className={`tab-btn ${activeTab === "compose" ? "active" : ""}`}
          onClick={() => setActiveTab("compose")}
          style={{ padding: "10px 16px", background: "none", border: "none", borderBottom: activeTab === "compose" ? "2px solid #EA4335" : "none", color: activeTab === "compose" ? "#fff" : "#8892b0", cursor: "pointer", fontWeight: 600 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <Send size={15} />
            <span>Compose & Drafts</span>
          </div>
        </button>

        <button
          className={`tab-btn ${activeTab === "consent" ? "active" : ""}`}
          onClick={() => setActiveTab("consent")}
          style={{ padding: "10px 16px", background: "none", border: "none", borderBottom: activeTab === "consent" ? "2px solid #EA4335" : "none", color: activeTab === "consent" ? "#fff" : "#8892b0", cursor: "pointer", fontWeight: 600 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <Lock size={15} />
            <span>Zero-Trust Policy</span>
          </div>
        </button>

        <button
          className={`tab-btn ${activeTab === "approvals" ? "active" : ""}`}
          onClick={() => setActiveTab("approvals")}
          style={{ padding: "10px 16px", background: "none", border: "none", borderBottom: activeTab === "approvals" ? "2px solid #EA4335" : "none", color: activeTab === "approvals" ? "#fff" : "#8892b0", cursor: "pointer", fontWeight: 600 }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <FileCheck size={15} />
            <span>Pending Approvals ({pendingApprovals.length})</span>
          </div>
        </button>
      </div>

      {/* Tab 1: Inbox & AI Summaries */}
      {activeTab === "inbox" && (
        <div>
          {/* Filter Bar */}
          <form onSubmit={handleSearch} style={{ display: "flex", gap: "10px", marginBottom: "16px", flexWrap: "wrap" }}>
            <div style={{ flex: 1, minWidth: "260px", position: "relative" }}>
              <input
                type="text"
                placeholder="Search emails by sender, subject, or keyword..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                className="input-field"
                style={{ width: "100%", paddingLeft: "34px" }}
              />
              <Search size={16} style={{ position: "absolute", left: "10px", top: "50%", transform: "translateY(-50%)", color: "#8892b0" }} />
            </div>

            <button type="submit" className="btn btn-secondary" style={{ display: "flex", alignItems: "center", gap: "6px" }}>
              <span>Search</span>
            </button>

            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer", fontSize: "0.88rem", color: "#ccd6f6" }}>
              <input
                type="checkbox"
                checked={unreadOnly}
                onChange={e => setUnreadOnly(e.target.checked)}
              />
              <span>Unread Only</span>
            </label>

            <label style={{ display: "flex", alignItems: "center", gap: "6px", cursor: "pointer", fontSize: "0.88rem", color: "#ccd6f6" }}>
              <input
                type="checkbox"
                checked={invoiceOnly}
                onChange={e => setInvoiceOnly(e.target.checked)}
              />
              <span>Invoices Only</span>
            </label>
          </form>

          {/* Email List & Detail Split View */}
          <div style={{ display: "grid", gridTemplateColumns: selectedEmail ? "1fr 1fr" : "1fr", gap: "20px" }}>
            <div className="card" style={{ padding: "0" }}>
              <div style={{ padding: "14px 18px", borderBottom: "1px solid rgba(255,255,255,0.08)", fontSize: "0.95rem", fontWeight: 600 }}>
                Messages ({emails.length})
              </div>

              {emails.length === 0 ? (
                <div style={{ padding: "30px", textAlign: "center", color: "#8892b0" }}>
                  No emails found. {isConnected ? "Click 'Sync Mailbox' to refresh." : "Connect a Google account above."}
                </div>
              ) : (
                <div style={{ maxHeight: "600px", overflowY: "auto" }}>
                  {emails.map(em => {
                    const isSelected = selectedEmail?.id === em.id;
                    const isPhishing = em.phishing_verdict === "PHISHING" || em.phishing_verdict === "SUSPICIOUS";
                    return (
                      <div
                        key={em.id}
                        onClick={() => setSelectedEmail(em)}
                        style={{
                          padding: "14px 18px",
                          borderBottom: "1px solid rgba(255,255,255,0.05)",
                          cursor: "pointer",
                          background: isSelected ? "rgba(234, 67, 53, 0.1)" : "transparent",
                          transition: "background 0.2s"
                        }}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", marginBottom: "4px" }}>
                          <span style={{ fontWeight: em.is_unread ? 700 : 500, color: em.is_unread ? "#fff" : "#a8b2d1", fontSize: "0.92rem" }}>
                            {em.sender_name || em.sender}
                          </span>
                          <span style={{ fontSize: "0.75rem", color: "#8892b0" }}>
                            {em.internal_date ? new Date(em.internal_date).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""}
                          </span>
                        </div>

                        <div style={{ fontSize: "0.88rem", fontWeight: em.is_unread ? 600 : 400, color: "#ccd6f6", marginBottom: "6px" }}>
                          {em.subject}
                        </div>

                        <div style={{ fontSize: "0.8rem", color: "#8892b0", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", marginBottom: "8px" }}>
                          {em.snippet}
                        </div>

                        <div style={{ display: "flex", gap: "6px", alignItems: "center", flexWrap: "wrap" }}>
                          {em.is_unread ? <span className="badge badge-primary" style={{ fontSize: "0.7rem", padding: "2px 6px" }}>UNREAD</span> : null}
                          {em.priority ? <span className="badge badge-secondary" style={{ fontSize: "0.7rem", padding: "2px 6px" }}>{em.priority.toUpperCase()}</span> : null}
                          {isPhishing && (
                            <span className="badge badge-danger" style={{ fontSize: "0.7rem", padding: "2px 6px" }}>
                              ⚠️ {em.phishing_verdict} ({em.phishing_risk_score}/100)
                            </span>
                          )}
                          {em.has_attachments ? <span className="badge badge-info" style={{ fontSize: "0.7rem", padding: "2px 6px" }}>ATTACHMENT</span> : null}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Email Detail Panel */}
            {selectedEmail && (
              <div className="card" style={{ display: "flex", flexDirection: "column", height: "fit-content", maxHeight: "650px", overflowY: "auto" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
                  <div>
                    <h2 style={{ fontSize: "1.2rem", fontWeight: 700, margin: "0 0 6px" }}>{selectedEmail.subject}</h2>
                    <div style={{ fontSize: "0.84rem", color: "#8892b0" }}>
                      From: <strong style={{ color: "#ccd6f6" }}>{selectedEmail.sender}</strong>
                    </div>
                    <div style={{ fontSize: "0.78rem", color: "#8892b0", marginTop: "2px" }}>
                      Date: {selectedEmail.internal_date ? new Date(selectedEmail.internal_date).toLocaleString() : ""}
                    </div>
                  </div>
                  <button onClick={() => setSelectedEmail(null)} className="btn btn-secondary" style={{ padding: "4px 8px" }}>
                    <X size={14} />
                  </button>
                </div>

                {/* Threat Banner if suspicious */}
                {selectedEmail.phishing_risk_score >= 40 && (
                  <div className="alert alert-danger" style={{ marginBottom: "16px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: 600 }}>
                      <AlertTriangle size={18} />
                      <span>Security Warning: Elevated Phishing Risk ({selectedEmail.phishing_risk_score}/100)</span>
                    </div>
                    <p style={{ margin: "6px 0 0", fontSize: "0.82rem" }}>
                      This email contains suspicious patterns (urgent coercive language, suspicious hyperlinks, or unverified executable attachments). Do not click links or download attachments.
                    </p>
                  </div>
                )}

                {/* AI Executive Summary Box */}
                {selectedEmail.ai_summary && (
                  <div style={{ background: "rgba(59, 130, 246, 0.1)", border: "1px solid rgba(59, 130, 246, 0.25)", borderRadius: "8px", padding: "12px", marginBottom: "16px" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: "6px", color: "#60A5FA", fontWeight: 600, fontSize: "0.85rem", marginBottom: "6px" }}>
                      <Sparkles size={14} />
                      <span>AMOJA AI Executive Summary</span>
                    </div>
                    <div style={{ fontSize: "0.86rem", color: "#e2e8f0", lineHeight: "1.5" }}>
                      {selectedEmail.ai_summary}
                    </div>
                  </div>
                )}

                {/* Email Body */}
                <div style={{ marginBottom: "18px" }}>
                  <div style={{ fontSize: "0.8rem", color: "#8892b0", marginBottom: "6px", textTransform: "uppercase", letterSpacing: "0.5px" }}>
                    Sanitized Email Content (DLP Redacted)
                  </div>
                  <div style={{ background: "rgba(0,0,0,0.25)", padding: "14px", borderRadius: "8px", fontSize: "0.88rem", color: "#cbd5e1", whiteSpace: "pre-wrap", lineHeight: "1.6", maxHeight: "250px", overflowY: "auto" }}>
                    {selectedEmail.body_text || selectedEmail.snippet}
                  </div>
                </div>

                {/* Quick Reply Form */}
                <div style={{ borderTop: "1px solid rgba(255,255,255,0.08)", paddingTop: "14px" }}>
                  <button
                    className="btn btn-primary"
                    style={{ width: "100%", display: "flex", justifyContent: "center", alignItems: "center", gap: "8px" }}
                    onClick={() => {
                      setComposeTo(selectedEmail.sender.includes("<") ? selectedEmail.sender.split("<")[1].replace(">", "") : selectedEmail.sender);
                      setComposeSubject(`Re: ${selectedEmail.subject.replace(/^Re:\s*/i, "")}`);
                      setComposeBody(`Hello,\n\nIn response to your email regarding "${selectedEmail.subject}"...\n\nBest regards,\nAgentShield Operator`);
                      setActiveTab("compose");
                    }}
                  >
                    <Send size={15} />
                    <span>Draft Safe Reply in AMOJA AI</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 2: Phishing & Security Scanner */}
      {activeTab === "security" && (
        <div>
          <div className="card" style={{ marginBottom: "20px" }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 600, margin: "0 0 10px" }}>Inbox Threat & Phishing Detection Analysis</h2>
            <p style={{ color: "#8892b0", fontSize: "0.86rem", margin: 0 }}>
              AgentShield heuristics inspect inbound messages for deceptive domain spoofing, raw IP link redirects, coercive psychological urgency, and high-risk attachment file extensions (.exe, .scr, .bat, .docm).
            </p>
          </div>

          <div style={{ display: "grid", gap: "16px" }}>
            {emails.filter(e => e.phishing_risk_score >= 40 || e.phishing_verdict === "SUSPICIOUS" || e.phishing_verdict === "PHISHING").map(threat => (
              <div key={threat.id} className="card" style={{ borderLeft: "4px solid #EF4444" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                  <div>
                    <span className="badge badge-danger" style={{ marginRight: "8px" }}>{threat.phishing_verdict}</span>
                    <strong style={{ fontSize: "1.05rem", color: "#fff" }}>{threat.subject}</strong>
                  </div>
                  <span style={{ fontWeight: 700, color: "#EF4444", fontSize: "1.1rem" }}>
                    Risk: {threat.phishing_risk_score}/100
                  </span>
                </div>

                <div style={{ fontSize: "0.85rem", color: "#8892b0", marginBottom: "10px" }}>
                  Sender: <code style={{ color: "#F87171" }}>{threat.sender}</code>
                </div>

                <div style={{ background: "rgba(0,0,0,0.3)", padding: "10px", borderRadius: "6px", fontSize: "0.82rem", color: "#e2e8f0", marginBottom: "12px" }}>
                  {threat.snippet}
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div style={{ fontSize: "0.8rem", color: "#F59E0B" }}>
                    ⚠️ Zero-Trust Safeguard: Interactive links disabled. Outbound reply locked pending inspection.
                  </div>
                  <button
                    className="btn btn-secondary"
                    onClick={() => {
                      setSelectedEmail(threat);
                      setActiveTab("inbox");
                    }}
                  >
                    View Details
                  </button>
                </div>
              </div>
            ))}

            {emails.filter(e => e.phishing_risk_score >= 40).length === 0 && (
              <div className="card" style={{ textAlign: "center", padding: "40px 20px" }}>
                <CheckCircle2 size={40} style={{ color: "#10B981", margin: "0 auto 12px" }} />
                <h3 style={{ margin: "0 0 6px" }}>No Active Phishing Threats</h3>
                <p style={{ color: "#8892b0", fontSize: "0.88rem", margin: 0 }}>
                  All indexed messages in your connected Gmail account comply with security policies.
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 3: Compose & Outbound Actions */}
      {activeTab === "compose" && (
        <div style={{ maxWidth: "720px", margin: "0 auto" }}>
          <div className="card">
            <h2 style={{ fontSize: "1.15rem", fontWeight: 600, margin: "0 0 4px" }}>Compose Safe Email Message</h2>
            <p style={{ fontSize: "0.84rem", color: "#8892b0", margin: "0 0 20px" }}>
              Creating a draft is non-destructive and immediately saved to Gmail. Sending outbound email requires explicit Human-in-the-Loop operator authorization.
            </p>

            <form>
              <div style={{ marginBottom: "14px" }}>
                <label style={{ display: "block", fontSize: "0.84rem", color: "#ccd6f6", marginBottom: "6px" }}>Recipient Email</label>
                <input
                  type="email"
                  className="input-field"
                  placeholder="recipient@example.com"
                  value={composeTo}
                  onChange={e => setComposeTo(e.target.value)}
                  style={{ width: "100%" }}
                  required
                />
              </div>

              <div style={{ marginBottom: "14px" }}>
                <label style={{ display: "block", fontSize: "0.84rem", color: "#ccd6f6", marginBottom: "6px" }}>Subject</label>
                <input
                  type="text"
                  className="input-field"
                  placeholder="Email subject..."
                  value={composeSubject}
                  onChange={e => setComposeSubject(e.target.value)}
                  style={{ width: "100%" }}
                  required
                />
              </div>

              <div style={{ marginBottom: "20px" }}>
                <label style={{ display: "block", fontSize: "0.84rem", color: "#ccd6f6", marginBottom: "6px" }}>Body</label>
                <textarea
                  className="input-field"
                  rows={6}
                  placeholder="Enter email content..."
                  value={composeBody}
                  onChange={e => setComposeBody(e.target.value)}
                  style={{ width: "100%", resize: "vertical" }}
                  required
                />
              </div>

              <div style={{ display: "flex", gap: "12px", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={submittingAction}
                  onClick={handleCreateDraft}
                >
                  <FileText size={15} style={{ marginRight: "6px" }} />
                  <span>Save as Draft (Safe)</span>
                </button>

                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={submittingAction}
                  onClick={handleSendEmail}
                  style={{ background: "#EA4335", borderColor: "#EA4335" }}
                >
                  <Send size={15} style={{ marginRight: "6px" }} />
                  <span>{submittingAction ? "Submitting..." : "Send Email (Gated)"}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Tab 4: Zero-Trust Consent & Permissions */}
      {activeTab === "consent" && (
        <div>
          <div className="card" style={{ marginBottom: "20px" }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 600, margin: "0 0 8px" }}>Zero-Trust Scope & Action Permissions</h2>
            <p style={{ color: "#8892b0", fontSize: "0.86rem", margin: 0 }}>
              AgentShield grants granular authority. Sensitive actions (sending, deleting) always require human approval tickets before execution.
            </p>
          </div>

          <div className="card" style={{ padding: 0 }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.88rem" }}>
              <thead>
                <tr style={{ borderBottom: "1px solid rgba(255,255,255,0.1)", textAlign: "left", color: "#8892b0" }}>
                  <th style={{ padding: "12px 16px" }}>Permission Key</th>
                  <th style={{ padding: "12px 16px" }}>Description</th>
                  <th style={{ padding: "12px 16px" }}>Approval Gated</th>
                  <th style={{ padding: "12px 16px" }}>Granted</th>
                  <th style={{ padding: "12px 16px", textAlign: "right" }}>Toggle</th>
                </tr>
              </thead>
              <tbody>
                {consents.map(c => (
                  <tr key={c.permission_key} style={{ borderBottom: "1px solid rgba(255,255,255,0.05)" }}>
                    <td style={{ padding: "12px 16px", fontWeight: 600, color: "#ccd6f6" }}>
                      <code>{c.permission_key}</code>
                    </td>
                    <td style={{ padding: "12px 16px", color: "#8892b0" }}>
                      {c.description}
                    </td>
                    <td style={{ padding: "12px 16px" }}>
                      {c.requires_approval ? (
                        <span className="badge badge-warning">MANDATORY</span>
                      ) : (
                        <span className="badge badge-secondary">OPTIONAL</span>
                      )}
                    </td>
                    <td style={{ padding: "12px 16px" }}>
                      <span className={`badge ${c.is_granted ? "badge-success" : "badge-danger"}`}>
                        {c.is_granted ? "ACTIVE" : "DISABLED"}
                      </span>
                    </td>
                    <td style={{ padding: "12px 16px", textAlign: "right" }}>
                      <button
                        className={`btn ${c.is_granted ? "btn-secondary" : "btn-primary"}`}
                        style={{ padding: "4px 10px", fontSize: "0.78rem" }}
                        onClick={() => handleConsentToggle(c.permission_key, c.is_granted, c.requires_approval)}
                      >
                        {c.is_granted ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 5: Pending Approvals Queue */}
      {activeTab === "approvals" && (
        <div>
          <div className="card" style={{ marginBottom: "20px" }}>
            <h2 style={{ fontSize: "1.1rem", fontWeight: 600, margin: "0 0 8px" }}>Outbound Action Approval Queue</h2>
            <p style={{ color: "#8892b0", fontSize: "0.86rem", margin: 0 }}>
              Outbound emails and destructive operations cannot execute until an authorized security operator signs off.
            </p>
          </div>

          <div style={{ display: "grid", gap: "16px" }}>
            {pendingApprovals.map(appr => (
              <div key={appr.id} className="card" style={{ borderLeft: "4px solid #F59E0B" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                  <div>
                    <span className="badge badge-warning" style={{ marginRight: "8px" }}>TICKET #{appr.id}</span>
                    <strong style={{ fontSize: "1.05rem", color: "#fff" }}>Action: {appr.action}</strong>
                  </div>
                  <span style={{ fontSize: "0.82rem", color: "#8892b0" }}>
                    Created: {appr.created_at ? new Date(appr.created_at).toLocaleTimeString() : ""}
                  </span>
                </div>

                <div style={{ fontSize: "0.86rem", color: "#ccd6f6", marginBottom: "8px" }}>
                  Target: <code>{appr.target}</code>
                </div>

                <div style={{ fontSize: "0.84rem", color: "#8892b0", marginBottom: "14px" }}>
                  Reason: {appr.reason}
                </div>

                <div style={{ display: "flex", gap: "10px", justifyContent: "flex-end" }}>
                  <button
                    className="btn btn-secondary"
                    onClick={() => handleDecision(appr.id, "REJECT")}
                    style={{ display: "flex", alignItems: "center", gap: "6px" }}
                  >
                    <XCircle size={14} />
                    <span>Reject</span>
                  </button>

                  <button
                    className="btn btn-primary"
                    onClick={() => handleDecision(appr.id, "APPROVE")}
                    style={{ display: "flex", alignItems: "center", gap: "6px", background: "#10B981", borderColor: "#10B981" }}
                  >
                    <CheckCircle2 size={14} />
                    <span>Authorize & Dispatch</span>
                  </button>
                </div>
              </div>
            ))}

            {pendingApprovals.length === 0 && (
              <div className="card" style={{ textAlign: "center", padding: "40px 20px" }}>
                <CheckCircle2 size={40} style={{ color: "#10B981", margin: "0 auto 12px" }} />
                <h3 style={{ margin: "0 0 6px" }}>Approval Queue is Clear</h3>
                <p style={{ color: "#8892b0", fontSize: "0.88rem", margin: 0 }}>
                  No outbound email dispatch requests are currently pending human sign-off.
                </p>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
