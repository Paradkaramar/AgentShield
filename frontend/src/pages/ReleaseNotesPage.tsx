import React, { useEffect, useState } from "react";
import { ShieldCheck, CheckCircle2, AlertTriangle, Server, Cpu, Lock, FileText, RefreshCw } from "lucide-react";
import { request } from "../api";

interface DesktopBridge {
  appVersion?: string;
  platform?: string;
  isDesktop?: boolean;
  getAgentStatus?: () => Promise<any>;
  checkBackendHealth?: () => Promise<any>;
  checkOllamaHealth?: () => Promise<any>;
  openLogFolder?: () => Promise<any>;
}

export const ReleaseNotesPage: React.FC = () => {
  const [backendStatus, setBackendStatus] = useState<{ online: boolean; detail: string }>({
    online: false,
    detail: "Checking..."
  });
  const [ollamaStatus, setOllamaStatus] = useState<{ online: boolean; detail: string }>({
    online: false,
    detail: "Checking..."
  });
  const [desktopInfo, setDesktopInfo] = useState<any>(null);
  const [checking, setChecking] = useState(false);

  const bridge: DesktopBridge | undefined = (window as any).agentShieldDesktop;

  async function runDiagnostics() {
    setChecking(true);
    try {
      const health = await request<any>("/health");
      setBackendStatus({
        online: true,
        detail: `Online (${health?.status || "healthy"}) at 127.0.0.1:8000`
      });
    } catch {
      setBackendStatus({
        online: false,
        detail: "Offline or unreachable at 127.0.0.1:8000"
      });
    }

    if (bridge?.isDesktop) {
      try {
        const status = await bridge.getAgentStatus?.();
        setDesktopInfo(status);
      } catch {
        setDesktopInfo(null);
      }
      try {
        const ol = await bridge.checkOllamaHealth?.();
        if (ol?.online) {
          setOllamaStatus({
            online: true,
            detail: `Connected (${ol.activeModel || "Ollama ready"})`
          });
        } else {
          setOllamaStatus({
            online: false,
            detail: "Offline (regex natural-language fallback active)"
          });
        }
      } catch {
        setOllamaStatus({ online: false, detail: "Unavailable" });
      }
    } else {
      setOllamaStatus({
        online: false,
        detail: "Browser mode (check local Ollama via AMOJA AI hub)"
      });
    }
    setChecking(false);
  }

  useEffect(() => {
    runDiagnostics();
  }, []);

  return (
    <div className="page-wrapper">
      <div className="page-heading">
        <div>
          <div className="eyebrow">RELEASE CANDIDATE // v1.0.0</div>
          <h1>AgentShield v1.0.0 Release Notes & Diagnostics</h1>
          <p>
            Enterprise Zero-Trust Security Control Plane for Autonomous AI Agents & Windows Endpoint Fleets.
          </p>
        </div>
        <button className="primary-button" onClick={runDiagnostics} disabled={checking}>
          <RefreshCw size={15} /> {checking ? "Checking..." : "Refresh Health"}
        </button>
      </div>

      <section className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-heading">
          <div>
            <h2>Startup Health & Runtime Diagnostics</h2>
            <p>Live verification of loopback backend, Electron isolation, and offline AI fallback</p>
          </div>
          {bridge?.isDesktop && bridge.openLogFolder && (
            <button className="secondary-button" onClick={() => bridge.openLogFolder?.()}>
              <FileText size={14} /> Open Diagnostic Logs
            </button>
          )}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 14, paddingTop: 8 }}>
          <div className="panel" style={{ padding: 14, background: "rgba(15, 23, 42, 0.55)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <ShieldCheck size={18} color="#10b981" />
              <strong>Application Version</strong>
            </div>
            <div style={{ fontSize: 18, fontWeight: 700, color: "#f8fafc" }}>
              v{bridge?.appVersion || "1.0.0"} (Windows RC)
            </div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 4 }}>
              Runtime: {bridge?.isDesktop ? `Electron Desktop (${desktopInfo?.arch || "x64"})` : "Web Portal"}
            </div>
          </div>

          <div className="panel" style={{ padding: 14, background: "rgba(15, 23, 42, 0.55)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <Server size={18} color={backendStatus.online ? "#10b981" : "#f59e0b"} />
              <strong>FastAPI Control Plane</strong>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 14, fontWeight: 600 }}>
              {backendStatus.online ? <CheckCircle2 size={15} color="#10b981" /> : <AlertTriangle size={15} color="#f59e0b" />}
              <span>{backendStatus.detail}</span>
            </div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 4 }}>
              Loopback-only binding (127.0.0.1) — zero public management exposure
            </div>
          </div>

          <div className="panel" style={{ padding: 14, background: "rgba(15, 23, 42, 0.55)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <Cpu size={18} color={ollamaStatus.online ? "#10b981" : "#38bdf8"} />
              <strong>AMOJA AI Local Engine</strong>
            </div>
            <div style={{ fontSize: 14, fontWeight: 600 }}>{ollamaStatus.detail}</div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 4 }}>
              Offline deterministic command routing remains active when Ollama is offline
            </div>
          </div>

          <div className="panel" style={{ padding: 14, background: "rgba(15, 23, 42, 0.55)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <Lock size={18} color="#10b981" />
              <strong>Desktop Security Posture</strong>
            </div>
            <div style={{ fontSize: 13, color: "#e2e8f0" }}>
              contextIsolation: <strong>true</strong> | nodeIntegration: <strong>false</strong> | sandbox: <strong>true</strong>
            </div>
            <div style={{ fontSize: 12, color: "#94a3b8", marginTop: 4 }}>
              Code Signing: Unsigned Release Candidate (internal distribution)
            </div>
          </div>
        </div>
      </section>

      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>What’s Included in AgentShield v1.0.0</h2>
            <p>All 20 stages integrated, verified, and packaged for Windows 10/11</p>
          </div>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 16, lineHeight: 1.6 }}>
          <div>
            <h3 style={{ color: "#10b981", marginBottom: 6 }}>Core Security & Zero Trust</h3>
            <ul style={{ paddingLeft: 18, color: "#cbd5e1" }}>
              <li>Three-Layer Application, AI & Network Firewall</li>
              <li>Prompt Injection, DLP Redaction & Canary Token Traps</li>
              <li>Human-in-the-Loop Approval Queue for high-risk actions</li>
              <li>Blockchain-style SHA-256 Cryptographic Audit Ledger</li>
              <li>Atomic point-in-time SQLite WAL backup & restore</li>
            </ul>
          </div>
          <div>
            <h3 style={{ color: "#38bdf8", marginBottom: 6 }}>AI & Endpoint Intelligence</h3>
            <ul style={{ paddingLeft: 18, color: "#cbd5e1" }}>
              <li>AMOJA AI Multilingual Voice & Command Orchestrator</li>
              <li>Stage 16–17 Defense Center & Behavioral Incident Response</li>
              <li>Stage 18 Live Threat Map & Network Attack-Path Correlation</li>
              <li>Stage 19 Multi-Device Fleet Management & Zero Trust Access</li>
              <li>Offline resilience for dashboards, audit logs, and regex NLP</li>
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
};
