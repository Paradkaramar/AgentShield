import React, { useState, useEffect } from "react";
import {
  Laptop, Shield, ShieldCheck, ShieldAlert, AlertTriangle, Play, Pause,
  RefreshCw, Power, CheckCircle2, XCircle, FileText, Search, Activity,
  Lock, KeyRound, Wifi, Cpu, Terminal, Flame, Info, Check, X, HardDrive,
  Globe, Server, Users, ArrowRight, CornerDownRight, Zap, Radio
} from "lucide-react";
import {
  getFleetInventoryApi,
  getDevicePostureApi,
  evaluateDeviceAccessApi,
  listZeroTrustPoliciesApi,
  stageRemoteCommandApi,
  listRemoteCommandsApi,
  executeApprovedRemoteCommandApi,
  requestReenrollChallengeApi,
  getCrossDeviceCorrelationsApi,
  triggerCrossDeviceCorrelationApi,
  pauseDeviceMonitoring,
  resumeDeviceMonitoring,
  disconnectDevice,
  revokeDevice,
  FleetDeviceItem,
  FleetInventoryResponse,
  DevicePostureResponse,
  ZeroTrustAccessResult,
  ZeroTrustPolicyItem,
  RemoteCommandItem,
  CrossDeviceCorrelationItem
} from "../api";

export const MultiDeviceManagementPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<"fleet" | "posture" | "remote" | "campaigns" | "lifecycle">("fleet");
  const [fleetData, setFleetData] = useState<FleetInventoryResponse | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<FleetDeviceItem | null>(null);
  const [postureData, setPostureData] = useState<DevicePostureResponse | null>(null);
  const [policies, setPolicies] = useState<ZeroTrustPolicyItem[]>([]);
  const [remoteCommands, setRemoteCommands] = useState<RemoteCommandItem[]>([]);
  const [correlations, setCorrelations] = useState<CrossDeviceCorrelationItem[]>([]);
  
  // Filters
  const [selectedGroup, setSelectedGroup] = useState<string>("");
  const [selectedCompliance, setSelectedCompliance] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");

  // Zero Trust Evaluation state
  const [evalResource, setEvalResource] = useState<string>("internal-git-repos");
  const [evalResult, setEvalResult] = useState<ZeroTrustAccessResult | null>(null);
  const [evalLoading, setEvalLoading] = useState(false);

  // Remote Command staging state
  const [commandType, setCommandType] = useState<string>("RUN_DIAGNOSTIC_TRIAGE");
  const [commandNote, setCommandNote] = useState<string>("");
  const [stagingLoading, setStagingLoading] = useState(false);

  // Feedback & Loading
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Re-enrollment challenge state
  const [reenrollToken, setReenrollToken] = useState<string | null>(null);

  async function loadAll() {
    setLoading(true);
    setError("");
    try {
      const [fleet, pols, cmds, corrs] = await Promise.all([
        getFleetInventoryApi({
          group: selectedGroup || undefined,
          compliance_status: selectedCompliance || undefined,
          search: searchQuery || undefined
        }),
        listZeroTrustPoliciesApi(),
        listRemoteCommandsApi(),
        getCrossDeviceCorrelationsApi()
      ]);
      setFleetData(fleet);
      setPolicies(pols);
      setRemoteCommands(cmds);
      setCorrelations(corrs);

      if (fleet.devices.length > 0) {
        if (!selectedDevice || !fleet.devices.some(d => d.id === selectedDevice.id)) {
          setSelectedDevice(fleet.devices[0]);
          loadPosture(fleet.devices[0].id);
        } else {
          loadPosture(selectedDevice.id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Error loading multi-device data");
    } finally {
      setLoading(false);
    }
  }

  async function loadPosture(deviceId: string) {
    try {
      const p = await getDevicePostureApi(deviceId);
      setPostureData(p);
    } catch (err) {
      // non-fatal
    }
  }

  useEffect(() => {
    loadAll();
  }, [selectedGroup, selectedCompliance]);

  async function handleSelectDevice(dev: FleetDeviceItem) {
    setSelectedDevice(dev);
    setEvalResult(null);
    setReenrollToken(null);
    await loadPosture(dev.id);
  }

  async function handleEvaluateAccess() {
    if (!selectedDevice) return;
    setEvalLoading(true);
    setError("");
    try {
      const res = await evaluateDeviceAccessApi(selectedDevice.id, evalResource, selectedDevice.ip_address);
      setEvalResult(res);
      setNotice(`Evaluated Zero Trust access for ${selectedDevice.device_name}: ${res.decision}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Access evaluation failed");
    } finally {
      setEvalLoading(false);
    }
  }

  async function handleStageRemoteCommand(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedDevice) return;
    setStagingLoading(true);
    setError("");
    try {
      const res = await stageRemoteCommandApi(selectedDevice.id, commandType, { note: commandNote });
      setNotice(`Command '${commandType}' staged for ${selectedDevice.device_name}. Status: ${res.status}`);
      const cmds = await listRemoteCommandsApi();
      setRemoteCommands(cmds);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to stage remote command");
    } finally {
      setStagingLoading(false);
    }
  }

  async function handleExecuteCommand(cmdId: string) {
    setError("");
    try {
      const res = await executeApprovedRemoteCommandApi(cmdId);
      setNotice(`Executed command ${cmdId}. Output: ${JSON.stringify(res.result)}`);
      const cmds = await listRemoteCommandsApi();
      setRemoteCommands(cmds);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Command execution failed");
    }
  }

  async function handleTriggerCorrelations() {
    setLoading(true);
    setError("");
    try {
      const res = await triggerCrossDeviceCorrelationApi();
      setCorrelations(res.correlations || []);
      setNotice(`Fleet threat correlation complete. Detected ${res.correlations_detected} active campaign(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed running fleet correlation");
    } finally {
      setLoading(false);
    }
  }

  async function handleLifecycle(action: "PAUSE" | "RESUME" | "DISCONNECT" | "REVOKE" | "REENROLL") {
    if (!selectedDevice) return;
    const devId = selectedDevice.id;
    setError("");
    try {
      if (action === "PAUSE") {
        await pauseDeviceMonitoring(devId);
        setNotice(`Device ${selectedDevice.device_name} monitoring paused.`);
      } else if (action === "RESUME") {
        await resumeDeviceMonitoring(devId);
        setNotice(`Device ${selectedDevice.device_name} monitoring resumed.`);
      } else if (action === "DISCONNECT") {
        await disconnectDevice(devId);
        setNotice(`Device ${selectedDevice.device_name} disconnected.`);
      } else if (action === "REVOKE") {
        if (!window.confirm(`Permanently revoke credentials for device ${selectedDevice.device_name}?`)) return;
        await revokeDevice(devId, "Operator revoked via Multi-Device Hub");
        setNotice(`Device ${selectedDevice.device_name} REVOKED.`);
      } else if (action === "REENROLL") {
        const res = await requestReenrollChallengeApi(devId);
        setReenrollToken(res.reenroll_token);
        setNotice(`Re-enrollment authorization challenge generated for ${selectedDevice.device_name}.`);
      }
      loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed executing ${action}`);
    }
  }

  const metrics = fleetData?.fleet_metrics || {
    total_devices: 0,
    online_devices: 0,
    average_posture_score: 100,
    non_compliant_devices: 0
  };

  return (
    <div className="page-container multi-device-hub-page" style={{ padding: "1.5rem", maxWidth: "1600px", margin: "0 auto" }}>
      {/* Header */}
      <div className="page-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "1.5rem" }}>
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <div style={{ background: "rgba(56, 189, 248, 0.15)", padding: "0.6rem", borderRadius: "8px", border: "1px solid rgba(56, 189, 248, 0.3)" }}>
              <Laptop size={26} color="#38bdf8" />
            </div>
            <div>
              <h1 style={{ margin: 0, fontSize: "1.75rem", fontWeight: 700, letterSpacing: "-0.02em" }}>
                Multi-Device Management & Zero Trust Remote Access
              </h1>
              <p style={{ margin: "0.25rem 0 0", color: "#94a3b8", fontSize: "0.9rem" }}>
                Centralized Windows fleet posture, cryptographically authenticated remote triage, and cross-device attack correlation.
              </p>
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button
            onClick={loadAll}
            className="btn btn-secondary"
            disabled={loading}
            style={{ display: "flex", alignItems: "center", gap: "0.4rem", padding: "0.5rem 0.9rem" }}
          >
            <RefreshCw size={16} className={loading ? "spin" : ""} />
            Refresh Fleet
          </button>
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div style={{ padding: "0.75rem 1rem", background: "rgba(239, 68, 68, 0.15)", border: "1px solid rgba(239, 68, 68, 0.4)", borderRadius: "8px", color: "#fca5a5", marginBottom: "1rem", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <AlertTriangle size={18} />
            <span>{error}</span>
          </div>
          <button onClick={() => setError("")} style={{ background: "transparent", border: "none", color: "#fca5a5", cursor: "pointer" }}>×</button>
        </div>
      )}

      {notice && (
        <div style={{ padding: "0.75rem 1rem", background: "rgba(34, 197, 94, 0.15)", border: "1px solid rgba(34, 197, 94, 0.4)", borderRadius: "8px", color: "#86efac", marginBottom: "1rem", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <CheckCircle2 size={18} />
            <span>{notice}</span>
          </div>
          <button onClick={() => setNotice("")} style={{ background: "transparent", border: "none", color: "#86efac", cursor: "pointer" }}>×</button>
        </div>
      )}

      {/* Fleet KPI Metric Cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "1rem", marginBottom: "1.5rem" }}>
        <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1rem" }}>
          <div style={{ color: "#94a3b8", fontSize: "0.8rem", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "0.25rem" }}>Total Devices</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: "#f8fafc" }}>{metrics.total_devices}</div>
          <div style={{ fontSize: "0.75rem", color: "#64748b", marginTop: "0.25rem" }}>Enrolled Windows endpoints</div>
        </div>

        <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1rem" }}>
          <div style={{ color: "#94a3b8", fontSize: "0.8rem", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "0.25rem" }}>Online & Active</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: "#22c55e" }}>{metrics.online_devices}</div>
          <div style={{ fontSize: "0.75rem", color: "#64748b", marginTop: "0.25rem" }}>Active telemetry heartbeats</div>
        </div>

        <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1rem" }}>
          <div style={{ color: "#94a3b8", fontSize: "0.8rem", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "0.25rem" }}>Average Posture Score</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: metrics.average_posture_score >= 80 ? "#38bdf8" : metrics.average_posture_score >= 50 ? "#eab308" : "#ef4444" }}>
            {metrics.average_posture_score} <span style={{ fontSize: "1rem", fontWeight: 400, color: "#94a3b8" }}>/ 100</span>
          </div>
          <div style={{ fontSize: "0.75rem", color: "#64748b", marginTop: "0.25rem" }}>Fleet-wide Zero Trust health</div>
        </div>

        <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1rem" }}>
          <div style={{ color: "#94a3b8", fontSize: "0.8rem", textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: "0.25rem" }}>Non-Compliant Devices</div>
          <div style={{ fontSize: "1.8rem", fontWeight: 700, color: metrics.non_compliant_devices > 0 ? "#ef4444" : "#22c55e" }}>
            {metrics.non_compliant_devices}
          </div>
          <div style={{ fontSize: "0.75rem", color: "#64748b", marginTop: "0.25rem" }}>Requires posture remediation</div>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div style={{ display: "flex", gap: "0.5rem", borderBottom: "1px solid #1e293b", marginBottom: "1.5rem" }}>
        {[
          { key: "fleet", label: "Fleet Inventory", icon: Users },
          { key: "posture", label: "Zero Trust & Posture", icon: ShieldCheck },
          { key: "remote", label: "Secure Remote Access", icon: Terminal },
          { key: "campaigns", label: "Cross-Device Campaigns", icon: Zap },
          { key: "lifecycle", label: "Lifecycle & Re-enrollment", icon: KeyRound }
        ].map(tab => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.key;
          return (
            <button
              key={tab.key}
              onClick={() => setActiveTab(tab.key as any)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
                padding: "0.75rem 1.25rem",
                background: isActive ? "rgba(56, 189, 248, 0.12)" : "transparent",
                color: isActive ? "#38bdf8" : "#94a3b8",
                border: "none",
                borderBottom: isActive ? "2px solid #38bdf8" : "2px solid transparent",
                cursor: "pointer",
                fontWeight: isActive ? 600 : 400,
                fontSize: "0.9rem"
              }}
            >
              <Icon size={16} />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: FLEET INVENTORY */}
      {activeTab === "fleet" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: "1.5rem" }}>
          <div>
            {/* Filters */}
            <div style={{ display: "flex", gap: "0.75rem", marginBottom: "1rem" }}>
              <input
                type="text"
                placeholder="Search device name, hostname, or IP..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                onKeyDown={e => e.key === "Enter" && loadAll()}
                style={{ flex: 1, padding: "0.5rem 0.8rem", background: "#0f172a", border: "1px solid #334155", borderRadius: "6px", color: "#f8fafc", fontSize: "0.85rem" }}
              />
              <select
                value={selectedGroup}
                onChange={e => setSelectedGroup(e.target.value)}
                style={{ padding: "0.5rem 0.8rem", background: "#0f172a", border: "1px solid #334155", borderRadius: "6px", color: "#f8fafc", fontSize: "0.85rem" }}
              >
                <option value="">All Groups</option>
                <option value="Engineering">Engineering</option>
                <option value="Finance">Finance</option>
                <option value="Servers">Servers</option>
                <option value="Executive">Executive</option>
                <option value="Default">Default</option>
              </select>
              <select
                value={selectedCompliance}
                onChange={e => setSelectedCompliance(e.target.value)}
                style={{ padding: "0.5rem 0.8rem", background: "#0f172a", border: "1px solid #334155", borderRadius: "6px", color: "#f8fafc", fontSize: "0.85rem" }}
              >
                <option value="">All Compliance Tiers</option>
                <option value="COMPLIANT">COMPLIANT (80+)</option>
                <option value="WARNING">WARNING (50-79)</option>
                <option value="NON_COMPLIANT">NON_COMPLIANT (&lt;50)</option>
              </select>
            </div>

            {/* Device Table */}
            <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", overflow: "hidden" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.85rem", textAlign: "left" }}>
                <thead>
                  <tr style={{ background: "rgba(30, 41, 59, 0.5)", borderBottom: "1px solid #334155", color: "#94a3b8" }}>
                    <th style={{ padding: "0.75rem 1rem" }}>Device / Hostname</th>
                    <th style={{ padding: "0.75rem 1rem" }}>Group</th>
                    <th style={{ padding: "0.75rem 1rem" }}>IP &amp; OS</th>
                    <th style={{ padding: "0.75rem 1rem" }}>Posture Score</th>
                    <th style={{ padding: "0.75rem 1rem" }}>Status</th>
                    <th style={{ padding: "0.75rem 1rem" }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {fleetData?.devices.map(dev => {
                    const isSelected = selectedDevice?.id === dev.id;
                    const pColor = dev.posture_score >= 80 ? "#22c55e" : dev.posture_score >= 50 ? "#eab308" : "#ef4444";
                    return (
                      <tr
                        key={dev.id}
                        onClick={() => handleSelectDevice(dev)}
                        style={{
                          borderBottom: "1px solid #1e293b",
                          background: isSelected ? "rgba(56, 189, 248, 0.08)" : "transparent",
                          cursor: "pointer",
                          transition: "background 0.15s"
                        }}
                      >
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <div style={{ fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.4rem" }}>
                            <span style={{ width: 8, height: 8, borderRadius: "50%", background: dev.is_online ? "#22c55e" : "#64748b" }} />
                            {dev.device_name}
                          </div>
                          <div style={{ color: "#64748b", fontSize: "0.75rem" }}>{dev.id} • {dev.hostname}</div>
                        </td>
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <span style={{ background: "rgba(148, 163, 184, 0.1)", padding: "0.2rem 0.5rem", borderRadius: "4px", color: "#cbd5e1", fontSize: "0.75rem" }}>
                            {dev.device_group}
                          </span>
                        </td>
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <div style={{ color: "#cbd5e1" }}>{dev.ip_address || "127.0.0.1"}</div>
                          <div style={{ color: "#64748b", fontSize: "0.75rem" }}>{dev.os_type} {dev.os_release}</div>
                        </td>
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                            <div style={{ flex: 1, height: 6, background: "#1e293b", borderRadius: 3, overflow: "hidden", minWidth: 60 }}>
                              <div style={{ width: `${dev.posture_score}%`, height: "100%", background: pColor }} />
                            </div>
                            <span style={{ fontWeight: 700, color: pColor }}>{dev.posture_score}</span>
                          </div>
                        </td>
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <span style={{
                            padding: "0.2rem 0.5rem",
                            borderRadius: "4px",
                            fontSize: "0.75rem",
                            fontWeight: 600,
                            background: dev.is_revoked ? "rgba(239, 68, 68, 0.2)" : dev.compliance_status === "COMPLIANT" ? "rgba(34, 197, 94, 0.2)" : "rgba(234, 179, 8, 0.2)",
                            color: dev.is_revoked ? "#ef4444" : dev.compliance_status === "COMPLIANT" ? "#22c55e" : "#eab308"
                          }}>
                            {dev.is_revoked ? "REVOKED" : dev.compliance_status}
                          </span>
                        </td>
                        <td style={{ padding: "0.75rem 1rem" }}>
                          <button
                            onClick={e => { e.stopPropagation(); handleSelectDevice(dev); setActiveTab("posture"); }}
                            style={{ background: "#1e293b", border: "1px solid #334155", color: "#38bdf8", padding: "0.3rem 0.6rem", borderRadius: "4px", cursor: "pointer", fontSize: "0.75rem" }}
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Selected Device Quick Info Card */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem", height: "fit-content" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Laptop size={18} color="#38bdf8" />
              Endpoint Details
            </h3>

            {selectedDevice ? (
              <div style={{ fontSize: "0.85rem", display: "flex", flexDirection: "column", gap: "0.75rem" }}>
                <div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>DEVICE NAME</div>
                  <div style={{ fontWeight: 600, color: "#f8fafc" }}>{selectedDevice.device_name}</div>
                </div>

                <div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>IDENTIFIER &amp; HOSTNAME</div>
                  <div style={{ color: "#cbd5e1", wordBreak: "break-all" }}>{selectedDevice.id}</div>
                  <div style={{ color: "#94a3b8" }}>{selectedDevice.hostname}</div>
                </div>

                <div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>GROUP &amp; TAGS</div>
                  <div style={{ color: "#38bdf8", fontWeight: 600 }}>{selectedDevice.device_group}</div>
                  <div style={{ display: "flex", gap: "0.25rem", flexWrap: "wrap", marginTop: "0.25rem" }}>
                    {selectedDevice.tags.map(t => (
                      <span key={t} style={{ background: "#1e293b", padding: "0.15rem 0.4rem", borderRadius: "3px", color: "#94a3b8", fontSize: "0.7rem" }}>
                        {t}
                      </span>
                    ))}
                  </div>
                </div>

                <div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>POSTURE &amp; COMPLIANCE</div>
                  <div style={{ fontSize: "1.2rem", fontWeight: 700, color: selectedDevice.posture_score >= 80 ? "#22c55e" : "#eab308" }}>
                    {selectedDevice.posture_score} / 100 ({selectedDevice.compliance_status})
                  </div>
                </div>

                <div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>LAST OBSERVED HEARTBEAT</div>
                  <div style={{ color: "#cbd5e1" }}>{selectedDevice.last_heartbeat}</div>
                </div>

                <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
                  <button
                    onClick={() => setActiveTab("posture")}
                    style={{ flex: 1, padding: "0.5rem", background: "rgba(56, 189, 248, 0.15)", border: "1px solid #38bdf8", borderRadius: "6px", color: "#38bdf8", cursor: "pointer", fontSize: "0.8rem", fontWeight: 600 }}
                  >
                    Evaluate ZT
                  </button>
                  <button
                    onClick={() => setActiveTab("remote")}
                    style={{ flex: 1, padding: "0.5rem", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px", color: "#f8fafc", cursor: "pointer", fontSize: "0.8rem" }}
                  >
                    Remote Triage
                  </button>
                </div>
              </div>
            ) : (
              <div style={{ color: "#64748b", textAlign: "center", padding: "2rem 0" }}>No device selected</div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: ZERO TRUST & POSTURE EVALUATION */}
      {activeTab === "posture" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem" }}>
          {/* Posture Factor Breakdown */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <ShieldCheck size={20} color="#22c55e" />
              Posture Criteria Breakdown: {selectedDevice?.device_name}
            </h3>

            {postureData ? (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem", padding: "0.75rem", background: "rgba(30, 41, 59, 0.6)", borderRadius: "8px" }}>
                  <div>
                    <div style={{ color: "#94a3b8", fontSize: "0.8rem" }}>OVERALL SCORE</div>
                    <div style={{ fontSize: "1.6rem", fontWeight: 700, color: postureData.posture_score >= 80 ? "#22c55e" : "#eab308" }}>
                      {postureData.posture_score} / 100
                    </div>
                  </div>
                  <span style={{
                    padding: "0.4rem 0.8rem",
                    borderRadius: "6px",
                    fontWeight: 700,
                    fontSize: "0.85rem",
                    background: postureData.compliance_status === "COMPLIANT" ? "rgba(34, 197, 94, 0.2)" : "rgba(234, 179, 8, 0.2)",
                    color: postureData.compliance_status === "COMPLIANT" ? "#22c55e" : "#eab308"
                  }}>
                    {postureData.compliance_status}
                  </span>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
                  {postureData.factors.map(f => (
                    <div
                      key={f.factor}
                      style={{
                        padding: "0.75rem",
                        background: "#1e293b",
                        borderRadius: "6px",
                        borderLeft: `4px solid ${f.status === "PASS" ? "#22c55e" : f.status === "PARTIAL" || f.status === "WARNING" ? "#eab308" : "#ef4444"}`
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.25rem" }}>
                        <span style={{ fontWeight: 600, color: "#f8fafc", fontSize: "0.85rem" }}>{f.factor}</span>
                        <span style={{ fontWeight: 700, color: f.points > 0 ? "#22c55e" : "#ef4444", fontSize: "0.85rem" }}>
                          +{f.points} / {f.max_points} pts
                        </span>
                      </div>
                      <div style={{ color: "#94a3b8", fontSize: "0.75rem" }}>{f.detail}</div>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div style={{ color: "#64748b", padding: "2rem 0", textAlign: "center" }}>Select a device to view posture breakdown</div>
            )}
          </div>

          {/* Context-Aware Zero Trust Evaluator */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Lock size={20} color="#38bdf8" />
              Live Zero Trust Policy Evaluator
            </h3>

            <div style={{ marginBottom: "1rem" }}>
              <label style={{ display: "block", color: "#94a3b8", fontSize: "0.8rem", marginBottom: "0.3rem" }}>
                Target Protected Resource
              </label>
              <select
                value={evalResource}
                onChange={e => setEvalResource(e.target.value)}
                style={{ width: "100%", padding: "0.6rem", background: "#1e293b", border: "1px solid #334155", borderRadius: "6px", color: "#f8fafc", fontSize: "0.85rem" }}
              >
                <option value="prod-k8s-cluster">Production Kubernetes Cluster (Min Posture 85, Servers/Engineering, MFA)</option>
                <option value="finance-database-core">Finance Database Gateway (Min Posture 90, Finance/Executive, Approval)</option>
                <option value="internal-git-repos">Internal Code Repository (Min Posture 75, Engineering/Default)</option>
                <option value="device-remote-diagnostics">Device Remote Diagnostics (Min Posture 80, Operator Approval)</option>
              </select>
            </div>

            <button
              onClick={handleEvaluateAccess}
              disabled={evalLoading || !selectedDevice}
              style={{
                width: "100%",
                padding: "0.65rem",
                background: "#38bdf8",
                border: "none",
                borderRadius: "6px",
                color: "#0f172a",
                fontWeight: 700,
                cursor: "pointer",
                marginBottom: "1rem"
              }}
            >
              {evalLoading ? "Evaluating Zero Trust Criteria..." : `Evaluate Access for ${selectedDevice?.device_name || "Device"}`}
            </button>

            {evalResult && (
              <div style={{
                padding: "1rem",
                borderRadius: "8px",
                background: evalResult.decision === "ALLOW" ? "rgba(34, 197, 94, 0.12)" : evalResult.decision === "REQUIRE_STEP_UP_APPROVAL" ? "rgba(234, 179, 8, 0.12)" : "rgba(239, 68, 68, 0.12)",
                border: `1px solid ${evalResult.decision === "ALLOW" ? "rgba(34, 197, 94, 0.4)" : evalResult.decision === "REQUIRE_STEP_UP_APPROVAL" ? "rgba(234, 179, 8, 0.4)" : "rgba(239, 68, 68, 0.4)"}`
              }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.5rem" }}>
                  <span style={{ color: "#94a3b8", fontSize: "0.8rem" }}>ACCESS DECISION</span>
                  <span style={{
                    fontWeight: 800,
                    fontSize: "0.95rem",
                    color: evalResult.decision === "ALLOW" ? "#22c55e" : evalResult.decision === "REQUIRE_STEP_UP_APPROVAL" ? "#eab308" : "#ef4444"
                  }}>
                    {evalResult.decision}
                  </span>
                </div>

                <div style={{ fontSize: "0.8rem", color: "#cbd5e1", marginBottom: "0.5rem" }}>
                  <strong>Matched Policy:</strong> {evalResult.policy_matched || "None"}
                </div>

                <div style={{ fontSize: "0.75rem", color: "#94a3b8" }}>
                  <div style={{ fontWeight: 600, marginBottom: "0.25rem" }}>Evaluation Reasons:</div>
                  <ul style={{ margin: 0, paddingLeft: "1.2rem" }}>
                    {evalResult.reasons.map((r, idx) => (
                      <li key={idx}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: SECURE REMOTE ACCESS & COMMANDS */}
      {activeTab === "remote" && (
        <div style={{ display: "grid", gridTemplateColumns: "380px 1fr", gap: "1.5rem" }}>
          {/* Command Stager */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem", height: "fit-content" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Terminal size={20} color="#38bdf8" />
              Stage Remote Diagnostic Task
            </h3>

            <div style={{ background: "rgba(56, 189, 248, 0.08)", border: "1px solid rgba(56, 189, 248, 0.2)", borderRadius: "6px", padding: "0.6rem", fontSize: "0.75rem", color: "#94a3b8", marginBottom: "1rem" }}>
              🔒 <strong>Zero Public Port Exposure:</strong> Commands execute over authenticated AgentShield broker. Sensitive commands automatically create approval tickets.
            </div>

            <form onSubmit={handleStageRemoteCommand}>
              <div style={{ marginBottom: "0.8rem" }}>
                <label style={{ display: "block", color: "#94a3b8", fontSize: "0.8rem", marginBottom: "0.25rem" }}>Target Device</label>
                <input
                  type="text"
                  readOnly
                  value={`${selectedDevice?.device_name || "None"} (${selectedDevice?.id || ""})`}
                  style={{ width: "100%", padding: "0.5rem", background: "#1e293b", border: "1px solid #334155", borderRadius: "4px", color: "#94a3b8", fontSize: "0.85rem" }}
                />
              </div>

              <div style={{ marginBottom: "0.8rem" }}>
                <label style={{ display: "block", color: "#94a3b8", fontSize: "0.8rem", marginBottom: "0.25rem" }}>Whitelisted Command</label>
                <select
                  value={commandType}
                  onChange={e => setCommandType(e.target.value)}
                  style={{ width: "100%", padding: "0.5rem", background: "#1e293b", border: "1px solid #334155", borderRadius: "4px", color: "#f8fafc", fontSize: "0.85rem" }}
                >
                  <option value="RUN_DIAGNOSTIC_TRIAGE">RUN_DIAGNOSTIC_TRIAGE (Read-only, Immediate)</option>
                  <option value="GATHER_SYSTEM_LOGS">GATHER_SYSTEM_LOGS (Read-only, Immediate)</option>
                  <option value="FLUSH_DNS_CACHE">FLUSH_DNS_CACHE (Requires Operator Approval)</option>
                  <option value="RESTART_SECURITY_AGENT">RESTART_SECURITY_AGENT (Requires Operator Approval)</option>
                  <option value="AUDIT_NETWORK_ADAPTERS">AUDIT_NETWORK_ADAPTERS (Read-only, Immediate)</option>
                  <option value="ISOLATE_NETWORK_EGRESS">ISOLATE_NETWORK_EGRESS (High Impact, Approval Gate)</option>
                </select>
              </div>

              <div style={{ marginBottom: "1rem" }}>
                <label style={{ display: "block", color: "#94a3b8", fontSize: "0.8rem", marginBottom: "0.25rem" }}>Justification / Reason</label>
                <input
                  type="text"
                  placeholder="e.g., Routine health verification or triage"
                  value={commandNote}
                  onChange={e => setCommandNote(e.target.value)}
                  style={{ width: "100%", padding: "0.5rem", background: "#1e293b", border: "1px solid #334155", borderRadius: "4px", color: "#f8fafc", fontSize: "0.85rem" }}
                />
              </div>

              <button
                type="submit"
                disabled={stagingLoading || !selectedDevice}
                style={{
                  width: "100%",
                  padding: "0.6rem",
                  background: "#38bdf8",
                  border: "none",
                  borderRadius: "6px",
                  color: "#0f172a",
                  fontWeight: 700,
                  cursor: "pointer",
                  fontSize: "0.85rem"
                }}
              >
                {stagingLoading ? "Staging..." : "Stage Remote Task"}
              </button>
            </form>
          </div>

          {/* Command History & Execution Queue */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Activity size={20} color="#22c55e" />
              Recent Remote Tasks &amp; Outputs
            </h3>

            <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              {remoteCommands.length === 0 ? (
                <div style={{ color: "#64748b", padding: "2rem 0", textAlign: "center" }}>No remote commands staged yet.</div>
              ) : (
                remoteCommands.map(cmd => (
                  <div key={cmd.command_id} style={{ background: "#1e293b", border: "1px solid #334155", borderRadius: "6px", padding: "0.85rem" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.4rem" }}>
                      <span style={{ fontWeight: 600, color: "#f8fafc", fontSize: "0.85rem" }}>
                        {cmd.command_type} • <code style={{ color: "#38bdf8" }}>{cmd.device_id}</code>
                      </span>
                      <span style={{
                        padding: "0.15rem 0.5rem",
                        borderRadius: "4px",
                        fontSize: "0.7rem",
                        fontWeight: 700,
                        background: cmd.status === "COMPLETED" ? "rgba(34, 197, 94, 0.2)" : "rgba(234, 179, 8, 0.2)",
                        color: cmd.status === "COMPLETED" ? "#22c55e" : "#eab308"
                      }}>
                        {cmd.status}
                      </span>
                    </div>

                    <div style={{ fontSize: "0.75rem", color: "#94a3b8", marginBottom: "0.4rem" }}>
                      Requested by <strong>{cmd.requested_by}</strong> on {cmd.created_at}
                    </div>

                    {cmd.status === "PENDING_APPROVAL" && (
                      <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginTop: "0.4rem" }}>
                        <span style={{ fontSize: "0.75rem", color: "#eab308" }}>Awaiting human approval in queue (Ticket #{cmd.approval_id})</span>
                        <button
                          onClick={() => handleExecuteCommand(cmd.command_id)}
                          style={{ padding: "0.25rem 0.6rem", background: "#22c55e", border: "none", borderRadius: "4px", color: "#0f172a", fontWeight: 700, cursor: "pointer", fontSize: "0.7rem" }}
                        >
                          Execute (Simulate Approved)
                        </button>
                      </div>
                    )}

                    {cmd.result && Object.keys(cmd.result).length > 0 && (
                      <pre style={{ margin: "0.5rem 0 0", background: "#0b0f19", padding: "0.6rem", borderRadius: "4px", color: "#86efac", fontSize: "0.75rem", overflowX: "auto" }}>
                        {JSON.stringify(cmd.result, null, 2)}
                      </pre>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: CROSS-DEVICE CAMPAIGNS */}
      {activeTab === "campaigns" && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1rem" }}>
            <p style={{ margin: 0, color: "#94a3b8", fontSize: "0.85rem" }}>
              Multi-endpoint threat correlation identifies attacks propagating across multiple workstations.
            </p>
            <button
              onClick={handleTriggerCorrelations}
              className="btn btn-secondary"
              style={{ display: "flex", alignItems: "center", gap: "0.4rem", padding: "0.4rem 0.8rem", fontSize: "0.85rem" }}
            >
              <Zap size={14} /> Run Fleet Correlation
            </button>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: "1rem" }}>
            {correlations.length === 0 ? (
              <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "2rem", textAlign: "center", color: "#64748b", gridColumn: "1 / -1" }}>
                Zero cross-device threat campaigns detected across the fleet.
              </div>
            ) : (
              correlations.map(corr => (
                <div key={corr.correlation_id} style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "0.5rem" }}>
                    <span style={{
                      padding: "0.2rem 0.5rem",
                      borderRadius: "4px",
                      fontSize: "0.75rem",
                      fontWeight: 700,
                      background: corr.severity === "CRITICAL" ? "rgba(239, 68, 68, 0.2)" : "rgba(234, 179, 8, 0.2)",
                      color: corr.severity === "CRITICAL" ? "#ef4444" : "#eab308"
                    }}>
                      {corr.severity} • {corr.threat_type}
                    </span>
                    <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Confidence: {(corr.confidence_score * 100).toFixed(0)}%</span>
                  </div>

                  <h4 style={{ margin: "0.5rem 0", color: "#f8fafc", fontSize: "1rem" }}>{corr.campaign_name}</h4>
                  <div style={{ fontSize: "0.8rem", color: "#cbd5e1", marginBottom: "0.5rem" }}>
                    <strong>Indicator:</strong> <code style={{ color: "#38bdf8" }}>{corr.indicator_value}</code>
                  </div>

                  <div style={{ fontSize: "0.75rem", color: "#94a3b8", marginBottom: "0.5rem" }}>
                    <strong>Affected Endpoints ({corr.affected_device_ids.length}):</strong> {corr.affected_device_ids.join(", ")}
                  </div>

                  {corr.evidence && (
                    <pre style={{ margin: "0.5rem 0 0", background: "#1e293b", padding: "0.5rem", borderRadius: "4px", color: "#cbd5e1", fontSize: "0.7rem", overflowX: "auto" }}>
                      {JSON.stringify(corr.evidence, null, 2)}
                    </pre>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 5: LIFECYCLE & RE-ENROLLMENT */}
      {activeTab === "lifecycle" && (
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem" }}>
          {/* Lifecycle Actions */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Power size={20} color="#38bdf8" />
              Device Lifecycle Controls: {selectedDevice?.device_name}
            </h3>

            <p style={{ color: "#94a3b8", fontSize: "0.85rem", marginBottom: "1rem" }}>
              Control endpoint monitoring status and manage device credential lifecycle safely with audit logging.
            </p>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem" }}>
              <button
                onClick={() => handleLifecycle("PAUSE")}
                style={{ padding: "0.75rem", background: "rgba(234, 179, 8, 0.12)", border: "1px solid rgba(234, 179, 8, 0.3)", borderRadius: "6px", color: "#eab308", cursor: "pointer", fontWeight: 600, fontSize: "0.85rem" }}
              >
                Pause Telemetry
              </button>
              <button
                onClick={() => handleLifecycle("RESUME")}
                style={{ padding: "0.75rem", background: "rgba(34, 197, 94, 0.12)", border: "1px solid rgba(34, 197, 94, 0.3)", borderRadius: "6px", color: "#22c55e", cursor: "pointer", fontWeight: 600, fontSize: "0.85rem" }}
              >
                Resume Telemetry
              </button>
              <button
                onClick={() => handleLifecycle("DISCONNECT")}
                style={{ padding: "0.75rem", background: "rgba(148, 163, 184, 0.12)", border: "1px solid rgba(148, 163, 184, 0.3)", borderRadius: "6px", color: "#cbd5e1", cursor: "pointer", fontWeight: 600, fontSize: "0.85rem" }}
              >
                Disconnect Session
              </button>
              <button
                onClick={() => handleLifecycle("REVOKE")}
                style={{ padding: "0.75rem", background: "rgba(239, 68, 68, 0.15)", border: "1px solid rgba(239, 68, 68, 0.4)", borderRadius: "6px", color: "#ef4444", cursor: "pointer", fontWeight: 600, fontSize: "0.85rem" }}
              >
                Revoke Credentials
              </button>
            </div>

            <div style={{ marginTop: "1.5rem", borderTop: "1px solid #1e293b", paddingTop: "1rem" }}>
              <h4 style={{ margin: "0 0 0.5rem", color: "#f8fafc", fontSize: "0.95rem" }}>Re-Enrollment Authorization</h4>
              <p style={{ color: "#94a3b8", fontSize: "0.8rem", marginBottom: "0.8rem" }}>
                Generate a secure 24-hour re-enrollment authorization challenge to rotate keys without losing device history.
              </p>
              <button
                onClick={() => handleLifecycle("REENROLL")}
                style={{ width: "100%", padding: "0.6rem", background: "#38bdf8", border: "none", borderRadius: "6px", color: "#0f172a", fontWeight: 700, cursor: "pointer", fontSize: "0.85rem" }}
              >
                Generate Re-Enrollment Challenge
              </button>

              {reenrollToken && (
                <div style={{ marginTop: "1rem", padding: "0.8rem", background: "#1e293b", borderRadius: "6px", border: "1px solid #38bdf8" }}>
                  <div style={{ color: "#94a3b8", fontSize: "0.75rem" }}>CHALLENGE AUTHORIZATION TOKEN</div>
                  <div style={{ fontSize: "1.1rem", fontWeight: 700, color: "#38bdf8", letterSpacing: "0.05em", margin: "0.3rem 0" }}>
                    {reenrollToken}
                  </div>
                  <div style={{ color: "#64748b", fontSize: "0.75rem" }}>Share with workstation technician to finalize key rotation.</div>
                </div>
              )}
            </div>
          </div>

          {/* Zero Trust Device Policies */}
          <div style={{ background: "#0f172a", border: "1px solid #1e293b", borderRadius: "10px", padding: "1.25rem" }}>
            <h3 style={{ margin: "0 0 1rem", fontSize: "1.1rem", color: "#f8fafc", display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <Shield size={20} color="#38bdf8" />
              Active Zero Trust Device Policies
            </h3>

            <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
              {policies.map(p => (
                <div key={p.id} style={{ background: "#1e293b", borderRadius: "6px", padding: "0.75rem", borderLeft: "3px solid #38bdf8" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.2rem" }}>
                    <span style={{ fontWeight: 600, color: "#f8fafc", fontSize: "0.85rem" }}>{p.policy_name}</span>
                    <span style={{ color: "#38bdf8", fontWeight: 700, fontSize: "0.8rem" }}>Min: {p.min_posture_score}</span>
                  </div>
                  <div style={{ color: "#94a3b8", fontSize: "0.75rem" }}>Resource: <code style={{ color: "#cbd5e1" }}>{p.resource_name}</code></div>
                  <div style={{ color: "#64748b", fontSize: "0.7rem", marginTop: "0.2rem" }}>
                    Allowed: {p.allowed_groups.join(", ")} | MFA: {p.require_mfa ? "YES" : "NO"} | Approval: {p.require_operator_approval ? "YES" : "NO"}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
