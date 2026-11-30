import React, { useState, useEffect } from "react";
import {
  Boxes, Cpu, Shield, ShieldCheck, ShieldAlert, Play, Pause, RefreshCw,
  AlertTriangle, CheckCircle2, XCircle, Clock, Zap, ArrowRight, Layers,
  UserCheck, Terminal, Filter, Eye, ChevronRight, Activity, Globe, Mail,
  Folder, Lock, AlertCircle, FileText, Check, X, Laptop, Network,
  Search, Info, ExternalLink, ChevronDown
} from "lucide-react";
import {
  getOrchestratorAgents,
  updateOrchestratorAgentStatus,
  planOrchestratorTask,
  createOrchestratorTask,
  getOrchestratorTasks,
  getOrchestratorTask,
  executeOrchestratorTask,
  cancelOrchestratorTask,
  pauseOrchestratorTask,
  OrchestratorAgent,
  OrchestratorTask,
  OrchestratorTaskStep,
  TaskPlanResponse,
  request
} from "../api";
import { Approval } from "../types";

export const AgentOrchestratorPage: React.FC = () => {
  // Tabs
  const [activeTab, setActiveTab] = useState<"fleet" | "planner" | "execution" | "history" | "approvals">("fleet");

  // Agents Fleet State
  const [agents, setAgents] = useState<OrchestratorAgent[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<OrchestratorAgent | null>(null);

  // Task Planner State
  const [objectiveInput, setObjectiveInput] = useState("");
  const [isPlanning, setIsPlanning] = useState(false);
  const [currentPlan, setCurrentPlan] = useState<TaskPlanResponse | null>(null);
  const [isCreatingTask, setIsCreatingTask] = useState(false);

  // Execution & Live Task State
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [activeTask, setActiveTask] = useState<OrchestratorTask | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);
  const [selectedStep, setSelectedStep] = useState<OrchestratorTaskStep | null>(null);

  // Task History State
  const [tasks, setTasks] = useState<OrchestratorTask[]>([]);
  const [historyFilter, setHistoryFilter] = useState<string>("ALL");

  // Approvals State
  const [pendingApprovals, setPendingApprovals] = useState<Approval[]>([]);
  const [approvingTicketId, setApprovingTicketId] = useState<number | string | null>(null);

  // Common UI State
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successNotice, setSuccessNotice] = useState<string | null>(null);

  // Fetch initial data
  useEffect(() => {
    loadAllData();
  }, []);

  // Poll active task if it is running or pending
  useEffect(() => {
    let interval: any = null;
    if (activeTaskId && activeTask && (activeTask.status === "EXECUTING" || activeTask.status === "PENDING")) {
      interval = setInterval(() => {
        refreshActiveTask(activeTaskId);
      }, 3000);
    }
    return () => {
      if (interval) clearInterval(interval);
    };
  }, [activeTaskId, activeTask?.status]);

  const loadAllData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [agentList, taskList, appList] = await Promise.all([
        getOrchestratorAgents().catch(() => []),
        getOrchestratorTasks({ limit: 50 }).catch(() => []),
        request<Approval[]>("/api/approvals").catch(() => [])
      ]);
      setAgents(agentList);
      setTasks(taskList);
      setPendingApprovals(appList.filter((a) => a.status === "PENDING"));

      if (!activeTaskId && taskList.length > 0) {
        const runningOrPaused = taskList.find(
          (t) => t.status === "EXECUTING" || t.status === "PAUSED_WAITING_APPROVAL"
        );
        const mostRecent = runningOrPaused || taskList[0];
        setActiveTaskId(mostRecent.id);
        setActiveTask(mostRecent);
      }
    } catch (err: any) {
      setError(err?.message || "Failed to load orchestrator data");
    } finally {
      setLoading(false);
    }
  };

  const refreshActiveTask = async (taskId: string) => {
    try {
      const updated = await getOrchestratorTask(taskId);
      setActiveTask(updated);
      setTasks((prev) => prev.map((t) => (t.id === taskId ? updated : t)));
    } catch {
      // Silently fail on polling error
    }
  };

  const handlePlanObjective = async (obj?: string) => {
    const targetObj = (obj || objectiveInput).trim();
    if (!targetObj) {
      setError("Please enter a user objective for the task planner");
      return;
    }
    setIsPlanning(true);
    setError(null);
    try {
      const plan = await planOrchestratorTask(targetObj);
      setCurrentPlan(plan);
      setObjectiveInput(targetObj);
      setSuccessNotice(`Generated multi-agent plan with ${plan.total_steps} steps`);
      setTimeout(() => setSuccessNotice(null), 4000);
    } catch (err: any) {
      setError(err?.message || "Failed to generate multi-agent plan");
    } finally {
      setIsPlanning(false);
    }
  };

  const handleCreateAndExecute = async (autoExecute: boolean = true) => {
    const targetObj = (objectiveInput || currentPlan?.objective || "").trim();
    if (!targetObj) {
      setError("Objective is required to initiate task");
      return;
    }
    setIsCreatingTask(true);
    setError(null);
    try {
      const task = await createOrchestratorTask(targetObj, autoExecute);
      setActiveTaskId(task.id);
      setActiveTask(task);
      setTasks((prev) => [task, ...prev.filter((t) => t.id !== task.id)]);
      setActiveTab("execution");
      setSuccessNotice(`Task ${task.id} ${autoExecute ? "initiated and executing" : "created"}`);
      setTimeout(() => setSuccessNotice(null), 4000);
    } catch (err: any) {
      setError(err?.message || "Failed to create orchestrator task");
    } finally {
      setIsCreatingTask(false);
    }
  };

  const handleExecuteExistingTask = async (taskId: string) => {
    setIsExecuting(true);
    setError(null);
    try {
      const task = await executeOrchestratorTask(taskId);
      setActiveTask(task);
      setTasks((prev) => prev.map((t) => (t.id === taskId ? task : t)));
      setSuccessNotice(`Task ${taskId} resumed / executed`);
      setTimeout(() => setSuccessNotice(null), 4000);
    } catch (err: any) {
      setError(err?.message || "Task execution failed");
    } finally {
      setIsExecuting(false);
    }
  };

  const handleCancelTask = async (taskId: string) => {
    try {
      await cancelOrchestratorTask(taskId, "Cancelled by operator via orchestrator dashboard");
      await refreshActiveTask(taskId);
      setSuccessNotice(`Task ${taskId} cancelled`);
      setTimeout(() => setSuccessNotice(null), 4000);
    } catch (err: any) {
      setError(err?.message || "Failed to cancel task");
    }
  };

  const handlePauseTask = async (taskId: string) => {
    try {
      await pauseOrchestratorTask(taskId, "Paused by operator via Multi-Agent Control Center");
      await refreshActiveTask(taskId);
      setSuccessNotice(`Task ${taskId} paused`);
      setTimeout(() => setSuccessNotice(null), 4000);
    } catch (err: any) {
      setError(err?.message || "Failed to pause task");
    }
  };

  const handleToggleAgentStatus = async (agent: OrchestratorAgent) => {
    const nextStatus = agent.status === "ACTIVE" ? "PAUSED" : "ACTIVE";
    try {
      const res = await updateOrchestratorAgentStatus(agent.id, nextStatus);
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? res.agent : a)));
      if (selectedAgent?.id === agent.id) {
        setSelectedAgent(res.agent);
      }
    } catch (err: any) {
      setError(err?.message || "Failed to toggle agent status");
    }
  };

  const handleDecideApproval = async (approvalId: number | string, decision: "APPROVE" | "REJECT") => {
    setApprovingTicketId(approvalId);
    try {
      await request(`/api/approvals/${approvalId}/decision`, {
        method: "POST",
        body: JSON.stringify({
          decision,
          rationale: `Human operator decision via Agent Orchestrator: ${decision}`
        })
      });
      setSuccessNotice(`Approval ticket ${approvalId} ${decision.toLowerCase()}d`);
      setTimeout(() => setSuccessNotice(null), 4000);

      // Refresh approvals & active task
      const updatedApprovals = await request<Approval[]>("/api/approvals");
      setPendingApprovals(updatedApprovals.filter((a) => a.status === "PENDING"));
      if (activeTaskId) {
        await refreshActiveTask(activeTaskId);
      }
    } catch (err: any) {
      setError(err?.message || `Failed to ${decision} ticket`);
    } finally {
      setApprovingTicketId(null);
    }
  };

  const getAgentIcon = (type: string) => {
    switch (type) {
      case "windows":
        return <Laptop className="w-5 h-5 text-blue-400" />;
      case "browser":
        return <Globe className="w-5 h-5 text-indigo-400" />;
      case "gmail":
        return <Mail className="w-5 h-5 text-red-400" />;
      case "file_explorer":
        return <Folder className="w-5 h-5 text-amber-400" />;
      case "cybersecurity":
        return <ShieldAlert className="w-5 h-5 text-emerald-400" />;
      case "network":
        return <Network className="w-5 h-5 text-cyan-400" />;
      case "monitoring":
        return <Activity className="w-5 h-5 text-purple-400" />;
      default:
        return <Cpu className="w-5 h-5 text-gray-400" />;
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "ACTIVE":
      case "COMPLETED":
      case "HEALTHY":
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800">
            <CheckCircle2 className="w-3.5 h-3.5" />
            {status}
          </span>
        );
      case "EXECUTING":
      case "RUNNING":
      case "PLANNING":
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-950 text-blue-400 border border-blue-800 animate-pulse">
            <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            {status}
          </span>
        );
      case "PAUSED_WAITING_APPROVAL":
      case "WAITING_APPROVAL":
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-950 text-amber-400 border border-amber-800">
            <UserCheck className="w-3.5 h-3.5" />
            WAITING APPROVAL
          </span>
        );
      case "PAUSED":
      case "DEGRADED":
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-yellow-950 text-yellow-400 border border-yellow-800">
            <Pause className="w-3.5 h-3.5" />
            {status}
          </span>
        );
      case "FAILED":
      case "CANCELLED":
      case "DISABLED":
      case "UNREACHABLE":
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-950 text-red-400 border border-red-800">
            <XCircle className="w-3.5 h-3.5" />
            {status}
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-gray-900 text-gray-400 border border-gray-700">
            <Clock className="w-3.5 h-3.5" />
            {status}
          </span>
        );
    }
  };

  const presetWorkflows = [
    {
      title: "Complete Laptop Security Audit",
      desc: "Coordinate Windows endpoint, Network scanner, System monitor, and Security intelligence agents to audit system health.",
      objective: "Perform complete laptop security audit"
    },
    {
      title: "Document Threat & DLP Analysis",
      desc: "Scan authorized directories, extract text, detect sensitive data, and inspect executables with the File Explorer agent.",
      objective: "Scan authorized files and analyze document security threats"
    },
    {
      title: "Email Triage & Phishing Defense",
      desc: "Analyze unread emails for phishing heuristics, verify sender domains, and summarize critical communications.",
      objective: "Perform email security triage and phishing investigation"
    },
    {
      title: "Network & Port Sweep",
      desc: "Audit open local ports, identify anomalous network connections, and flag suspicious external sockets.",
      objective: "Conduct complete network vulnerability scan and anomalous port check"
    }
  ];

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-gray-900 border border-gray-800 rounded-xl p-6">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-lg bg-indigo-950/80 border border-indigo-700/50 text-indigo-400">
              <Boxes className="w-7 h-7" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
                AMOJA AI Central Orchestrator
                <span className="text-xs font-semibold uppercase tracking-wider px-2 py-0.5 rounded bg-indigo-900/60 text-indigo-300 border border-indigo-700/50">
                  Zero-Trust Control Plane
                </span>
              </h1>
              <p className="text-sm text-gray-400 mt-0.5">
                Multi-agent coordination, automated dependency execution, and human-in-the-loop security governance.
              </p>
            </div>
          </div>
        </div>

        {/* Global Controls & Status Badges */}
        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-gray-800/80 border border-gray-700 text-xs text-gray-300">
            <Cpu className="w-4 h-4 text-emerald-400" />
            <span>Fleet: <strong className="text-white">{agents.filter((a) => a.status === "ACTIVE").length}/{agents.length}</strong> Active</span>
          </div>
          {pendingApprovals.length > 0 && (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-amber-950/80 border border-amber-800 text-xs text-amber-300 animate-pulse">
              <AlertTriangle className="w-4 h-4" />
              <span><strong>{pendingApprovals.length}</strong> Approvals Needed</span>
            </div>
          )}
          <button
            onClick={loadAllData}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-200 text-xs rounded-lg transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* Global Alerts / Notices */}
      {error && (
        <div className="flex items-center justify-between p-4 bg-red-950/80 border border-red-800 rounded-lg text-red-200 text-sm">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
            <span>{error}</span>
          </div>
          <button onClick={() => setError(null)} className="text-red-400 hover:text-red-200">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {successNotice && (
        <div className="flex items-center justify-between p-4 bg-emerald-950/80 border border-emerald-800 rounded-lg text-emerald-200 text-sm">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-5 h-5 flex-shrink-0" />
            <span>{successNotice}</span>
          </div>
          <button onClick={() => setSuccessNotice(null)} className="text-emerald-400 hover:text-emerald-200">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex items-center border-b border-gray-800 gap-2 overflow-x-auto">
        <button
          onClick={() => setActiveTab("fleet")}
          className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
            activeTab === "fleet"
              ? "border-indigo-500 text-indigo-400 bg-gray-900/50"
              : "border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700"
          }`}
        >
          <Cpu className="w-4 h-4" />
          Specialized Agents Fleet ({agents.length})
        </button>

        <button
          onClick={() => setActiveTab("planner")}
          className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
            activeTab === "planner"
              ? "border-indigo-500 text-indigo-400 bg-gray-900/50"
              : "border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700"
          }`}
        >
          <Zap className="w-4 h-4" />
          Task Planner & Objectives
        </button>

        <button
          onClick={() => setActiveTab("execution")}
          className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
            activeTab === "execution"
              ? "border-indigo-500 text-indigo-400 bg-gray-900/50"
              : "border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700"
          }`}
        >
          <Activity className="w-4 h-4" />
          Live Task Execution {activeTask && `(${activeTask.id})`}
        </button>

        <button
          onClick={() => setActiveTab("history")}
          className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
            activeTab === "history"
              ? "border-indigo-500 text-indigo-400 bg-gray-900/50"
              : "border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700"
          }`}
        >
          <Clock className="w-4 h-4" />
          Task History ({tasks.length})
        </button>

        <button
          onClick={() => setActiveTab("approvals")}
          className={`flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap relative ${
            activeTab === "approvals"
              ? "border-indigo-500 text-indigo-400 bg-gray-900/50"
              : "border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700"
          }`}
        >
          <UserCheck className="w-4 h-4" />
          Human Approvals
          {pendingApprovals.length > 0 && (
            <span className="ml-1.5 px-2 py-0.5 rounded-full text-xs bg-amber-600 text-white font-bold">
              {pendingApprovals.length}
            </span>
          )}
        </button>
      </div>

      {/* TAB 1: SPECIALIZED AGENTS FLEET */}
      {activeTab === "fleet" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {agents.map((agent) => (
              <div
                key={agent.id}
                className={`bg-gray-900 border rounded-xl p-5 transition-all flex flex-col justify-between ${
                  selectedAgent?.id === agent.id ? "border-indigo-500 ring-1 ring-indigo-500" : "border-gray-800 hover:border-gray-700"
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <div className="p-2.5 rounded-lg bg-gray-800 border border-gray-700">
                        {getAgentIcon(agent.type)}
                      </div>
                      <div>
                        <h3 className="font-semibold text-white text-base leading-tight">{agent.name}</h3>
                        <p className="text-xs text-gray-400 font-mono mt-0.5">{agent.id}</p>
                      </div>
                    </div>
                    {getStatusBadge(agent.status)}
                  </div>

                  <p className="text-xs text-gray-300 mt-3 line-clamp-2">{agent.description}</p>

                  {/* Capabilities Tags */}
                  <div className="mt-3">
                    <span className="text-[10px] uppercase font-semibold text-gray-400 tracking-wider">Capabilities:</span>
                    <div className="flex flex-wrap gap-1.5 mt-1.5">
                      {agent.capabilities.map((cap, i) => (
                        <span key={i} className="text-xs px-2 py-0.5 rounded bg-gray-800 text-gray-300 border border-gray-700">
                          {cap}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Governance & Permissions */}
                  <div className="mt-3 pt-3 border-t border-gray-800 flex items-center justify-between text-xs text-gray-400">
                    <span className="flex items-center gap-1">
                      <Lock className="w-3.5 h-3.5 text-amber-400" />
                      Approvals: {agent.permissions?.requires_approval_for?.length || 0} actions
                    </span>
                    <span className="flex items-center gap-1">
                      <Terminal className="w-3.5 h-3.5 text-blue-400" />
                      {agent.permissions?.read_only ? "Read-Only" : "Read-Write Gated"}
                    </span>
                  </div>
                </div>

                <div className="mt-4 pt-3 border-t border-gray-800 flex items-center justify-between">
                  <button
                    onClick={() => setSelectedAgent(agent)}
                    className="text-xs text-indigo-400 hover:text-indigo-300 font-medium flex items-center gap-1"
                  >
                    Inspect Agent <ChevronRight className="w-3.5 h-3.5" />
                  </button>

                  <button
                    onClick={() => handleToggleAgentStatus(agent)}
                    className={`text-xs px-2.5 py-1 rounded border font-medium transition-colors ${
                      agent.status === "ACTIVE"
                        ? "bg-red-950/60 text-red-300 border-red-800 hover:bg-red-900/60"
                        : "bg-emerald-950/60 text-emerald-300 border-emerald-800 hover:bg-emerald-900/60"
                    }`}
                  >
                    {agent.status === "ACTIVE" ? "Pause Agent" : "Activate Agent"}
                  </button>
                </div>
              </div>
            ))}
          </div>

          {/* Inspect Agent Modal / Drawer */}
          {selectedAgent && (
            <div className="bg-gray-900 border border-indigo-800/60 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-lg bg-gray-800 border border-gray-700">
                    {getAgentIcon(selectedAgent.type)}
                  </div>
                  <div>
                    <h3 className="text-lg font-bold text-white">{selectedAgent.name}</h3>
                    <p className="text-xs text-gray-400 font-mono">{selectedAgent.id} • Endpoint: {selectedAgent.endpoint}</p>
                  </div>
                </div>
                <button
                  onClick={() => setSelectedAgent(null)}
                  className="text-gray-400 hover:text-gray-200"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm bg-gray-950 p-4 rounded-lg border border-gray-800">
                <div>
                  <h4 className="text-xs font-semibold uppercase text-gray-400 tracking-wider mb-2">Permissions & Zero-Trust Posture</h4>
                  <ul className="space-y-1 text-xs text-gray-300">
                    <li>• Mode: <strong>{selectedAgent.permissions?.read_only ? "Strict Read-Only" : "Gated Operations"}</strong></li>
                    <li>• Gated Actions: <strong>{selectedAgent.permissions?.requires_approval_for?.join(", ") || "None"}</strong></li>
                    <li>• Permitted File Types: <strong>{selectedAgent.permissions?.allowed_file_types?.join(", ") || "All permitted"}</strong></li>
                    <li>• Max Network Calls / Task: <strong>{selectedAgent.permissions?.max_network_calls_per_task || "Unlimited"}</strong></li>
                  </ul>
                </div>
                <div>
                  <h4 className="text-xs font-semibold uppercase text-gray-400 tracking-wider mb-2">Health & Telemetry</h4>
                  <ul className="space-y-1 text-xs text-gray-300">
                    <li>• Health Status: <strong className="text-emerald-400">{selectedAgent.health}</strong></li>
                    <li>• Registered Date: {new Date(selectedAgent.created_at).toLocaleString()}</li>
                    <li>• Heartbeat: {new Date(selectedAgent.last_heartbeat).toLocaleString()}</li>
                    <li>• AI Self-Approval Policy: <strong className="text-red-400">Strictly Forbidden (Zero-Trust Enforced)</strong></li>
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: TASK PLANNER & OBJECTIVES */}
      {activeTab === "planner" && (
        <div className="space-y-6">
          {/* Preset Workflows */}
          <div>
            <h2 className="text-sm font-semibold uppercase tracking-wider text-gray-400 mb-3">
              Preset Multi-Agent Workflows
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {presetWorkflows.map((pw, i) => (
                <div
                  key={i}
                  className="bg-gray-900 border border-gray-800 hover:border-indigo-600/60 rounded-xl p-4 transition-all flex flex-col justify-between"
                >
                  <div>
                    <h3 className="font-semibold text-white text-base flex items-center gap-2">
                      <Zap className="w-4 h-4 text-indigo-400" />
                      {pw.title}
                    </h3>
                    <p className="text-xs text-gray-400 mt-1">{pw.desc}</p>
                  </div>
                  <div className="mt-4 pt-3 border-t border-gray-800 flex items-center justify-between">
                    <span className="text-[11px] font-mono text-gray-500 truncate max-w-[200px]">
                      {pw.objective}
                    </span>
                    <button
                      onClick={() => handlePlanObjective(pw.objective)}
                      disabled={isPlanning}
                      className="px-3 py-1.5 bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5"
                    >
                      <Layers className="w-3.5 h-3.5" />
                      Load & Plan
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Custom Objective Input */}
          <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 space-y-4">
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <Terminal className="w-5 h-5 text-indigo-400" />
              Dynamic Task Objective Planner
            </h2>
            <p className="text-xs text-gray-400">
              Enter any high-level objective in English, Hindi, Marathi, or Hinglish. AMOJA AI will decompose it into granular steps, assign specialized agents, and resolve step dependencies.
            </p>

            <div className="flex gap-3">
              <input
                type="text"
                value={objectiveInput}
                onChange={(e) => setObjectiveInput(e.target.value)}
                placeholder="e.g., Audit my laptop security and scan downloaded files for potential malware"
                className="flex-1 bg-gray-950 border border-gray-700 rounded-lg px-4 py-2.5 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-indigo-500"
                onKeyDown={(e) => {
                  if (e.key === "Enter") handlePlanObjective();
                }}
              />
              <button
                onClick={() => handlePlanObjective()}
                disabled={isPlanning || !objectiveInput.trim()}
                className="px-5 py-2.5 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-medium text-sm rounded-lg transition-colors flex items-center gap-2"
              >
                {isPlanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}
                Generate Plan
              </button>
            </div>
          </div>

          {/* Generated Plan Review */}
          {currentPlan && (
            <div className="bg-gray-900 border border-indigo-700/60 rounded-xl p-6 space-y-5">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div>
                  <h3 className="text-lg font-bold text-white">Execution Plan Preview</h3>
                  <p className="text-xs text-gray-400 mt-0.5">Objective: "{currentPlan.objective}"</p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs text-gray-300">
                    Required Agents: <strong>{currentPlan.required_agents.join(", ")}</strong>
                  </span>
                  <button
                    onClick={() => handleCreateAndExecute(true)}
                    disabled={isCreatingTask}
                    className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold text-xs rounded-lg transition-colors flex items-center gap-2"
                  >
                    {isCreatingTask ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                    Initiate & Execute Workflow
                  </button>
                </div>
              </div>

              {/* Step Sequence */}
              <div className="space-y-3">
                {currentPlan.plan_steps.map((s, idx) => (
                  <div
                    key={idx}
                    className="bg-gray-950 border border-gray-800 rounded-lg p-4 flex flex-col md:flex-row md:items-center justify-between gap-3"
                  >
                    <div className="flex items-center gap-3">
                      <span className="w-7 h-7 rounded-full bg-gray-800 border border-gray-700 text-xs font-bold text-gray-300 flex items-center justify-center">
                        {s.step_order}
                      </span>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-white text-sm">{s.action}</span>
                          <span className="text-xs px-2 py-0.5 rounded bg-gray-800 text-indigo-300 border border-gray-700 font-mono">
                            {s.assigned_agent_id}
                          </span>
                          {s.is_parallel_eligible && (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800">
                              PARALLEL READY
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-gray-400 mt-0.5 font-mono">
                          Params: {JSON.stringify(s.parameters)}
                        </p>
                      </div>
                    </div>

                    <div className="text-xs text-gray-400 flex items-center gap-2">
                      {s.depends_on_steps.length > 0 ? (
                        <span>Depends on Step {s.depends_on_steps.join(", ")}</span>
                      ) : (
                        <span className="text-emerald-400">Independent Initial Step</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: LIVE TASK EXECUTION & STEPPER */}
      {activeTab === "execution" && (
        <div className="space-y-6">
          {!activeTask ? (
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-12 text-center">
              <Boxes className="w-12 h-12 text-gray-600 mx-auto mb-3" />
              <h3 className="text-lg font-bold text-white">No Active Orchestrator Task</h3>
              <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
                No task is currently executing. Generate a plan from the Task Planner or select a previous task from History.
              </p>
              <button
                onClick={() => setActiveTab("planner")}
                className="mt-4 px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-white font-medium text-xs rounded-lg transition-colors"
              >
                Go to Task Planner
              </button>
            </div>
          ) : (
            <div className="space-y-6">
              {/* Task Header Card */}
              <div className="bg-gray-900 border border-gray-800 rounded-xl p-6">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2">
                      <h2 className="text-xl font-bold text-white">{activeTask.user_objective}</h2>
                      {getStatusBadge(activeTask.status)}
                    </div>
                    <div className="flex flex-wrap items-center gap-4 mt-2 text-xs text-gray-400">
                      <span>Task ID: <strong className="text-white font-mono">{activeTask.id}</strong></span>
                      <span>Created By: <strong className="text-white">{activeTask.created_by}</strong></span>
                      <span>Progress: <strong className="text-white">{activeTask.completed_steps || 0} / {activeTask.total_steps} Steps</strong></span>
                      <span>Agents: <strong className="text-indigo-400">{activeTask.required_agents?.join(", ") || "N/A"}</strong></span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap">
                    {activeTask.status === "PAUSED_WAITING_APPROVAL" && (
                      <button
                        onClick={() => setActiveTab("approvals")}
                        className="px-3.5 py-1.5 bg-amber-600 hover:bg-amber-500 text-white font-semibold text-xs rounded-lg transition-colors flex items-center gap-1.5 animate-pulse"
                      >
                        <UserCheck className="w-4 h-4" />
                        Review Pending Approvals
                      </button>
                    )}

                    {(activeTask.status === "PENDING" || activeTask.status === "PAUSED_WAITING_APPROVAL") && (
                      <button
                        onClick={() => handleExecuteExistingTask(activeTask.id)}
                        disabled={isExecuting}
                        className="px-3.5 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs rounded-lg transition-colors flex items-center gap-1.5"
                      >
                        <Play className="w-4 h-4" />
                        {isExecuting ? "Executing..." : "Resume Execution"}
                      </button>
                    )}

                    {activeTask.status !== "COMPLETED" && activeTask.status !== "CANCELLED" && activeTask.status !== "FAILED" && (
                      <>
                        <button
                          onClick={() => handlePauseTask(activeTask.id)}
                          className="px-3.5 py-1.5 bg-amber-950/60 hover:bg-amber-900/60 border border-amber-800 text-amber-300 font-semibold text-xs rounded-lg transition-colors flex items-center gap-1.5"
                        >
                          <Pause className="w-4 h-4" />
                          Pause Task
                        </button>
                        <button
                          onClick={() => handleCancelTask(activeTask.id)}
                          className="px-3.5 py-1.5 bg-red-950/60 hover:bg-red-900/60 border border-red-800 text-red-300 font-semibold text-xs rounded-lg transition-colors flex items-center gap-1.5"
                        >
                          <X className="w-4 h-4" />
                          Cancel Task
                        </button>
                      </>
                    )}

                    <button
                      onClick={() => refreshActiveTask(activeTask.id)}
                      className="px-3 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-300 text-xs rounded-lg border border-gray-700 transition-colors"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {/* Progress Bar */}
                <div className="mt-5">
                  <div className="w-full bg-gray-800 rounded-full h-2 overflow-hidden">
                    <div
                      className={`h-full transition-all duration-500 ${
                        activeTask.status === "FAILED"
                          ? "bg-red-500"
                          : activeTask.status === "PAUSED_WAITING_APPROVAL"
                          ? "bg-amber-500"
                          : activeTask.status === "COMPLETED"
                          ? "bg-emerald-500"
                          : "bg-indigo-500"
                      }`}
                      style={{
                        width: `${Math.round(((activeTask.completed_steps || 0) / (activeTask.total_steps || 1)) * 100)}%`
                      }}
                    />
                  </div>
                </div>

                {activeTask.aggregated_result && (
                  <div className="mt-4 p-3.5 bg-gray-950/70 border border-gray-800 rounded-lg text-xs text-gray-300 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <span className="font-semibold text-indigo-300 mr-2">
                        [{activeTask.lifecycle_state || activeTask.aggregated_result.lifecycle_state}]
                      </span>
                      <span>{activeTask.aggregated_result.summary}</span>
                    </div>
                    <div className="flex items-center gap-3 text-gray-400">
                      <span>Agents: {activeTask.aggregated_result.agents_involved.length}</span>
                      <span>Retries: {activeTask.aggregated_result.retries_used}</span>
                      <span>Sources: {activeTask.aggregated_result.evidence_sources.length}</span>
                    </div>
                  </div>
                )}
              </div>

              {/* Execution Stepper Grid */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Steps List */}
                <div className="lg:col-span-2 space-y-3">
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-gray-400">
                    Execution Steps ({activeTask.steps?.length || 0})
                  </h3>

                  {activeTask.steps?.map((step) => (
                    <div
                      key={step.id}
                      onClick={() => setSelectedStep(step)}
                      className={`cursor-pointer bg-gray-900 border rounded-xl p-4 transition-all ${
                        selectedStep?.id === step.id
                          ? "border-indigo-500 ring-1 ring-indigo-500"
                          : "border-gray-800 hover:border-gray-700"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-center gap-3">
                          <span className="w-7 h-7 rounded-full bg-gray-800 border border-gray-700 text-xs font-bold text-gray-300 flex items-center justify-center flex-shrink-0">
                            {step.step_order}
                          </span>
                          <div>
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-semibold text-white text-sm">{step.action}</span>
                              <span className="text-xs px-2 py-0.5 rounded bg-gray-800 text-indigo-300 border border-gray-700 font-mono">
                                {step.assigned_agent_id}
                              </span>
                              {step.is_parallel_eligible && (
                                <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800">
                                  PARALLEL
                                </span>
                              )}
                            </div>
                            <p className="text-xs text-gray-400 mt-1 font-mono line-clamp-1">
                              Parameters: {JSON.stringify(step.parameters)}
                            </p>
                          </div>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          {getStatusBadge(step.status)}
                          {step.duration_ms !== undefined && (
                            <span className="text-[11px] text-gray-400 font-mono">
                              {step.duration_ms} ms
                            </span>
                          )}
                        </div>
                      </div>

                      {step.status === "WAITING_APPROVAL" && (
                        <div className="mt-3 p-2.5 rounded bg-amber-950/70 border border-amber-800 text-xs text-amber-200 flex items-center justify-between">
                          <span className="flex items-center gap-1.5">
                            <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
                            Requires Human Approval before proceeding
                          </span>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setActiveTab("approvals");
                            }}
                            className="underline font-semibold hover:text-white"
                          >
                            View Ticket
                          </button>
                        </div>
                      )}

                      {step.error_message && (
                        <div className="mt-3 p-2 rounded bg-red-950/70 border border-red-800 text-xs text-red-200">
                          {step.error_message}
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                {/* Step Details & Result Inspector */}
                <div className="bg-gray-900 border border-gray-800 rounded-xl p-5 space-y-4">
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-gray-400 flex items-center justify-between">
                    <span>Step Telemetry</span>
                    {selectedStep && <span className="text-indigo-400 font-mono">Step #{selectedStep.step_order}</span>}
                  </h3>

                  {!selectedStep ? (
                    <div className="text-center py-10 text-gray-500 text-xs">
                      Click any step from the list to inspect its input parameters, raw JSON output, and timing metrics.
                    </div>
                  ) : (
                    <div className="space-y-3 text-xs">
                      <div>
                        <span className="text-gray-400 font-semibold">Action:</span>
                        <p className="text-white font-mono mt-0.5">{selectedStep.action}</p>
                      </div>

                      <div>
                        <span className="text-gray-400 font-semibold">Assigned Agent:</span>
                        <p className="text-indigo-300 font-mono mt-0.5">{selectedStep.assigned_agent_id}</p>
                      </div>

                      <div>
                        <span className="text-gray-400 font-semibold">Timing:</span>
                        <p className="text-gray-300 mt-0.5">
                          Duration: <strong>{selectedStep.duration_ms || 0} ms</strong>
                        </p>
                      </div>

                      <div>
                        <span className="text-gray-400 font-semibold">Parameters:</span>
                        <pre className="bg-gray-950 border border-gray-800 rounded p-2.5 font-mono text-[11px] text-gray-300 overflow-x-auto mt-1 max-h-40">
                          {JSON.stringify(selectedStep.parameters, null, 2)}
                        </pre>
                      </div>

                      <div>
                        <span className="text-gray-400 font-semibold">Result Output:</span>
                        <pre className="bg-gray-950 border border-gray-800 rounded p-2.5 font-mono text-[11px] text-emerald-400 overflow-x-auto mt-1 max-h-60">
                          {selectedStep.result_data
                            ? JSON.stringify(selectedStep.result_data, null, 2)
                            : "// No output generated yet"}
                        </pre>
                      </div>
                    </div>
                  )}

                  {/* Execution Logs */}
                  <div className="mt-4 pt-4 border-t border-gray-800">
                    <span className="text-xs font-semibold uppercase tracking-wider text-gray-400 block mb-2">
                      Orchestrator Execution Log
                    </span>
                    <div className="bg-gray-950 border border-gray-800 rounded p-3 font-mono text-[10px] text-gray-400 max-h-48 overflow-y-auto space-y-1">
                      {activeTask.execution_log?.length > 0 ? (
                        activeTask.execution_log.map((log, idx) => (
                          <div key={idx} className="leading-relaxed">
                            {log}
                          </div>
                        ))
                      ) : (
                        <div>No logs recorded yet.</div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: TASK HISTORY & AUDIT */}
      {activeTab === "history" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-gray-400">
              Orchestrator Task History ({tasks.length})
            </h2>

            <div className="flex items-center gap-2">
              <span className="text-xs text-gray-400">Filter:</span>
              <select
                value={historyFilter}
                onChange={(e) => setHistoryFilter(e.target.value)}
                className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-1.5 text-xs text-gray-200 focus:outline-none"
              >
                <option value="ALL">All Statuses</option>
                <option value="COMPLETED">Completed</option>
                <option value="EXECUTING">Executing</option>
                <option value="PAUSED_WAITING_APPROVAL">Waiting Approval</option>
                <option value="FAILED">Failed</option>
                <option value="CANCELLED">Cancelled</option>
              </select>
            </div>
          </div>

          <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-gray-950 text-gray-400 uppercase text-[10px] font-semibold border-b border-gray-800">
                  <tr>
                    <th className="px-4 py-3">Task ID</th>
                    <th className="px-4 py-3">User Objective</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Steps</th>
                    <th className="px-4 py-3">Created By</th>
                    <th className="px-4 py-3">Created At</th>
                    <th className="px-4 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-800 text-xs">
                  {tasks
                    .filter((t) => (historyFilter === "ALL" ? true : t.status === historyFilter))
                    .map((t) => (
                      <tr key={t.id} className="hover:bg-gray-800/50 transition-colors">
                        <td className="px-4 py-3 font-mono text-gray-300 font-semibold">{t.id}</td>
                        <td className="px-4 py-3 text-white max-w-xs truncate">{t.user_objective}</td>
                        <td className="px-4 py-3">{getStatusBadge(t.status)}</td>
                        <td className="px-4 py-3 text-gray-300">
                          {t.completed_steps || 0} / {t.total_steps}
                        </td>
                        <td className="px-4 py-3 text-gray-400">{t.created_by}</td>
                        <td className="px-4 py-3 text-gray-400">
                          {new Date(t.created_at).toLocaleString()}
                        </td>
                        <td className="px-4 py-3 text-right space-x-2">
                          <button
                            onClick={() => {
                              setActiveTaskId(t.id);
                              setActiveTask(t);
                              setActiveTab("execution");
                            }}
                            className="px-2.5 py-1 bg-indigo-600 hover:bg-indigo-500 text-white rounded font-medium transition-colors"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  {tasks.length === 0 && (
                    <tr>
                      <td colSpan={7} className="text-center py-8 text-gray-500">
                        No orchestrator tasks recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: HUMAN-IN-THE-LOOP APPROVALS QUEUE */}
      {activeTab === "approvals" && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <UserCheck className="w-5 h-5 text-amber-400" />
                Human-in-the-Loop Approvals Queue
              </h2>
              <p className="text-xs text-gray-400 mt-0.5">
                Zero-Trust security mandate: Autonomous AI agents are strictly prohibited from approving sensitive actions. Only authenticated human operators can authorize operations.
              </p>
            </div>
          </div>

          {pendingApprovals.length === 0 ? (
            <div className="bg-gray-900 border border-gray-800 rounded-xl p-12 text-center">
              <CheckCircle2 className="w-12 h-12 text-emerald-500 mx-auto mb-3" />
              <h3 className="text-lg font-bold text-white">All Clear — No Pending Approvals</h3>
              <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
                No sensitive agent actions are currently paused waiting for human authorization.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {pendingApprovals.map((app) => (
                <div
                  key={app.id}
                  className="bg-gray-900 border border-amber-800/80 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white text-base">{app.action}</span>
                      <span className="text-xs px-2 py-0.5 rounded bg-gray-800 text-amber-300 border border-gray-700 font-mono">
                        Ticket: {app.id}
                      </span>
                    </div>
                    <p className="text-xs text-gray-300">
                      Target: <strong className="text-white font-mono">{app.target}</strong>
                    </p>
                    <p className="text-xs text-gray-400">
                      Reason: {app.reason || "Orchestrator gated sensitive step"}
                    </p>
                    <p className="text-[11px] text-gray-500">
                      Agent: {app.agent_id} • Created: {new Date(app.created_at).toLocaleString()}
                    </p>
                  </div>

                  <div className="flex items-center gap-3">
                    <button
                      onClick={() => handleDecideApproval(app.id, "REJECT")}
                      disabled={approvingTicketId === app.id}
                      className="px-4 py-2 bg-red-950/60 hover:bg-red-900/60 border border-red-800 text-red-300 text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5"
                    >
                      <X className="w-4 h-4" />
                      Reject Action
                    </button>

                    <button
                      onClick={() => handleDecideApproval(app.id, "APPROVE")}
                      disabled={approvingTicketId === app.id}
                      className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold rounded-lg transition-colors flex items-center gap-1.5 shadow-lg shadow-emerald-900/40"
                    >
                      <Check className="w-4 h-4" />
                      {approvingTicketId === app.id ? "Authorizing..." : "Approve & Resume"}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
