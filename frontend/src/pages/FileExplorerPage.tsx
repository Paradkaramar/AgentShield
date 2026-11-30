import React, { useState, useEffect } from "react";
import {
  FolderOpen, FolderPlus, FolderCheck, FolderX, Search,
  FileText, FileSpreadsheet, FileCode, File, Copy, Trash2,
  Shield, ShieldAlert, ShieldCheck, CheckCircle2, XCircle,
  AlertTriangle, RefreshCw, HardDrive, Terminal, Lock, Unlock,
  Sparkles, Clock, AlertCircle, ChevronRight, Eye, Move,
  Check, X, Info, Gauge, ShieldX, Database
} from "lucide-react";
import {
  getFileExplorerFolders,
  addFileExplorerFolder,
  revokeFileExplorerFolder,
  searchFileExplorer,
  readDocument,
  summarizeDocument,
  findFileDuplicates,
  scanFileSecurity,
  requestFileAction,
  decideFileAction,
  createFileFolder,
  PermittedFolder,
  FileItem,
  DocumentReadResponse,
  DocumentSummarizeResponse,
  DuplicateSet,
  FileSecurityScanResponse
} from "../api";
import { Approval } from "../types";
import { request } from "../api";

export const FileExplorerPage: React.FC = () => {
  // Navigation tabs
  const [activeTab, setActiveTab] = useState<
    "overview" | "folders" | "search" | "document" | "duplicates" | "scanner" | "approvals"
  >("overview");

  // State
  const [folders, setFolders] = useState<PermittedFolder[]>([]);
  const [files, setFiles] = useState<FileItem[]>([]);
  const [totalFiles, setTotalFiles] = useState<number>(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Approvals State
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [selectedApproval, setSelectedApproval] = useState<Approval | null>(null);
  const [decisionNote, setDecisionNote] = useState("");
  const [processingDecision, setProcessingDecision] = useState(false);

  // Folder Management State
  const [newFolderPath, setNewFolderPath] = useState("");
  const [newFolderDisplayName, setNewFolderDisplayName] = useState("");
  const [newFolderScope, setNewFolderScope] = useState<"read_only" | "read_write">("read_only");
  const [authorizingFolder, setAuthorizingFolder] = useState(false);

  // Subfolder Creation State
  const [createParentPath, setCreateParentPath] = useState("");
  const [createFolderName, setCreateFolderName] = useState("");
  const [creatingFolder, setCreatingFolder] = useState(false);

  // Search & Filter State
  const [searchQuery, setSearchQuery] = useState("");
  const [filterExtension, setFilterExtension] = useState("");
  const [filterFolderId, setFilterFolderId] = useState("");
  const [searchLimit] = useState(50);
  const [searchOffset, setSearchOffset] = useState(0);

  // Document Intelligence State
  const [selectedDocPath, setSelectedDocPath] = useState("");
  const [docReadData, setDocReadData] = useState<DocumentReadResponse | null>(null);
  const [docSummaryData, setDocSummaryData] = useState<DocumentSummarizeResponse | null>(null);
  const [loadingDoc, setLoadingDoc] = useState(false);
  const [summarizingDoc, setSummarizingDoc] = useState(false);

  // Duplicates State
  const [duplicateSets, setDuplicateSets] = useState<DuplicateSet[]>([]);
  const [reclaimableBytes, setReclaimableBytes] = useState(0);
  const [totalDupFiles, setTotalDupFiles] = useState(0);
  const [scanningDuplicates, setScanningDuplicates] = useState(false);

  // Security Scanner State
  const [scanTargetPath, setScanTargetPath] = useState("");
  const [scanResult, setScanResult] = useState<FileSecurityScanResponse | null>(null);
  const [scanningFile, setScanningFile] = useState(false);

  // File Action Request State (Move / Delete / Rename / Copy)
  const [actionSourcePath, setActionSourcePath] = useState("");
  const [actionDestPath, setActionDestPath] = useState("");
  const [actionType, setActionType] = useState<"delete" | "rename" | "move" | "copy">("delete");
  const [actionReason, setActionReason] = useState("");
  const [submittingAction, setSubmittingAction] = useState(false);

  // Format Helpers
  const formatBytes = (bytes: number): string => {
    if (bytes === 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
  };

  const formatDate = (isoString?: string): string => {
    if (!isoString) return "N/A";
    try {
      const d = new Date(isoString);
      return d.toLocaleDateString() + " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    } catch {
      return isoString;
    }
  };

  const getFileIcon = (ext: string, isDangerous: boolean) => {
    if (isDangerous) return <AlertTriangle size={16} className="text-red-400" />;
    switch (ext.toLowerCase()) {
      case ".pdf":
      case ".docx":
      case ".txt":
      case ".md":
      case ".log":
        return <FileText size={16} className="text-blue-400" />;
      case ".xlsx":
      case ".csv":
        return <FileSpreadsheet size={16} className="text-emerald-400" />;
      case ".json":
      case ".py":
      case ".ts":
      case ".tsx":
      case ".js":
      case ".html":
      case ".css":
        return <FileCode size={16} className="text-purple-400" />;
      default:
        return <File size={16} className="text-slate-400" />;
    }
  };

  // Initial Load & Refresh
  async function loadFoldersAndApprovals() {
    try {
      const [foldersRes, approvalsRes] = await Promise.all([
        getFileExplorerFolders(),
        request<Approval[]>("/api/approvals").catch(() => [])
      ]);
      setFolders(foldersRes.folders || []);
      const fileApprovals = (approvalsRes || []).filter(
        a => a.agent_id === "agent-file-explorer" || a.action.startsWith("FILE_")
      );
      setApprovals(fileApprovals);
      setError("");
    } catch (err: any) {
      setError(err.message || "Failed to load File Explorer state");
    }
  }

  async function handleSearch(resetOffset: boolean = false) {
    setLoading(true);
    const offset = resetOffset ? 0 : searchOffset;
    if (resetOffset) setSearchOffset(0);

    try {
      const res = await searchFileExplorer({
        query: searchQuery || undefined,
        extension: filterExtension || undefined,
        folder_id: filterFolderId || undefined,
        limit: searchLimit,
        offset: offset
      });
      setFiles(res.results || []);
      setTotalFiles(res.total_matches || 0);
      setError("");
    } catch (err: any) {
      setError(err.message || "Search failed");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadFoldersAndApprovals();
    handleSearch(true);
  }, []);

  // Folder Actions
  async function handleAddFolder(e: React.FormEvent) {
    e.preventDefault();
    if (!newFolderPath.trim()) {
      setError("Please specify a valid folder path to authorize.");
      return;
    }
    setAuthorizingFolder(true);
    try {
      const res = await addFileExplorerFolder(
        newFolderPath.trim(),
        newFolderDisplayName.trim() || undefined,
        newFolderScope
      );
      setNotice(res.message);
      setNewFolderPath("");
      setNewFolderDisplayName("");
      await loadFoldersAndApprovals();
      await handleSearch(true);
    } catch (err: any) {
      setError(err.message || "Failed to authorize directory");
    } finally {
      setAuthorizingFolder(false);
    }
  }

  async function handleRevokeFolder(folderId: string, name: string) {
    if (!window.confirm(`Revoke AgentShield authorization for folder '${name}'? AI access will be immediately blocked.`)) {
      return;
    }
    try {
      const res = await revokeFileExplorerFolder(folderId);
      setNotice(res.message);
      await loadFoldersAndApprovals();
      await handleSearch(true);
    } catch (err: any) {
      setError(err.message || "Failed to revoke folder");
    }
  }

  async function handleCreateFolder(e: React.FormEvent) {
    e.preventDefault();
    if (!createParentPath.trim() || !createFolderName.trim()) {
      setError("Parent folder path and new directory name are required.");
      return;
    }
    setCreatingFolder(true);
    try {
      const res = await createFileFolder(createParentPath.trim(), createFolderName.trim());
      setNotice(res.message);
      setCreateFolderName("");
      await handleSearch(false);
    } catch (err: any) {
      setError(err.message || "Folder creation failed");
    } finally {
      setCreatingFolder(false);
    }
  }

  // Document Reading & Summarization
  async function handleReadDocument(filePath: string) {
    setSelectedDocPath(filePath);
    setActiveTab("document");
    setLoadingDoc(true);
    setDocReadData(null);
    setDocSummaryData(null);
    try {
      const res = await readDocument(filePath);
      setDocReadData(res);
      setNotice(`Document '${res.filename}' safely extracted (${res.character_count.toLocaleString()} characters).`);
    } catch (err: any) {
      setError(err.message || "Failed to read document");
    } finally {
      setLoadingDoc(false);
    }
  }

  async function handleSummarizeDocument(filePath?: string) {
    const target = filePath || selectedDocPath;
    if (!target) return;
    setSelectedDocPath(target);
    setActiveTab("document");
    setSummarizingDoc(true);
    try {
      const res = await summarizeDocument(target);
      setDocSummaryData(res);
      setNotice(`AI Summary ready for '${res.filename}' with DLP sanitization applied.`);
    } catch (err: any) {
      setError(err.message || "Failed to summarize document");
    } finally {
      setSummarizingDoc(false);
    }
  }

  // Duplicate Scanner
  async function handleScanDuplicates() {
    setScanningDuplicates(true);
    try {
      const res = await findFileDuplicates(filterFolderId || undefined);
      setDuplicateSets(res.duplicate_sets || []);
      setReclaimableBytes(res.reclaimable_bytes || 0);
      setTotalDupFiles(res.total_duplicate_files || 0);
      setNotice(
        `Duplicate scan complete: found ${res.total_duplicate_sets} duplicate sets (${res.total_duplicate_files} files) totaling ${formatBytes(res.reclaimable_bytes)} reclaimable space.`
      );
    } catch (err: any) {
      setError(err.message || "Duplicate scan failed");
    } finally {
      setScanningDuplicates(false);
    }
  }

  // Security Scanner
  async function handleScanFile(filePath?: string) {
    const target = filePath || scanTargetPath;
    if (!target.trim()) {
      setError("Please specify a target file path to scan.");
      return;
    }
    setScanTargetPath(target);
    setActiveTab("scanner");
    setScanningFile(true);
    try {
      const res = await scanFileSecurity(target.trim());
      setScanResult(res);
      if (res.verdict === "CLEAN") {
        setNotice(`Security Scan Result: CLEAN (Threat Score: ${res.threat_score}/100)`);
      } else if (res.verdict === "SUSPICIOUS") {
        setNotice(`Security Scan Warning: SUSPICIOUS file detected (Score: ${res.threat_score}/100)`);
      } else {
        setError(`CRITICAL THREAT: MALICIOUS payload signature detected (Score: ${res.threat_score}/100)!`);
      }
    } catch (err: any) {
      setError(err.message || "Security scan failed");
    } finally {
      setScanningFile(false);
    }
  }

  // File Action Requests
  async function handleRequestAction(e: React.FormEvent) {
    e.preventDefault();
    if (!actionSourcePath.trim()) {
      setError("Source path is required for file action.");
      return;
    }
    if (actionType !== "delete" && !actionDestPath.trim()) {
      setError(`Destination path is required for ${actionType} action.`);
      return;
    }
    setSubmittingAction(true);
    try {
      const res = await requestFileAction(
        actionType,
        actionSourcePath.trim(),
        actionDestPath.trim() || undefined,
        actionReason.trim() || undefined
      );
      setNotice(
        `File operation '${res.action_type}' submitted for Operator approval (Approval ID: ${res.approval_id}). Risk Score: ${res.risk_score}`
      );
      setActionSourcePath("");
      setActionDestPath("");
      setActionReason("");
      await loadFoldersAndApprovals();
      setActiveTab("approvals");
    } catch (err: any) {
      setError(err.message || "Failed to submit file action request");
    } finally {
      setSubmittingAction(false);
    }
  }

  // Approval Decisions
  async function handleApprovalDecision(approvalId: number, decision: "APPROVE" | "REJECT") {
    setProcessingDecision(true);
    try {
      // Look up action_uuid from payload or find approval
      const app = approvals.find(a => a.id === approvalId);
      let actionUuid = String(approvalId);
      if (app && app.payload) {
        try {
          const parsed = JSON.parse(app.payload);
          if (parsed.action_uuid) actionUuid = parsed.action_uuid;
        } catch {}
      }

      const res = await decideFileAction(actionUuid, decision, decisionNote || undefined);
      setNotice(res.message);
      setSelectedApproval(null);
      setDecisionNote("");
      await loadFoldersAndApprovals();
      await handleSearch(false);
    } catch (err: any) {
      setError(err.message || `Failed to ${decision.toLowerCase()} action`);
    } finally {
      setProcessingDecision(false);
    }
  }

  // Metrics for Overview Dashboard
  const activeFoldersCount = folders.filter(f => f.is_active === 1 || f.is_active === true).length;
  const readWriteFoldersCount = folders.filter(
    f => (f.is_active === 1 || f.is_active === true) && f.access_scope === "read_write"
  ).length;
  const pendingApprovalsCount = approvals.filter(a => a.status === "PENDING").length;

  return (
    <div className="page-container">
      {/* Page Header */}
      <div className="page-header">
        <div>
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <div
              style={{
                width: "36px",
                height: "36px",
                borderRadius: "8px",
                background: "linear-gradient(135deg, #0ea5e9, #3b82f6)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                color: "#ffffff"
              }}
            >
              <FolderOpen size={20} />
            </div>
            <div>
              <h1 style={{ margin: 0, fontSize: "20px", fontWeight: 700, color: "#f8fafc" }}>
                Windows File Explorer AI Agent
              </h1>
              <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8" }}>
                Zero-Trust File Operations, AI Document Intelligence, Storage Deduplication & Security Scanner
              </p>
            </div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
          <button
            onClick={() => {
              loadFoldersAndApprovals();
              handleSearch(false);
            }}
            className="btn btn-secondary"
            style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
          >
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
            Refresh
          </button>
          <div
            style={{
              padding: "4px 10px",
              borderRadius: "6px",
              backgroundColor: "rgba(16, 185, 129, 0.1)",
              border: "1px solid rgba(16, 185, 129, 0.3)",
              display: "flex",
              alignItems: "center",
              gap: "6px",
              fontSize: "12px",
              color: "#10b981"
            }}
          >
            <ShieldCheck size={14} />
            <span>Zero-Trust Active</span>
          </div>
        </div>
      </div>

      {/* Dismissible Alerts */}
      {error && (
        <div className="alert alert-danger" style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
          <button onClick={() => setError("")} style={{ background: "none", border: "none", color: "inherit", cursor: "pointer" }}>
            <X size={14} />
          </button>
        </div>
      )}

      {notice && (
        <div className="alert alert-info" style={{ marginBottom: "16px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <CheckCircle2 size={16} />
            <span>{notice}</span>
          </div>
          <button onClick={() => setNotice("")} style={{ background: "none", border: "none", color: "inherit", cursor: "pointer" }}>
            <X size={14} />
          </button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div
        style={{
          display: "flex",
          borderBottom: "1px solid #1e293b",
          marginBottom: "20px",
          gap: "4px",
          overflowX: "auto"
        }}
      >
        {[
          { id: "overview", label: "Overview", icon: HardDrive },
          { id: "folders", label: "Authorized Folders", icon: FolderCheck, badge: activeFoldersCount },
          { id: "search", label: "File Search & Explorer", icon: Search },
          { id: "document", label: "Document Intelligence", icon: Sparkles },
          { id: "duplicates", label: "Duplicate & Storage", icon: Copy },
          { id: "scanner", label: "Security Scanner", icon: ShieldAlert },
          { id: "approvals", label: "Approval Queue", icon: Lock, badge: pendingApprovalsCount }
        ].map(tab => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                padding: "10px 16px",
                background: "none",
                border: "none",
                borderBottom: isActive ? "2px solid #3b82f6" : "2px solid transparent",
                color: isActive ? "#3b82f6" : "#94a3b8",
                fontWeight: isActive ? 600 : 500,
                fontSize: "13px",
                cursor: "pointer",
                whiteSpace: "nowrap",
                transition: "all 0.15s ease"
              }}
            >
              <Icon size={16} />
              <span>{tab.label}</span>
              {tab.badge !== undefined && tab.badge > 0 && (
                <span
                  style={{
                    backgroundColor: tab.id === "approvals" ? "#ef4444" : "#3b82f6",
                    color: "#ffffff",
                    fontSize: "11px",
                    fontWeight: 700,
                    padding: "1px 6px",
                    borderRadius: "10px"
                  }}
                >
                  {tab.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* =========================================================================
          TAB 1: OVERVIEW DASHBOARD
      ========================================================================= */}
      {activeTab === "overview" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* KPI Metrics Cards */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "16px" }}>
            <div className="card" style={{ padding: "16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8", fontWeight: 500 }}>Active Folders</span>
                <div style={{ padding: "6px", borderRadius: "6px", backgroundColor: "rgba(59, 130, 246, 0.1)", color: "#3b82f6" }}>
                  <FolderCheck size={18} />
                </div>
              </div>
              <div style={{ fontSize: "24px", fontWeight: 700, color: "#f8fafc" }}>{activeFoldersCount}</div>
              <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                {readWriteFoldersCount} read-write | {activeFoldersCount - readWriteFoldersCount} read-only
              </div>
            </div>

            <div className="card" style={{ padding: "16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8", fontWeight: 500 }}>Discovered Files</span>
                <div style={{ padding: "6px", borderRadius: "6px", backgroundColor: "rgba(16, 185, 129, 0.1)", color: "#10b981" }}>
                  <Search size={18} />
                </div>
              </div>
              <div style={{ fontSize: "24px", fontWeight: 700, color: "#f8fafc" }}>{totalFiles.toLocaleString()}</div>
              <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>Across all authorized boundaries</div>
            </div>

            <div className="card" style={{ padding: "16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8", fontWeight: 500 }}>Pending Approvals</span>
                <div style={{ padding: "6px", borderRadius: "6px", backgroundColor: "rgba(239, 68, 68, 0.1)", color: "#ef4444" }}>
                  <Lock size={18} />
                </div>
              </div>
              <div style={{ fontSize: "24px", fontWeight: 700, color: pendingApprovalsCount > 0 ? "#ef4444" : "#f8fafc" }}>
                {pendingApprovalsCount}
              </div>
              <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>Human-in-the-Loop review</div>
            </div>

            <div className="card" style={{ padding: "16px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "8px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8", fontWeight: 500 }}>Reclaimable Space</span>
                <div style={{ padding: "6px", borderRadius: "6px", backgroundColor: "rgba(245, 158, 11, 0.1)", color: "#f59e0b" }}>
                  <Copy size={18} />
                </div>
              </div>
              <div style={{ fontSize: "24px", fontWeight: 700, color: "#f8fafc" }}>
                {reclaimableBytes > 0 ? formatBytes(reclaimableBytes) : "0 B"}
              </div>
              <div style={{ fontSize: "12px", color: "#64748b", marginTop: "4px" }}>
                {totalDupFiles} redundant file copies
              </div>
            </div>
          </div>

          {/* Quick Action & Architecture Cards */}
          <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: "20px" }}>
            <div className="card" style={{ padding: "20px" }}>
              <h3 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc" }}>
                Zero-Trust Security Controls
              </h3>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
                <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px", border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#3b82f6", marginBottom: "6px" }}>
                    <ShieldCheck size={16} />
                    <strong style={{ fontSize: "13px" }}>System Folder Protection</strong>
                  </div>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8", lineHeight: 1.5 }}>
                    Windows, System32, Program Files, AppData, and credential vaults (.ssh, .aws) are strictly forbidden from authorization.
                  </p>
                </div>

                <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px", border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#10b981", marginBottom: "6px" }}>
                    <Lock size={16} />
                    <strong style={{ fontSize: "13px" }}>Least Privilege Access</strong>
                  </div>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8", lineHeight: 1.5 }}>
                    Default access scope is read-only. Modification operations (delete, move, rename) require explicit read_write scope and operator approval.
                  </p>
                </div>

                <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px", border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#f59e0b", marginBottom: "6px" }}>
                    <Sparkles size={16} />
                    <strong style={{ fontSize: "13px" }}>DLP Document Scrubbing</strong>
                  </div>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8", lineHeight: 1.5 }}>
                    Document content is automatically scrubbed of API keys, tokens, and PII before passing to AI assistant models.
                  </p>
                </div>

                <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px", border: "1px solid #1e293b" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", color: "#ef4444", marginBottom: "6px" }}>
                    <ShieldAlert size={16} />
                    <strong style={{ fontSize: "13px" }}>Human-in-the-Loop Execution</strong>
                  </div>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8", lineHeight: 1.5 }}>
                    Destructive file operations trigger cryptographic approval tickets. AI agents are strictly forbidden from self-approving.
                  </p>
                </div>
              </div>
            </div>

            <div className="card" style={{ padding: "20px" }}>
              <h3 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc" }}>
                Quick Shortcuts
              </h3>
              <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                <button
                  onClick={() => setActiveTab("folders")}
                  className="btn btn-secondary"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 14px", fontSize: "13px" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <FolderPlus size={16} className="text-blue-400" />
                    Authorize New Folder
                  </span>
                  <ChevronRight size={14} />
                </button>

                <button
                  onClick={() => setActiveTab("search")}
                  className="btn btn-secondary"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 14px", fontSize: "13px" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <Search size={16} className="text-emerald-400" />
                    Search Permitted Files
                  </span>
                  <ChevronRight size={14} />
                </button>

                <button
                  onClick={() => {
                    setActiveTab("duplicates");
                    handleScanDuplicates();
                  }}
                  className="btn btn-secondary"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 14px", fontSize: "13px" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <Copy size={16} className="text-amber-400" />
                    Scan For Duplicate Files
                  </span>
                  <ChevronRight size={14} />
                </button>

                <button
                  onClick={() => setActiveTab("scanner")}
                  className="btn btn-secondary"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "10px 14px", fontSize: "13px" }}
                >
                  <span style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                    <ShieldAlert size={16} className="text-red-400" />
                    Inspect File Security
                  </span>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 2: AUTHORIZED FOLDERS MANAGEMENT
      ========================================================================= */}
      {activeTab === "folders" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Authorize New Folder Form */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 14px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
              <FolderPlus size={18} className="text-blue-400" />
              Authorize New Windows Directory
            </h3>
            <form onSubmit={handleAddFolder} style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1.2fr 1fr", gap: "12px" }}>
                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                    Absolute Directory Path
                  </label>
                  <input
                    type="text"
                    value={newFolderPath}
                    onChange={e => setNewFolderPath(e.target.value)}
                    placeholder="e.g. C:\Users\Username\Documents\WorkProjects"
                    required
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  />
                </div>

                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                    Display Label (Optional)
                  </label>
                  <input
                    type="text"
                    value={newFolderDisplayName}
                    onChange={e => setNewFolderDisplayName(e.target.value)}
                    placeholder="e.g. Work Documents"
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  />
                </div>

                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                    Access Scope
                  </label>
                  <select
                    value={newFolderScope}
                    onChange={e => setNewFolderScope(e.target.value as any)}
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  >
                    <option value="read_only">Read-Only (Safest)</option>
                    <option value="read_write">Read & Write (Operations Allowed)</option>
                  </select>
                </div>
              </div>

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: "12px", color: "#64748b" }}>
                  Note: Sensitive Windows directories (Windows, Program Files, AppData, .ssh) will be rejected automatically.
                </span>
                <button
                  type="submit"
                  disabled={authorizingFolder}
                  className="btn btn-primary"
                  style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
                >
                  <FolderPlus size={15} />
                  {authorizingFolder ? "Validating & Authorizing..." : "Authorize Directory"}
                </button>
              </div>
            </form>
          </div>

          {/* Active Authorized Folders List */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <span style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                <FolderCheck size={18} className="text-emerald-400" />
                Active Authorized Folders ({folders.length})
              </span>
            </h3>

            {folders.length === 0 ? (
              <div style={{ textAlign: "center", padding: "40px", color: "#64748b" }}>
                <FolderOpen size={40} style={{ margin: "0 auto 12px auto", opacity: 0.5 }} />
                <p style={{ margin: 0, fontSize: "14px" }}>No folders currently authorized.</p>
                <p style={{ margin: "4px 0 0 0", fontSize: "12px" }}>Authorize a directory above to enable AI file operations.</p>
              </div>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid #1e293b", textAlign: "left", color: "#94a3b8" }}>
                      <th style={{ padding: "10px" }}>Display Name</th>
                      <th style={{ padding: "10px" }}>Canonical Directory Path</th>
                      <th style={{ padding: "10px" }}>Access Scope</th>
                      <th style={{ padding: "10px" }}>Status</th>
                      <th style={{ padding: "10px" }}>Authorized At</th>
                      <th style={{ padding: "10px", textAlign: "right" }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {folders.map(f => (
                      <tr key={f.folder_id} style={{ borderBottom: "1px solid #0f172a" }}>
                        <td style={{ padding: "12px 10px", fontWeight: 600, color: "#f8fafc" }}>
                          {f.display_name}
                        </td>
                        <td style={{ padding: "12px 10px", fontFamily: "monospace", color: "#94a3b8", fontSize: "12px" }}>
                          {f.canonical_path}
                        </td>
                        <td style={{ padding: "12px 10px" }}>
                          <span
                            className={f.access_scope === "read_write" ? "badge badge-warning" : "badge badge-success"}
                            style={{ fontSize: "11px" }}
                          >
                            {f.access_scope === "read_write" ? "READ / WRITE" : "READ ONLY"}
                          </span>
                        </td>
                        <td style={{ padding: "12px 10px" }}>
                          <span className={f.is_active ? "badge badge-success" : "badge badge-danger"} style={{ fontSize: "11px" }}>
                            {f.is_active ? "ACTIVE" : "REVOKED"}
                          </span>
                        </td>
                        <td style={{ padding: "12px 10px", color: "#64748b", fontSize: "12px" }}>
                          {formatDate(f.created_at)}
                        </td>
                        <td style={{ padding: "12px 10px", textAlign: "right" }}>
                          <button
                            onClick={() => handleRevokeFolder(f.folder_id, f.display_name)}
                            className="btn btn-danger"
                            style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                          >
                            <FolderX size={13} />
                            Revoke
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Subfolder Creation inside Read-Write Directory */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 14px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
              <FolderPlus size={18} className="text-purple-400" />
              Create Subdirectory (Inside Authorized Read-Write Folder)
            </h3>
            <form onSubmit={handleCreateFolder} style={{ display: "grid", gridTemplateColumns: "2fr 1.5fr auto", gap: "12px", alignItems: "end" }}>
              <div>
                <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                  Parent Folder Path
                </label>
                <input
                  type="text"
                  value={createParentPath}
                  onChange={e => setCreateParentPath(e.target.value)}
                  placeholder="e.g. C:\Users\Username\Documents\WorkProjects"
                  required
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                />
              </div>

              <div>
                <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "6px" }}>
                  New Directory Name
                </label>
                <input
                  type="text"
                  value={createFolderName}
                  onChange={e => setCreateFolderName(e.target.value)}
                  placeholder="e.g. Q4_Reports"
                  required
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                />
              </div>

              <button
                type="submit"
                disabled={creatingFolder}
                className="btn btn-secondary"
                style={{ padding: "8px 16px", fontSize: "13px", display: "flex", alignItems: "center", gap: "6px" }}
              >
                <FolderPlus size={15} />
                {creatingFolder ? "Creating..." : "Create Folder"}
              </button>
            </form>
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 3: FILE SEARCH & EXPLORER
      ========================================================================= */}
      {activeTab === "search" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Filter Bar */}
          <div className="card" style={{ padding: "16px 20px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr 1.5fr auto", gap: "12px", alignItems: "center" }}>
              <div style={{ position: "relative" }}>
                <Search size={16} style={{ position: "absolute", left: "10px", top: "10px", color: "#64748b" }} />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={e => setSearchQuery(e.target.value)}
                  onKeyDown={e => e.key === "Enter" && handleSearch(true)}
                  placeholder="Search files by name keyword..."
                  style={{
                    width: "100%",
                    padding: "8px 12px 8px 34px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                />
              </div>

              <div>
                <select
                  value={filterExtension}
                  onChange={e => setFilterExtension(e.target.value)}
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                >
                  <option value="">All Extensions</option>
                  <option value=".pdf">PDF Documents (.pdf)</option>
                  <option value=".docx">Word Documents (.docx)</option>
                  <option value=".xlsx">Excel Spreadsheets (.xlsx)</option>
                  <option value=".csv">CSV Files (.csv)</option>
                  <option value=".txt">Text Files (.txt)</option>
                  <option value=".json">JSON Files (.json)</option>
                  <option value=".py">Python Files (.py)</option>
                </select>
              </div>

              <div>
                <select
                  value={filterFolderId}
                  onChange={e => setFilterFolderId(e.target.value)}
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                >
                  <option value="">All Permitted Folders</option>
                  {folders.map(f => (
                    <option key={f.folder_id} value={f.folder_id}>
                      {f.display_name}
                    </option>
                  ))}
                </select>
              </div>

              <button
                onClick={() => handleSearch(true)}
                disabled={loading}
                className="btn btn-primary"
                style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
              >
                <Search size={15} />
                {loading ? "Searching..." : "Search"}
              </button>
            </div>
          </div>

          {/* Search Results Table */}
          <div className="card" style={{ padding: "20px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px" }}>
              <span style={{ fontSize: "14px", fontWeight: 600, color: "#f8fafc" }}>
                Found {totalFiles.toLocaleString()} files
              </span>
              <span style={{ fontSize: "12px", color: "#64748b" }}>
                Showing up to {searchLimit} files
              </span>
            </div>

            {files.length === 0 ? (
              <div style={{ textAlign: "center", padding: "40px", color: "#64748b" }}>
                <Search size={40} style={{ margin: "0 auto 12px auto", opacity: 0.5 }} />
                <p style={{ margin: 0, fontSize: "14px" }}>No files match the search criteria.</p>
                <p style={{ margin: "4px 0 0 0", fontSize: "12px" }}>Try broadening your search query or check authorized folders.</p>
              </div>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid #1e293b", textAlign: "left", color: "#94a3b8" }}>
                      <th style={{ padding: "10px" }}>Filename</th>
                      <th style={{ padding: "10px" }}>Folder</th>
                      <th style={{ padding: "10px" }}>Size</th>
                      <th style={{ padding: "10px" }}>Modified Date</th>
                      <th style={{ padding: "10px", textAlign: "right" }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {files.map(file => (
                      <tr key={file.canonical_path} style={{ borderBottom: "1px solid #0f172a" }}>
                        <td style={{ padding: "10px" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                            {getFileIcon(file.extension, file.is_dangerous_type)}
                            <div>
                              <div style={{ fontWeight: 600, color: file.is_dangerous_type ? "#f87171" : "#f8fafc" }}>
                                {file.filename}
                              </div>
                              <div style={{ fontSize: "11px", color: "#64748b", fontFamily: "monospace" }}>
                                {file.relative_path}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td style={{ padding: "10px" }}>
                          <span className="badge badge-info" style={{ fontSize: "11px" }}>
                            {file.folder_name}
                          </span>
                        </td>
                        <td style={{ padding: "10px", color: "#94a3b8", fontSize: "12px" }}>
                          {formatBytes(file.size_bytes)}
                        </td>
                        <td style={{ padding: "10px", color: "#64748b", fontSize: "12px" }}>
                          {formatDate(file.modified_at)}
                        </td>
                        <td style={{ padding: "10px", textAlign: "right" }}>
                          <div style={{ display: "inline-flex", gap: "6px" }}>
                            <button
                              onClick={() => handleReadDocument(file.canonical_path)}
                              title="Read document text"
                              className="btn btn-secondary"
                              style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                            >
                              <Eye size={13} />
                              Read
                            </button>
                            <button
                              onClick={() => handleSummarizeDocument(file.canonical_path)}
                              title="AI Summary with DLP Scrubbing"
                              className="btn btn-secondary"
                              style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                            >
                              <Sparkles size={13} className="text-purple-400" />
                              Summarize
                            </button>
                            <button
                              onClick={() => handleScanFile(file.canonical_path)}
                              title="Inspect security heuristics and hashes"
                              className="btn btn-secondary"
                              style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                            >
                              <ShieldAlert size={13} className="text-amber-400" />
                              Scan
                            </button>
                            <button
                              onClick={() => {
                                setActionSourcePath(file.canonical_path);
                                setActionType("delete");
                                setActiveTab("approvals");
                              }}
                              title="Request modification approval"
                              className="btn btn-secondary"
                              style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                            >
                              <Move size={13} />
                              Action
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 4: DOCUMENT INTELLIGENCE & SUMMARIZATION
      ========================================================================= */}
      {activeTab === "document" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Target File Selector */}
          <div className="card" style={{ padding: "16px 20px" }}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr auto auto", gap: "12px", alignItems: "center" }}>
              <div>
                <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "4px" }}>
                  Selected Document Path
                </label>
                <input
                  type="text"
                  value={selectedDocPath}
                  onChange={e => setSelectedDocPath(e.target.value)}
                  placeholder="Select a document or paste path from authorized folder..."
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                />
              </div>

              <div style={{ alignSelf: "end" }}>
                <button
                  onClick={() => handleReadDocument(selectedDocPath)}
                  disabled={loadingDoc || !selectedDocPath.trim()}
                  className="btn btn-secondary"
                  style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
                >
                  <Eye size={14} />
                  {loadingDoc ? "Extracting..." : "Extract Text"}
                </button>
              </div>

              <div style={{ alignSelf: "end" }}>
                <button
                  onClick={() => handleSummarizeDocument(selectedDocPath)}
                  disabled={summarizingDoc || !selectedDocPath.trim()}
                  className="btn btn-primary"
                  style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
                >
                  <Sparkles size={14} />
                  {summarizingDoc ? "Generating Summary..." : "AI Executive Summary"}
                </button>
              </div>
            </div>
          </div>

          {/* AI Summary View */}
          {docSummaryData && (
            <div className="card" style={{ padding: "20px", borderLeft: "4px solid #8b5cf6" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", marginBottom: "16px" }}>
                <div>
                  <h3 style={{ margin: "0 0 4px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
                    <Sparkles size={18} className="text-purple-400" />
                    AI Executive Summary: {docSummaryData.filename}
                  </h3>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8" }}>
                    Word Count: {docSummaryData.word_count} | Characters: {docSummaryData.character_count.toLocaleString()}
                  </p>
                </div>

                {/* DLP Redaction Badge */}
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <span
                    className={docSummaryData.dlp_violations_found > 0 ? "badge badge-warning" : "badge badge-success"}
                    style={{ display: "flex", alignItems: "center", gap: "4px", fontSize: "11px" }}
                  >
                    <Lock size={12} />
                    {docSummaryData.dlp_violations_found > 0
                      ? `DLP SCRUBBED (${docSummaryData.dlp_violations_found} Violations Redacted)`
                      : "DLP VERIFIED (No Sensitive Data Found)"}
                  </span>
                </div>
              </div>

              {/* Redaction details tag cloud */}
              {docSummaryData.violations_summary && docSummaryData.violations_summary.length > 0 && (
                <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginBottom: "16px" }}>
                  {docSummaryData.violations_summary.map((v, i) => (
                    <span
                      key={i}
                      style={{
                        padding: "2px 8px",
                        backgroundColor: "rgba(245, 158, 11, 0.15)",
                        border: "1px solid rgba(245, 158, 11, 0.3)",
                        color: "#f59e0b",
                        borderRadius: "4px",
                        fontSize: "11px"
                      }}
                    >
                      {v}
                    </span>
                  ))}
                </div>
              )}

              {/* Summary Text */}
              <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px", color: "#e2e8f0", fontSize: "13px", lineHeight: 1.6, marginBottom: "16px" }}>
                {docSummaryData.summary}
              </div>

              {/* Key Takeaways & Action Items */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px" }}>
                {docSummaryData.key_takeaways && docSummaryData.key_takeaways.length > 0 && (
                  <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px" }}>
                    <h4 style={{ margin: "0 0 10px 0", fontSize: "13px", color: "#38bdf8", fontWeight: 600 }}>
                      Key Takeaways
                    </h4>
                    <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px", color: "#cbd5e1", lineHeight: 1.6 }}>
                      {docSummaryData.key_takeaways.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {docSummaryData.action_items && docSummaryData.action_items.length > 0 && (
                  <div style={{ padding: "14px", backgroundColor: "#0f172a", borderRadius: "8px" }}>
                    <h4 style={{ margin: "0 0 10px 0", fontSize: "13px", color: "#a855f7", fontWeight: 600 }}>
                      Action Items
                    </h4>
                    <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px", color: "#cbd5e1", lineHeight: 1.6 }}>
                      {docSummaryData.action_items.map((item, idx) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Extracted Document Text View */}
          {docReadData && (
            <div className="card" style={{ padding: "20px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
                <h3 style={{ margin: 0, fontSize: "15px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
                  <FileText size={16} className="text-blue-400" />
                  Extracted Document Content ({docReadData.character_count.toLocaleString()} chars)
                </h3>
                {docReadData.truncated && (
                  <span className="badge badge-warning" style={{ fontSize: "11px" }}>
                    Truncated at character threshold
                  </span>
                )}
              </div>

              {/* Preformatted text with safe non-HTML execution */}
              <pre
                style={{
                  padding: "16px",
                  backgroundColor: "#090d16",
                  borderRadius: "8px",
                  border: "1px solid #1e293b",
                  color: "#cbd5e1",
                  fontSize: "12px",
                  lineHeight: 1.6,
                  maxHeight: "500px",
                  overflowY: "auto",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word"
                }}
              >
                {docReadData.extracted_text || "(No readable text extracted from document)"}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* =========================================================================
          TAB 5: DUPLICATE & STORAGE FINDER
      ========================================================================= */}
      {activeTab === "duplicates" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Header Banner & Scan Trigger */}
          <div className="card" style={{ padding: "20px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <h3 style={{ margin: "0 0 6px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
                  <Copy size={18} className="text-amber-400" />
                  Two-Pass SHA-256 Storage Deduplication
                </h3>
                <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8" }}>
                  Identifies redundant files using file size grouping followed by chunked cryptographic SHA-256 validation. Strictly read-only analysis.
                </p>
              </div>

              <button
                onClick={handleScanDuplicates}
                disabled={scanningDuplicates}
                className="btn btn-primary"
                style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
              >
                <Search size={15} />
                {scanningDuplicates ? "Scanning Duplicates..." : "Run Duplicate Analysis"}
              </button>
            </div>

            {/* Read-Only Safety Notice */}
            <div
              style={{
                marginTop: "16px",
                padding: "10px 14px",
                backgroundColor: "rgba(59, 130, 246, 0.1)",
                border: "1px solid rgba(59, 130, 246, 0.25)",
                borderRadius: "6px",
                display: "flex",
                alignItems: "center",
                gap: "8px",
                fontSize: "12px",
                color: "#93c5fd"
              }}
            >
              <Info size={16} />
              <span>
                <strong>Zero-Trust Guarantee:</strong> This analysis is strictly read-only. AgentShield will never automatically delete files. Clean-up actions must be submitted through the Approval Queue.
              </span>
            </div>
          </div>

          {/* Results Summary Cards */}
          {duplicateSets.length > 0 && (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "16px" }}>
              <div className="card" style={{ padding: "16px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8" }}>Duplicate Sets Found</span>
                <div style={{ fontSize: "22px", fontWeight: 700, color: "#f8fafc", marginTop: "4px" }}>
                  {duplicateSets.length}
                </div>
              </div>

              <div className="card" style={{ padding: "16px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8" }}>Redundant File Copies</span>
                <div style={{ fontSize: "22px", fontWeight: 700, color: "#f8fafc", marginTop: "4px" }}>
                  {totalDupFiles}
                </div>
              </div>

              <div className="card" style={{ padding: "16px" }}>
                <span style={{ fontSize: "12px", color: "#94a3b8" }}>Potential Storage Savings</span>
                <div style={{ fontSize: "22px", fontWeight: 700, color: "#10b981", marginTop: "4px" }}>
                  {formatBytes(reclaimableBytes)}
                </div>
              </div>
            </div>
          )}

          {/* Duplicate Sets List */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 16px 0", fontSize: "15px", fontWeight: 600, color: "#f8fafc" }}>
              Duplicate Clusters
            </h3>

            {duplicateSets.length === 0 ? (
              <div style={{ textAlign: "center", padding: "40px", color: "#64748b" }}>
                <Copy size={40} style={{ margin: "0 auto 12px auto", opacity: 0.5 }} />
                <p style={{ margin: 0, fontSize: "14px" }}>No duplicate files detected yet.</p>
                <p style={{ margin: "4px 0 0 0", fontSize: "12px" }}>Click "Run Duplicate Analysis" above to inspect all authorized directories.</p>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
                {duplicateSets.map((set, idx) => (
                  <div
                    key={set.sha256_hash}
                    style={{
                      padding: "16px",
                      backgroundColor: "#0f172a",
                      borderRadius: "8px",
                      border: "1px solid #1e293b"
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "10px" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <span className="badge badge-warning" style={{ fontSize: "11px" }}>
                          Set #{idx + 1} ({set.count} Copies)
                        </span>
                        <span style={{ fontSize: "12px", color: "#94a3b8" }}>
                          Individual Size: {formatBytes(set.file_size_bytes)} | Wasted: <strong>{formatBytes(set.reclaimable_bytes)}</strong>
                        </span>
                      </div>
                      <span style={{ fontSize: "11px", color: "#64748b", fontFamily: "monospace" }}>
                        SHA-256: {set.sha256_hash.substring(0, 16)}...
                      </span>
                    </div>

                    <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
                      {set.files.map((p, pIdx) => (
                        <div
                          key={p}
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "center",
                            padding: "6px 10px",
                            backgroundColor: "#090d16",
                            borderRadius: "4px",
                            fontSize: "12px",
                            fontFamily: "monospace",
                            color: pIdx === 0 ? "#10b981" : "#cbd5e1"
                          }}
                        >
                          <span>{p}</span>
                          <span style={{ fontSize: "10px", color: pIdx === 0 ? "#10b981" : "#64748b" }}>
                            {pIdx === 0 ? "PRIMARY COPY" : "DUPLICATE"}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* =========================================================================
          TAB 6: FILE SECURITY SCANNER
      ========================================================================= */}
      {activeTab === "scanner" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Target Scanner Input */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 14px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
              <ShieldAlert size={18} className="text-amber-400" />
              File Security & Threat Inspection
            </h3>
            <div style={{ display: "flex", gap: "12px" }}>
              <input
                type="text"
                value={scanTargetPath}
                onChange={e => setScanTargetPath(e.target.value)}
                placeholder="Target file path within authorized folder..."
                style={{
                  flex: 1,
                  padding: "8px 12px",
                  backgroundColor: "#0f172a",
                  border: "1px solid #334155",
                  borderRadius: "6px",
                  color: "#f8fafc",
                  fontSize: "13px"
                }}
              />
              <button
                onClick={() => handleScanFile()}
                disabled={scanningFile || !scanTargetPath.trim()}
                className="btn btn-primary"
                style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
              >
                <ShieldAlert size={15} />
                {scanningFile ? "Inspecting File..." : "Execute Security Scan"}
              </button>
            </div>
          </div>

          {/* Scan Results View */}
          {scanResult && (
            <div className="card" style={{ padding: "20px" }}>
              {/* Verdict Header */}
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  paddingBottom: "16px",
                  borderBottom: "1px solid #1e293b",
                  marginBottom: "20px"
                }}
              >
                <div>
                  <h3 style={{ margin: "0 0 4px 0", fontSize: "18px", fontWeight: 700, color: "#f8fafc" }}>
                    {scanResult.filename}
                  </h3>
                  <p style={{ margin: 0, fontSize: "12px", color: "#94a3b8", fontFamily: "monospace" }}>
                    {scanResult.canonical_path}
                  </p>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontSize: "11px", color: "#94a3b8" }}>Threat Score</div>
                    <div
                      style={{
                        fontSize: "20px",
                        fontWeight: 700,
                        color:
                          scanResult.verdict === "MALICIOUS"
                            ? "#ef4444"
                            : scanResult.verdict === "SUSPICIOUS"
                            ? "#f59e0b"
                            : "#10b981"
                      }}
                    >
                      {scanResult.threat_score} / 100
                    </div>
                  </div>

                  <span
                    className={
                      scanResult.verdict === "MALICIOUS"
                        ? "badge badge-danger"
                        : scanResult.verdict === "SUSPICIOUS"
                        ? "badge badge-warning"
                        : "badge badge-success"
                    }
                    style={{ fontSize: "13px", padding: "6px 12px", fontWeight: 700 }}
                  >
                    {scanResult.verdict}
                  </span>
                </div>
              </div>

              {/* Technical Analysis Grid */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: "16px", marginBottom: "20px" }}>
                <div style={{ padding: "12px", backgroundColor: "#0f172a", borderRadius: "6px", border: "1px solid #1e293b" }}>
                  <span style={{ fontSize: "11px", color: "#94a3b8" }}>SHA-256 Hash</span>
                  <div style={{ fontSize: "11px", fontFamily: "monospace", color: "#f8fafc", wordBreak: "break-all", marginTop: "4px" }}>
                    {scanResult.sha256_hash}
                  </div>
                </div>

                <div style={{ padding: "12px", backgroundColor: "#0f172a", borderRadius: "6px", border: "1px solid #1e293b" }}>
                  <span style={{ fontSize: "11px", color: "#94a3b8" }}>Shannon Entropy</span>
                  <div style={{ fontSize: "16px", fontWeight: 700, color: scanResult.entropy_score > 7.5 ? "#f59e0b" : "#f8fafc", marginTop: "4px" }}>
                    {scanResult.entropy_score} / 8.00
                  </div>
                  <span style={{ fontSize: "10px", color: "#64748b" }}>
                    {scanResult.entropy_score > 7.5 ? "Packed / Heavily Encrypted" : "Normal byte distribution"}
                  </span>
                </div>

                <div style={{ padding: "12px", backgroundColor: "#0f172a", borderRadius: "6px", border: "1px solid #1e293b" }}>
                  <span style={{ fontSize: "11px", color: "#94a3b8" }}>YARA Engine</span>
                  <div style={{ fontSize: "13px", fontWeight: 600, color: "#f8fafc", marginTop: "4px" }}>
                    {scanResult.yara_scanner.available ? "Available" : "Not Installed"}
                  </div>
                  <span style={{ fontSize: "10px", color: "#64748b" }}>{scanResult.yara_scanner.status}</span>
                </div>

                <div style={{ padding: "12px", backgroundColor: "#0f172a", borderRadius: "6px", border: "1px solid #1e293b" }}>
                  <span style={{ fontSize: "11px", color: "#94a3b8" }}>ClamAV Scanner</span>
                  <div style={{ fontSize: "13px", fontWeight: 600, color: "#f8fafc", marginTop: "4px" }}>
                    {scanResult.clamav_scanner.available ? "Available" : "Not Installed"}
                  </div>
                  <span style={{ fontSize: "10px", color: "#64748b" }}>{scanResult.clamav_scanner.status}</span>
                </div>
              </div>

              {/* Heuristic Findings */}
              <div style={{ marginBottom: "20px" }}>
                <h4 style={{ margin: "0 0 10px 0", fontSize: "14px", fontWeight: 600, color: "#f8fafc" }}>
                  Security Heuristic Findings
                </h4>
                {scanResult.findings.length === 0 ? (
                  <div style={{ padding: "12px", backgroundColor: "#0f172a", borderRadius: "6px", color: "#10b981", fontSize: "12px" }}>
                    ✓ No anomalous masquerading, high-risk extensions, or macro indicators detected.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                    {scanResult.findings.map((finding, idx) => (
                      <div
                        key={idx}
                        style={{
                          padding: "10px 14px",
                          backgroundColor: "rgba(239, 68, 68, 0.1)",
                          border: "1px solid rgba(239, 68, 68, 0.25)",
                          borderRadius: "6px",
                          color: "#fca5a5",
                          fontSize: "12px",
                          display: "flex",
                          alignItems: "center",
                          gap: "8px"
                        }}
                      >
                        <AlertTriangle size={15} />
                        <span>{finding}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Security Scanner Disclaimer */}
              <div
                style={{
                  padding: "10px 14px",
                  backgroundColor: "#090d16",
                  border: "1px solid #1e293b",
                  borderRadius: "6px",
                  fontSize: "11px",
                  color: "#64748b",
                  lineHeight: 1.5
                }}
              >
                <strong>Scanner Limitation Disclaimer:</strong> This heuristic scanner inspects file headers, PE signatures, entropy, and extensions within a sandboxed environment. A CLEAN verdict does not definitively guarantee zero threat. Suspicious files should be isolated.
              </div>
            </div>
          )}
        </div>
      )}

      {/* =========================================================================
          TAB 7: APPROVAL QUEUE & ACTIONS
      ========================================================================= */}
      {activeTab === "approvals" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          {/* Submit Action Request Card */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 14px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
              <Move size={18} className="text-blue-400" />
              Request Sensitive File Operation (Requires Operator Approval)
            </h3>
            <form onSubmit={handleRequestAction} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 2fr 2fr", gap: "12px" }}>
                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "4px" }}>
                    Operation Type
                  </label>
                  <select
                    value={actionType}
                    onChange={e => setActionType(e.target.value as any)}
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  >
                    <option value="delete">Delete (Risk: High)</option>
                    <option value="rename">Rename (Risk: Medium)</option>
                    <option value="move">Move (Risk: Medium)</option>
                    <option value="copy">Copy (Risk: Low)</option>
                  </select>
                </div>

                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "4px" }}>
                    Source File Path
                  </label>
                  <input
                    type="text"
                    value={actionSourcePath}
                    onChange={e => setActionSourcePath(e.target.value)}
                    placeholder="Path inside authorized read_write folder..."
                    required
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  />
                </div>

                <div>
                  <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "4px" }}>
                    Destination Path {actionType === "delete" ? "(Not required)" : "(Required)"}
                  </label>
                  <input
                    type="text"
                    value={actionDestPath}
                    onChange={e => setActionDestPath(e.target.value)}
                    placeholder={actionType === "rename" ? "New filename (e.g. clean_doc.txt)" : "Destination directory path..."}
                    disabled={actionType === "delete"}
                    style={{
                      width: "100%",
                      padding: "8px 12px",
                      backgroundColor: actionType === "delete" ? "#1e293b" : "#0f172a",
                      border: "1px solid #334155",
                      borderRadius: "6px",
                      color: "#f8fafc",
                      fontSize: "13px"
                    }}
                  />
                </div>
              </div>

              <div>
                <label style={{ display: "block", fontSize: "12px", color: "#94a3b8", marginBottom: "4px" }}>
                  Operational Justification / Reason
                </label>
                <input
                  type="text"
                  value={actionReason}
                  onChange={e => setActionReason(e.target.value)}
                  placeholder="e.g. Removing temporary duplicate file as instructed by user..."
                  style={{
                    width: "100%",
                    padding: "8px 12px",
                    backgroundColor: "#0f172a",
                    border: "1px solid #334155",
                    borderRadius: "6px",
                    color: "#f8fafc",
                    fontSize: "13px"
                  }}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "flex-end" }}>
                <button
                  type="submit"
                  disabled={submittingAction}
                  className="btn btn-primary"
                  style={{ display: "flex", alignItems: "center", gap: "6px", fontSize: "13px" }}
                >
                  <Lock size={15} />
                  {submittingAction ? "Submitting Ticket..." : "Submit for Operator Approval"}
                </button>
              </div>
            </form>
          </div>

          {/* Pending Approvals Queue */}
          <div className="card" style={{ padding: "20px" }}>
            <h3 style={{ margin: "0 0 16px 0", fontSize: "16px", fontWeight: 600, color: "#f8fafc", display: "flex", alignItems: "center", gap: "8px" }}>
              <Lock size={18} className="text-red-400" />
              File Operation Approval Tickets ({approvals.length})
            </h3>

            {approvals.length === 0 ? (
              <div style={{ textAlign: "center", padding: "40px", color: "#64748b" }}>
                <CheckCircle2 size={40} style={{ margin: "0 auto 12px auto", opacity: 0.5 }} />
                <p style={{ margin: 0, fontSize: "14px" }}>No file operations pending approval.</p>
                <p style={{ margin: "4px 0 0 0", fontSize: "12px" }}>All requested file operations have been resolved.</p>
              </div>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "13px" }}>
                  <thead>
                    <tr style={{ borderBottom: "1px solid #1e293b", textAlign: "left", color: "#94a3b8" }}>
                      <th style={{ padding: "10px" }}>ID</th>
                      <th style={{ padding: "10px" }}>Action</th>
                      <th style={{ padding: "10px" }}>Target</th>
                      <th style={{ padding: "10px" }}>Reason</th>
                      <th style={{ padding: "10px" }}>Risk Score</th>
                      <th style={{ padding: "10px" }}>Status</th>
                      <th style={{ padding: "10px", textAlign: "right" }}>Decisions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {approvals.map(app => (
                      <tr key={app.id} style={{ borderBottom: "1px solid #0f172a" }}>
                        <td style={{ padding: "12px 10px", fontWeight: 600, color: "#f8fafc" }}>
                          #{app.id}
                        </td>
                        <td style={{ padding: "12px 10px" }}>
                          <span
                            className={
                              app.action.includes("DELETE")
                                ? "badge badge-danger"
                                : app.action.includes("MOVE")
                                ? "badge badge-warning"
                                : "badge badge-info"
                            }
                            style={{ fontSize: "11px" }}
                          >
                            {app.action}
                          </span>
                        </td>
                        <td style={{ padding: "12px 10px", fontFamily: "monospace", fontSize: "12px", color: "#94a3b8", maxWidth: "250px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {app.target}
                        </td>
                        <td style={{ padding: "12px 10px", color: "#cbd5e1", fontSize: "12px" }}>
                          {app.reason}
                        </td>
                        <td style={{ padding: "12px 10px" }}>
                          <span style={{ fontWeight: 700, color: app.risk_score > 70 ? "#ef4444" : "#f59e0b" }}>
                            {app.risk_score}
                          </span>
                        </td>
                        <td style={{ padding: "12px 10px" }}>
                          <span
                            className={
                              app.status === "PENDING"
                                ? "badge badge-warning"
                                : app.status === "APPROVED"
                                ? "badge badge-success"
                                : "badge badge-danger"
                            }
                            style={{ fontSize: "11px" }}
                          >
                            {app.status}
                          </span>
                        </td>
                        <td style={{ padding: "12px 10px", textAlign: "right" }}>
                          {app.status === "PENDING" ? (
                            <div style={{ display: "inline-flex", gap: "6px" }}>
                              <button
                                onClick={() => handleApprovalDecision(app.id, "APPROVE")}
                                disabled={processingDecision}
                                className="btn btn-primary"
                                style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px", backgroundColor: "#10b981" }}
                              >
                                <Check size={13} />
                                Approve
                              </button>
                              <button
                                onClick={() => handleApprovalDecision(app.id, "REJECT")}
                                disabled={processingDecision}
                                className="btn btn-danger"
                                style={{ padding: "4px 8px", fontSize: "12px", display: "inline-flex", alignItems: "center", gap: "4px" }}
                              >
                                <X size={13} />
                                Reject
                              </button>
                            </div>
                          ) : (
                            <span style={{ fontSize: "11px", color: "#64748b" }}>
                              {app.approver ? `By ${app.approver}` : "Resolved"}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
