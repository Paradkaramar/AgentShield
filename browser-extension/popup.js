/**
 * browser-extension/popup.js
 * Controller for the AgentShield Chrome Extension Popup interface.
 * Connects to local AgentShield control plane (127.0.0.1:8000).
 */

const BACKEND_BASE = "http://127.0.0.1:8000";

let currentActionUuid = null;

document.addEventListener("DOMContentLoaded", async () => {
  const backendPill = document.getElementById("backend-status-pill");
  const tabDomainPill = document.getElementById("tab-domain-pill");
  const tabTitleEl = document.getElementById("tab-title");
  const tabUrlEl = document.getElementById("tab-url");
  const pauseToggle = document.getElementById("pause-toggle");
  const protectionDesc = document.getElementById("protection-status-desc");
  const feedbackMsg = document.getElementById("action-feedback");
  const approvalsSec = document.getElementById("approvals-section");
  const approvalActionText = document.getElementById("approval-action-text");
  const approvalCountBadge = document.getElementById("approval-count");
  const activityList = document.getElementById("activity-log");

  // 1. Fetch current active tab from Chrome API
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tabs && tabs.length > 0) {
      const activeTab = tabs[0];
      tabTitleEl.textContent = activeTab.title || "Untitled Tab";
      tabUrlEl.textContent = activeTab.url || "about:blank";
      try {
        const urlObj = new URL(activeTab.url);
        tabDomainPill.textContent = urlObj.hostname;
      } catch (e) {
        tabDomainPill.textContent = "system";
      }
    }
  } catch (e) {
    tabTitleEl.textContent = "Unable to inspect tab";
  }

  // 2. Poll Backend Status from AgentShield
  async function refreshBackendStatus() {
    try {
      const resp = await fetch(`${BACKEND_BASE}/api/browser/status`, {
        method: "GET",
        headers: { "Content-Type": "application/json" }
      });

      if (resp.ok) {
        const data = await resp.json();
        backendPill.textContent = "ONLINE";
        backendPill.className = "status-pill online";

        if (data.session && data.session.is_paused) {
          pauseToggle.checked = false;
          protectionDesc.textContent = "Paused (Monitoring Inactive)";
          protectionDesc.style.color = "#eab308";
        } else {
          pauseToggle.checked = true;
          protectionDesc.textContent = "Active (Enforcing Zero-Trust)";
          protectionDesc.style.color = "#10b981";
        }

        // Check pending approvals
        if (data.pending_approvals_count > 0) {
          approvalsSec.classList.remove("hidden");
          approvalCountBadge.textContent = String(data.pending_approvals_count);
          fetchLatestPendingApproval();
        } else {
          approvalsSec.classList.add("hidden");
        }
      } else {
        backendPill.textContent = "OFFLINE";
        backendPill.className = "status-pill offline";
      }
    } catch (err) {
      backendPill.textContent = "UNREACHABLE";
      backendPill.className = "status-pill offline";
    }
  }

  // Fetch pending approval details
  async function fetchLatestPendingApproval() {
    try {
      const resp = await fetch(`${BACKEND_BASE}/api/approvals`, {
        method: "GET"
      });
      if (resp.ok) {
        const approvals = await resp.json();
        const pending = approvals.filter(a => a.status === "PENDING" && (a.action.includes("BROWSER") || a.agent_id.includes("browser")));
        if (pending.length > 0) {
          const item = pending[0];
          approvalActionText.textContent = `${item.action}: ${item.reason} (Risk: ${item.risk_score})`;
          currentActionUuid = item.target; // linked target or action
        }
      }
    } catch (e) {
      // Ignore
    }
  }

  // 3. Action Buttons
  function showFeedback(text, isError = false) {
    feedbackMsg.textContent = text;
    feedbackMsg.style.borderColor = isError ? "rgba(239, 68, 68, 0.4)" : "rgba(6, 182, 212, 0.3)";
    feedbackMsg.style.color = isError ? "#f87171" : "#06b6d4";
    feedbackMsg.classList.remove("hidden");
    setTimeout(() => {
      feedbackMsg.classList.add("hidden");
    }, 4500);
  }

  function addActivityLog(text) {
    const li = document.createElement("li");
    const timeStr = new Date().toLocaleTimeString();
    li.textContent = `[${timeStr}] ${text}`;
    activityList.prepend(li);
  }

  document.getElementById("btn-read-page").addEventListener("click", () => {
    showFeedback("Reading sanitized page content...");
    chrome.runtime.sendMessage({ type: "TRIGGER_READ_NOW" }, (resp) => {
      if (resp && resp.success) {
        showFeedback(`Page read successfully: ${resp.data.text_length} chars ingested.`);
        addActivityLog(`Ingested ${resp.data.domain} (${resp.data.text_length} chars)`);
      } else {
        showFeedback(`Reading failed: ${resp ? resp.error : "Unknown error"}`, true);
      }
    });
  });

  document.getElementById("btn-summarize").addEventListener("click", async () => {
    showFeedback("Extracting and sending to AMOJA AI for summary...");
    chrome.runtime.sendMessage({ type: "TRIGGER_READ_NOW" }, async (resp) => {
      if (resp && resp.success) {
        showFeedback("Page content sent to AMOJA AI. Ask AMOJA: 'Summarize active tab'");
        addActivityLog("Queued page summary for AMOJA AI");
      } else {
        showFeedback("Failed to extract page context.", true);
      }
    });
  });

  document.getElementById("btn-screenshot").addEventListener("click", async () => {
    showFeedback("Requesting viewport screenshot (Requires Human Approval)...");
    try {
      const resp = await fetch(`${BACKEND_BASE}/api/browser/actions/request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action_type: "screenshot",
          params: { format: "png" }
        })
      });
      const data = await resp.json();
      if (data.requires_approval) {
        showFeedback(`Screenshot requires operator approval (ID: ${data.approval_id}).`);
        addActivityLog(`Approval requested for screenshot (${data.action_uuid})`);
        refreshBackendStatus();
      } else {
        showFeedback("Screenshot action dispatched.");
      }
    } catch (e) {
      showFeedback(`Request failed: ${e.message}`, true);
    }
  });

  // 4. Pause / Resume Toggle
  pauseToggle.addEventListener("change", async (e) => {
    const isPaused = !e.target.checked;
    chrome.runtime.sendMessage({ type: "SET_PAUSE", isPaused }, async () => {
      try {
        await fetch(`${BACKEND_BASE}/api/browser/pause`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ is_paused: isPaused, reason: "Operator toggle in Chrome popup" })
        });
      } catch (err) {
        // Ignore
      }
      protectionDesc.textContent = isPaused ? "Paused (Monitoring Inactive)" : "Active (Enforcing Zero-Trust)";
      protectionDesc.style.color = isPaused ? "#eab308" : "#10b981";
      addActivityLog(isPaused ? "Protection paused" : "Protection resumed");
    });
  });

  // 5. Decision Handlers
  document.getElementById("btn-approve").addEventListener("click", async () => {
    if (!currentActionUuid) {
      approvalsSec.classList.add("hidden");
      return;
    }
    try {
      await fetch(`${BACKEND_BASE}/api/browser/actions/${currentActionUuid}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "APPROVE", reason: "Approved via Chrome Extension popup" })
      });
      showFeedback("Action approved! Executing now.");
      addActivityLog(`Action ${currentActionUuid} APPROVED`);
      approvalsSec.classList.add("hidden");
    } catch (e) {
      showFeedback("Failed to record approval decision", true);
    }
  });

  document.getElementById("btn-reject").addEventListener("click", async () => {
    if (!currentActionUuid) {
      approvalsSec.classList.add("hidden");
      return;
    }
    try {
      await fetch(`${BACKEND_BASE}/api/browser/actions/${currentActionUuid}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "REJECT", reason: "Rejected via Chrome Extension popup" })
      });
      showFeedback("Action rejected.");
      addActivityLog(`Action ${currentActionUuid} REJECTED`);
      approvalsSec.classList.add("hidden");
    } catch (e) {
      showFeedback("Failed to record rejection decision", true);
    }
  });

  // Initial call
  refreshBackendStatus();
});
