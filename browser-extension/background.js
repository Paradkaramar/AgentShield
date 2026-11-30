/**
 * browser-extension/background.js
 * Background service worker for AgentShield Chrome Browser Agent.
 * Handles loopback API sync, active tab telemetry, and approved action execution.
 * Manifest V3 Module.
 */

const BACKEND_BASE = "http://127.0.0.1:8000";
const HEARTBEAT_INTERVAL_MS = 10000;

let sessionToken = null;
let sessionId = null;
let isConnected = false;
let isPaused = false;
let lastActiveTab = null;

// Unique extension client instance ID generated on first install
async function getExtensionInstanceId() {
  const data = await chrome.storage.local.get(["extension_instance_id", "session_token", "session_id"]);
  if (data.extension_instance_id) {
    sessionToken = data.session_token || null;
    sessionId = data.session_id || null;
    return data.extension_instance_id;
  }
  const newId = "chrome-ext-" + Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
  await chrome.storage.local.set({ extension_instance_id: newId });
  return newId;
}

// 1. Authenticated Handshake with AgentShield Local Control Plane
async function performHandshake() {
  try {
    const extId = await getExtensionInstanceId();
    const response = await fetch(`${BACKEND_BASE}/api/browser/handshake`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        extension_id: extId,
        browser_name: "Google Chrome",
        browser_version: (navigator && navigator.userAgent) ? navigator.userAgent.split("Chrome/")[1]?.split(" ")[0] || "130.0" : "130.0",
        capabilities: ["read_page", "active_tab", "navigate", "screenshot", "manage_tabs"]
      })
    });

    if (response.ok) {
      const data = await response.json();
      sessionToken = data.token;
      sessionId = data.session_id;
      isConnected = true;
      await chrome.storage.local.set({ session_token: sessionToken, session_id: sessionId });
      console.log("[AgentShield] Handshake established successfully. Session:", sessionId);
      updateBadge("ON", "#10b981");
      return true;
    } else {
      console.warn("[AgentShield] Handshake failed with status:", response.status);
      isConnected = false;
      updateBadge("ERR", "#ef4444");
      return false;
    }
  } catch (err) {
    console.warn("[AgentShield] Handshake connection error (AgentShield backend may be offline):", err.message);
    isConnected = false;
    updateBadge("OFF", "#64748b");
    return false;
  }
}

// Visual badge indicator on extension icon
function updateBadge(text, color) {
  try {
    chrome.action.setBadgeText({ text });
    chrome.action.setBadgeBackgroundColor({ color });
  } catch (e) {
    // Ignore in unsupported environments
  }
}

// Helper: Query Current Active Tab
async function getActiveTabInfo() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tabs || tabs.length === 0) return null;
    const tab = tabs[0];
    return {
      tab_id: tab.id,
      title: tab.title || "Untitled Tab",
      url: tab.url || "about:blank",
      domain: tab.url ? new URL(tab.url).hostname : "unknown",
      is_active: true,
      is_incognito: Boolean(tab.incognito)
    };
  } catch (e) {
    return null;
  }
}

// 2. Continuous Heartbeat Telemetry & Pending Action Execution
async function sendHeartbeat() {
  if (isPaused) {
    updateBadge("PAUSE", "#eab308");
    return;
  }

  if (!sessionToken) {
    const ok = await performHandshake();
    if (!ok) return;
  }

  try {
    const activeTab = await getActiveTabInfo();
    lastActiveTab = activeTab;

    const response = await fetch(`${BACKEND_BASE}/api/browser/heartbeat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Browser-Token": sessionToken
      },
      body: JSON.stringify({
        session_token: sessionToken,
        active_tab: activeTab,
        open_tabs_count: 1
      })
    });

    if (response.ok) {
      const data = await response.json();
      isConnected = true;
      if (data.status === "PAUSED") {
        isPaused = true;
        updateBadge("PAUSE", "#eab308");
        return;
      }

      updateBadge("ON", "#10b981");

      // Process any pending approved actions returned by backend
      if (Array.isArray(data.pending_actions) && data.pending_actions.length > 0) {
        for (const action of data.pending_actions) {
          await executeDispatchedAction(action, activeTab);
        }
      }
    } else if (response.status === 401) {
      console.warn("[AgentShield] Session expired, re-initiating handshake...");
      sessionToken = null;
      await performHandshake();
    } else {
      isConnected = false;
      updateBadge("ERR", "#ef4444");
    }
  } catch (err) {
    isConnected = false;
    updateBadge("OFF", "#64748b");
  }
}

// 3. Execute Actions Approved by Zero-Trust Control Plane
async function executeDispatchedAction(action, activeTab) {
  const { action_uuid, action_type, target_url, params } = action;
  console.log(`[AgentShield] Executing approved action: ${action_type} (${action_uuid})`);

  try {
    if (action_type === "read_page") {
      // Execute page reader on active tab
      const tabId = (activeTab && activeTab.tab_id) ? activeTab.tab_id : null;
      if (!tabId) throw new Error("No active tab available to read");

      // Inject or message content script
      let pageData = null;
      try {
        pageData = await chrome.tabs.sendMessage(tabId, { action: "READ_PAGE_CONTENT" });
      } catch (err) {
        // Fallback: inject content script on-demand via scripting API
        await chrome.scripting.executeScript({
          target: { tabId },
          files: ["content.js"]
        });
        pageData = await chrome.tabs.sendMessage(tabId, { action: "READ_PAGE_CONTENT" });
      }

      if (pageData && pageData.success) {
        // Send page content to backend ingestion endpoint
        await fetch(`${BACKEND_BASE}/api/browser/page-content`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Browser-Token": sessionToken
          },
          body: JSON.stringify({
            session_token: sessionToken,
            tab_id: tabId,
            url: pageData.url,
            page_title: pageData.pageTitle,
            page_text: pageData.pageText,
            selected_text: pageData.selectedText
          })
        });

        await reportActionResult(action_uuid, "COMPLETED", {
          title: pageData.pageTitle,
          chars: pageData.chars,
          domain: pageData.domain
        });
      } else {
        throw new Error(pageData ? pageData.error : "Failed to extract page content");
      }
    } else if (action_type === "navigate") {
      if (!target_url) throw new Error("Navigation target URL missing");
      const tabId = (activeTab && activeTab.tab_id) ? activeTab.tab_id : null;
      if (tabId) {
        await chrome.tabs.update(tabId, { url: target_url });
      } else {
        await chrome.tabs.create({ url: target_url });
      }
      await reportActionResult(action_uuid, "COMPLETED", { target_url });
    } else if (action_type === "screenshot") {
      const dataUrl = await chrome.tabs.captureVisibleTab(null, { format: "png" });
      await reportActionResult(action_uuid, "COMPLETED", {
        screenshot_captured: true,
        data_url_length: (dataUrl || "").length,
        timestamp: new Date().toISOString()
      });
    } else if (action_type === "close_tab") {
      const tabId = (activeTab && activeTab.tab_id) ? activeTab.tab_id : null;
      if (tabId) {
        await chrome.tabs.remove(tabId);
      }
      await reportActionResult(action_uuid, "COMPLETED", { closed_tab_id: tabId });
    } else if (action_type === "create_tab") {
      const newTab = await chrome.tabs.create({ url: target_url || "https://www.google.com" });
      await reportActionResult(action_uuid, "COMPLETED", { new_tab_id: newTab.id, url: target_url });
    } else {
      throw new Error(`Unsupported browser action: ${action_type}`);
    }
  } catch (err) {
    console.error(`[AgentShield] Action ${action_uuid} execution failed:`, err);
    await reportActionResult(action_uuid, "FAILED", null, err.message);
  }
}

// 4. Report Action Result to Backend
async function reportActionResult(actionUuid, status, result = null, error = null) {
  try {
    await fetch(`${BACKEND_BASE}/api/browser/actions/${actionUuid}/result`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Browser-Token": sessionToken
      },
      body: JSON.stringify({
        session_token: sessionToken,
        action_uuid: actionUuid,
        status,
        result: result || {},
        error
      })
    });
  } catch (e) {
    console.warn("[AgentShield] Failed to report action result:", e.message);
  }
}

// Event Listeners for Tab Life-cycle
chrome.tabs.onActivated.addListener(() => {
  // Instantly send heartbeat on tab switch
  sendHeartbeat();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "complete") {
    sendHeartbeat();
  }
});

// Periodic Heartbeat Interval
setInterval(sendHeartbeat, HEARTBEAT_INTERVAL_MS);

// Message Handler for Popup Interface
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.type === "GET_EXTENSION_STATUS") {
    sendResponse({
      isConnected,
      isPaused,
      sessionId,
      lastActiveTab
    });
  } else if (request.type === "TRIGGER_READ_NOW") {
    (async () => {
      try {
        const activeTab = await getActiveTabInfo();
        if (!activeTab || !activeTab.tab_id) {
          sendResponse({ success: false, error: "No active tab" });
          return;
        }

        let pageData = null;
        try {
          pageData = await chrome.tabs.sendMessage(activeTab.tab_id, { action: "READ_PAGE_CONTENT" });
        } catch (e) {
          await chrome.scripting.executeScript({
            target: { tabId: activeTab.tab_id },
            files: ["content.js"]
          });
          pageData = await chrome.tabs.sendMessage(activeTab.tab_id, { action: "READ_PAGE_CONTENT" });
        }

        if (pageData && pageData.success) {
          const resp = await fetch(`${BACKEND_BASE}/api/browser/page-content`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Browser-Token": sessionToken
            },
            body: JSON.stringify({
              session_token: sessionToken,
              tab_id: activeTab.tab_id,
              url: pageData.url,
              page_title: pageData.pageTitle,
              page_text: pageData.pageText,
              selected_text: pageData.selectedText
            })
          });
          const resJson = await resp.json();
          sendResponse({ success: true, data: resJson });
        } else {
          sendResponse({ success: false, error: pageData?.error || "Extraction failed" });
        }
      } catch (err) {
        sendResponse({ success: false, error: err.message });
      }
    })();
    return true; // Keep channel open for async response
  } else if (request.type === "SET_PAUSE") {
    isPaused = Boolean(request.isPaused);
    updateBadge(isPaused ? "PAUSE" : (isConnected ? "ON" : "OFF"), isPaused ? "#eab308" : (isConnected ? "#10b981" : "#64748b"));
    sendResponse({ success: true, isPaused });
  }
  return true;
});

// Initial Startup
performHandshake();
