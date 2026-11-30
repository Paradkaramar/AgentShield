/**
 * browser-extension/content.js
 * Sandboxed page reader for AgentShield and AMOJA AI.
 * Strips script tags, style sheets, input fields, password inputs, and tokens.
 * Zero-Trust compliant: Never collects passwords, cookies, or auth tokens.
 */

(() => {
  // Prevent duplicate execution
  if (window.__AgentShieldContentScriptLoaded) return;
  window.__AgentShieldContentScriptLoaded = true;

  function getSanitizedPageContent() {
    try {
      const pageTitle = document.title || "";
      const pageUrl = window.location.href || "";
      const domain = window.location.hostname || "";
      const selectedText = (window.getSelection ? window.getSelection().toString() : "").trim();

      // Create cloned body for sanitization without mutating live DOM
      const clone = document.body ? document.body.cloneNode(true) : document.createElement("div");

      // Remove sensitive, noisy, or executable elements
      const elementsToRemove = clone.querySelectorAll(
        "script, style, noscript, input, textarea, select, button, svg, iframe, canvas, audio, video, form"
      );
      elementsToRemove.forEach((el) => el.remove());

      // Remove elements with password or credential indicators in class or id
      const sensitiveSelectors = [
        '[class*="password"]',
        '[id*="password"]',
        '[class*="token"]',
        '[id*="token"]',
        '[class*="secret"]',
        '[id*="secret"]'
      ];
      try {
        const sensitiveElements = clone.querySelectorAll(sensitiveSelectors.join(","));
        sensitiveElements.forEach((el) => el.remove());
      } catch (e) {
        // Ignore selector errors
      }

      // Extract raw inner text
      let rawText = clone.innerText || clone.textContent || "";

      // Clean up whitespace
      rawText = rawText
        .replace(/\r\n/g, "\n")
        .replace(/\t/g, " ")
        .replace(/\n{3,}/g, "\n\n")
        .trim();

      // Enforce safe character cap (15,000 chars)
      const MAX_LENGTH = 15000;
      const isTruncated = rawText.length > MAX_LENGTH;
      const pageText = isTruncated
        ? rawText.substring(0, MAX_LENGTH) + "\n\n...[Page text capped for security & context window]..."
        : rawText;

      return {
        success: true,
        pageTitle,
        url: pageUrl,
        domain,
        pageText,
        selectedText: selectedText.substring(0, 1000),
        chars: pageText.length,
        isTruncated
      };
    } catch (err) {
      return {
        success: false,
        error: String(err && err.message ? err.message : err)
      };
    }
  }

  // Listen for messages from background worker or popup
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === "READ_PAGE_CONTENT") {
      const result = getSanitizedPageContent();
      sendResponse(result);
    } else if (message.action === "GET_SELECTED_TEXT") {
      const selected = (window.getSelection ? window.getSelection().toString() : "").trim();
      sendResponse({ success: true, selectedText: selected });
    }
    return true; // Keep message channel open for async response
  });
})();
