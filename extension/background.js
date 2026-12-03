// ============================================================================
// Written by: Bhaskar Koirala
// Date: Wed Dec 02 2026
// Description: Background worker that runs scans, calls the backend, and updates the badge.
// ============================================================================

/*
 * Service worker: receives raw signals from content.js, runs the local
 * Privacy Guard / Threat Analyzer (wam-local.js), and -- only for unclear
 * login pages, when the daily budget allows and the site isn't protected
 * webmail -- asks the backend for optional AI help. Verdict gets stored per
 * tab and shown on the toolbar badge.
 */
importScripts("wam-local.js");

// ======================== Configuration and scan state =======================
var DEFAULT_SETTINGS = {
  enabled: true,
  backendUrl: "http://192.168.50.20:8080/wam",
  pausedHosts: []
};
// Per-install daily cap on optional AI calls. 0 (or less) = no limit.
var DEFAULT_BUDGET_LIMIT = 0;

// Allow for the backend's 20-second Gemini timeout plus LAN and server overhead.
var BACKEND_TIMEOUT_MS = 25000;
var pendingScans = new Map();
var budgetQueue = Promise.resolve();

// The ONLY raw-signal keys ever sent to the backend. Mirrors the backend's
// ALLOWED_INPUT_FIELDS allow-list. `hostname` is used server-side to derive
// protected-mode and look-alike flags, then discarded -- it is never stored
// or forwarded to any AI service. No password, page text, or full URL here.
var BACKEND_FIELDS = [
  "event_type",
  "is_https",
  "has_password_field",
  "form_posts_cross_origin",
  "link_count",
  "has_qr_landing_signal",
  "has_download_link",
  "has_risky_download_link",
  "has_cross_origin_download_link",
  "hostname"
];

// Copy only the approved keys, so nothing unexpected can leave the browser.
function backendPayload(signals) {
  var out = {};
  for (var i = 0; i < BACKEND_FIELDS.length; i++) {
    var key = BACKEND_FIELDS[i];
    if (signals[key] !== undefined) out[key] = signals[key];
  }
  return out;
}

var BADGE = {
  danger: { text: "!", color: "#c0392b" },
  warning: { text: "!", color: "#e67e22" },
  info: { text: "i", color: "#2980b9" },
  unclear: { text: "?", color: "#e67e22" },
  "local-only": { text: "?", color: "#e67e22" },
  limited: { text: "~", color: "#7f8c8d" },
  safe: { text: "OK", color: "#27ae60" },
  paused: { text: "", color: "#7f8c8d" }
};

// =========================== Browser storage and badge ======================

// Read the saved monitoring switch, backend URL, and paused hosts over the defaults.
function getSettings() {
  // Wrap Chrome's callback in a promise so handleScan can await the merged settings.
  return new Promise(function (resolve) {
    chrome.storage.local.get("wam_settings", function (data) {
      resolve(Object.assign({}, DEFAULT_SETTINGS, data.wam_settings || {}));
    });
  });
}

// Use the UTC calendar date as the key for the per-install request counter.
function today() {
  return new Date().toISOString().slice(0, 10);
}

// Per-install daily budget. Returns true if a call is allowed (and counts it).
// With DEFAULT_BUDGET_LIMIT <= 0 there is no cap, so it always allows.
function spendBudget() {
  if (DEFAULT_BUDGET_LIMIT <= 0) return Promise.resolve(true);
  // Serialize storage updates so simultaneous tabs cannot spend the same slot.
  var next = budgetQueue.then(updateBudget);
  budgetQueue = next.catch(function () {});
  return next;
}

// Reset the saved count on a new day and write one reservation if a slot is available.
function updateBudget() {
  return new Promise(function (resolve) {
    chrome.storage.local.get("wam_budget", function (data) {
      var budget = data.wam_budget;
      if (!budget || budget.day !== today()) {
        budget = { day: today(), count: 0 };
      }
      if (budget.count >= DEFAULT_BUDGET_LIMIT) {
        resolve(false);
        return;
      }
      budget.count += 1;
      chrome.storage.local.set({ wam_budget: budget }, function () { resolve(true); });
    });
  });
}

// Put the current severity's text and color on the toolbar icon for this tab.
function setBadge(tabId, level) {
  var style = BADGE[level] || BADGE.safe;
  try {
    chrome.action.setBadgeText({ tabId: tabId, text: style.text });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: style.color });
  } catch (e) { /* tab may be gone */ }
}

// Save the popup's result by tab ID, using session storage when available.
function storeVerdict(tabId, verdict) {
  var store = chrome.storage.session || chrome.storage.local;
  var record = {};
  record["wam_tab_" + tabId] = verdict;
  store.set(record);
}

// ============================= Optional backend call =========================

// POST the approved signals to /analyze and clear the abort timer after success or failure.
function askBackend(backendUrl, payload, controller) {
  var timer = setTimeout(function () { controller.abort(); }, BACKEND_TIMEOUT_MS);
  return fetch(backendUrl.replace(/\/+$/, "") + "/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: controller.signal
  }).then(function (response) {
    // Only read the response body as a verdict when the backend returned success.
    if (!response.ok) throw new Error("backend status " + response.status);
    return response.json();
  }).finally(function () { clearTimeout(timer); });
}

// ============================= Main scan workflow ===========================

// Apply pause settings and local rules, then publish the current tab's verdict.
async function handleScan(signals, tabId, controller) {
  var settings = await getSettings();
  if (controller.signal.aborted) return;
  var hostname = signals.hostname || "";

  if (!settings.enabled || settings.pausedHosts.indexOf(hostname) !== -1) {
    // Note: hostname is intentionally NOT stored on the verdict -- it is
    // transient browsing metadata, used here only for the pause check.
    var paused = { level: "paused", source: "paused",
      findings: [], note: "WAM is paused on this site.", ts: Date.now() };
    storeVerdict(tabId, paused);
    setBadge(tabId, "paused");
    return;
  }

  // Step 1: Turn the content script's signals into the browser's local verdict.
  var summary = WamLocal.buildSafeSummary(signals);
  var local = WamLocal.analyzeLocal(summary);

  // hostname is deliberately omitted: it is transient and never persisted.
  var verdict = {
    level: local.level,
    source: "local",
    findings: local.findings,
    explanation: null,
    note: null,
    ts: Date.now()
  };

  // Optional AI help for unclear, non-protected login pages.
  if (local.needsAi && !summary.protected_mode && settings.backendUrl) {
    // Step 2: Show the local verdict before waiting for optional backend help.
    storeVerdict(tabId, verdict);
    setBadge(tabId, verdict.level);
    var allowed = await spendBudget();
    if (controller.signal.aborted) return;
    if (!allowed) {
      verdict.source = "local-only";
      verdict.note = "AI check unavailable—daily limit reached (local checks only).";
    } else {
      try {
        // Send the raw, allow-listed signals; the backend builds its own
        // safe summary (and runs extra look-alike-hostname checks).
        var server = await askBackend(settings.backendUrl, backendPayload(signals), controller);
        // Step 3: Merge the backend's verdict, findings, source label, and optional explanation.
        verdict.level = server.level || verdict.level;
        verdict.source = server.source || "local-only";
        verdict.findings = server.findings && server.findings.length ? server.findings : verdict.findings;
        verdict.explanation = server.explanation || null;
        verdict.note = server.note || null;
      } catch (e) {
        verdict.source = "local-only";
        verdict.note = "AI check unavailable—local checks only.";
      }
    }
  }

  // A slow reply must not overwrite a newer scan for this tab. A timed-out
  // request still publishes its local fallback if this is the latest scan.
  if (pendingScans.get(tabId) !== controller) return;
  storeVerdict(tabId, verdict);
  setBadge(tabId, verdict.level);
}

// ========================= Messages from the content script =================

// Start a scan for the sender's tab and cancel any older request for that tab.
chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (message && message.type === "scan" && sender.tab) {
    var tabId = sender.tab.id;
    var previous = pendingScans.get(tabId);
    if (previous) previous.abort();
    var controller = new AbortController();
    pendingScans.set(tabId, controller);
    // Release this scan's entry only if a later scan has not already replaced it.
    handleScan(message.signals, tabId, controller).finally(function () {
      if (pendingScans.get(tabId) === controller) pendingScans.delete(tabId);
    });
  }
  return false;
});
