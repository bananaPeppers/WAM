// ============================================================================
// Written by: Bhaskar Koirala
// Date: Wed Dec 02 2026
// Description: Renders the active tab's verdict and handles the monitoring settings.
// ============================================================================

/*
 * Popup: shows the current page's security overview and warning details,
 * and lets the user change settings or pause WAM on this site.
 */
// Keep popup state and event handlers private to this script.
(function () {
  "use strict";

  // ====================== Default settings and UI labels ======================
  var DEFAULT_SETTINGS = {
    enabled: true,
    backendUrl: "http://192.168.50.20:8080/wam",
    pausedHosts: []
  };

  var LEVEL_LABEL = {
    safe: "Looks safe",
    info: "Heads up",
    warning: "Warning",
    danger: "Danger",
    unclear: "Needs a closer look",
    "local-only": "Checked locally only",
    limited: "Limited check",
    paused: "Paused on this site"
  };

  // Plain-language source labels. These make clear whether genuine AI analysis
  // ran, so the UI never implies AI help when only local/backend rules applied.
  var SOURCE_LABEL = {
    local: "Checked by local rules",
    "local-protected": "Protected mode (local checks only)",
    "local-only": "Local checks only — AI analysis unavailable",
    ai: "AI-assisted analysis",
    "ai-cached": "AI-assisted analysis (cached)",
    paused: "Paused on this site"
  };

  // The only sources that represent a real Gemini/AI response.
  function usedAi(verdict) {
    return !!verdict && (verdict.source === "ai" || verdict.source === "ai-cached");
  }

  var els = {
    site: document.getElementById("site"),
    card: document.getElementById("statusCard"),
    pill: document.getElementById("statusPill"),
    source: document.getElementById("statusSource"),
    findings: document.getElementById("findings"),
    explanation: document.getElementById("explanation"),
    note: document.getElementById("note"),
    enabled: document.getElementById("enabled"),
    backendUrl: document.getElementById("backendUrl"),
    pauseBtn: document.getElementById("pauseBtn"),
    saveBtn: document.getElementById("saveBtn"),
    rescanBtn: document.getElementById("rescanBtn")
  };

  var activeTab = null;

  // =========================== Read browser storage ==========================

  // Read saved settings, filling in missing fields from the defaults.
  function getSettings() {
    return new Promise(function (resolve) {
      chrome.storage.local.get("wam_settings", function (data) {
        resolve(Object.assign({}, DEFAULT_SETTINGS, data.wam_settings || {}));
      });
    });
  }

  // Load the background worker's latest result for this tab, if one exists.
  function getVerdict(tabId) {
    return new Promise(function (resolve) {
      var store = chrome.storage.session || chrome.storage.local;
      store.get("wam_tab_" + tabId, function (data) {
        resolve(data["wam_tab_" + tabId] || null);
      });
    });
  }

  // ============================ Render the popup =============================

  // Draw the status, findings, and AI note. Refresh the controls when settings are supplied.
  function render(verdict, settings) {
    var host = (activeTab && activeTab.url) ? new URL(activeTab.url).hostname : "";
    els.site.textContent = host;

    var level = verdict ? verdict.level : "safe";
    els.card.className = "status status-" + level;
    els.pill.textContent = verdict ? (LEVEL_LABEL[level] || level) : "No scan yet";
    els.source.textContent = verdict ? (SOURCE_LABEL[verdict.source] || verdict.source) : "";

    els.findings.innerHTML = "";
    var findings = (verdict && verdict.findings) || [];
    if (!findings.length) {
      var li = document.createElement("li");
      li.className = "muted";
      li.textContent = verdict ? "No specific warnings." : "Open a page and WAM will check it.";
      els.findings.appendChild(li);
    } else {
      // Render each finding and its optional advice as text in a list item.
      findings.forEach(function (f) {
        var li = document.createElement("li");
        li.className = f.level || "info";
        li.textContent = f.message;
        if (f.advice) {
          var span = document.createElement("span");
          span.className = "advice";
          span.textContent = f.advice;
          li.appendChild(span);
        }
        els.findings.appendChild(li);
      });
    }

    // Only show the AI explanation when a real AI result is present, and label
    // it as such -- never present local/backend output as AI analysis.
    var aiExplained = usedAi(verdict) && verdict.explanation;
    toggle(els.explanation, aiExplained, aiExplained ? ("AI note: " + verdict.explanation) : "");
    toggle(els.note, verdict && verdict.note, verdict && verdict.note);

    if (!settings) return;
    els.enabled.checked = settings.enabled;
    els.backendUrl.value = settings.backendUrl;
    var paused = settings.pausedHosts.indexOf(host) !== -1;
    els.pauseBtn.textContent = paused ? "Resume WAM on this site" : "Pause WAM on this site";
  }

  // Set and reveal an optional text field, or hide it when there is nothing to show.
  function toggle(el, show, text) {
    if (show) {
      el.textContent = text;
      el.classList.remove("hidden");
    } else {
      el.classList.add("hidden");
    }
  }

  // ========================= Settings and user actions =======================

  // Persist settings so both the popup and background worker read the same values.
  function saveSettings(settings) {
    return new Promise(function (resolve) {
      chrome.storage.local.set({ wam_settings: settings }, resolve);
    });
  }

  // Load the latest settings and verdict together, then redraw the popup.
  async function refresh() {
    var settings = await getSettings();
    var verdict = activeTab ? await getVerdict(activeTab.id) : null;
    render(verdict, settings);
  }

  // Get the active tab's hostname for the site-specific pause button.
  function currentHost() {
    try { return new URL(activeTab.url).hostname; } catch (e) { return ""; }
  }

  // --- Wire up controls ---
  // Save the monitoring switch and backend URL, then briefly confirm in the button.
  els.saveBtn.addEventListener("click", async function () {
    var settings = await getSettings();
    settings.enabled = els.enabled.checked;
    settings.backendUrl = els.backendUrl.value.trim() || DEFAULT_SETTINGS.backendUrl;
    await saveSettings(settings);
    els.saveBtn.textContent = "Saved";
    setTimeout(function () { els.saveBtn.textContent = "Save"; }, 1200);
  });

  // Toggle this hostname in the pause list and request a new verdict.
  els.pauseBtn.addEventListener("click", async function () {
    var settings = await getSettings();
    var host = currentHost();
    var idx = settings.pausedHosts.indexOf(host);
    if (idx === -1) { settings.pausedHosts.push(host); }
    else { settings.pausedHosts.splice(idx, 1); }
    await saveSettings(settings);
    rescan();
  });

  els.rescanBtn.addEventListener("click", rescan);

  // Ask the content script to scan again and schedule a popup refresh.
  function rescan() {
    if (!activeTab) return;
    try {
      chrome.tabs.sendMessage(activeTab.id, { type: "rescan" }, function () {
        void chrome.runtime.lastError; // ignore if no content script
        setTimeout(refresh, 400);
      });
    } catch (e) { setTimeout(refresh, 400); }
  }

  // --- Init ---
  // Apply incoming verdict updates without overwriting unsaved settings in the popup.
  chrome.storage.onChanged.addListener(function (changes, area) {
    var verdictArea = chrome.storage.session ? "session" : "local";
    if (!activeTab || area !== verdictArea) return;
    var change = changes["wam_tab_" + activeTab.id];
    if (change) render(change.newValue);
  });

  // Capture the active tab and populate the popup when it first opens.
  chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
    activeTab = tabs[0] || null;
    refresh();
  });
})();
