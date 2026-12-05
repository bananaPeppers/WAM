// ============================================================================
// Written by: Bhaskar Koirala
// Date: Fri Dec 04 2026
// Description: Assignment 5 component tests for the browser-side local engine
//              (wam-local.js: privacy summary builder + offline threat rules).
//              Run with:  node --test extension/tests
// ============================================================================

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// Load wam-local.js exactly as the service worker does (it attaches
// `self.WamLocal`), inside an isolated VM context.
function loadWamLocal() {
  const source = fs.readFileSync(path.join(__dirname, "..", "wam-local.js"), "utf8");
  const sandbox = { self: {} };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);
  return sandbox.self.WamLocal;
}

const W = loadWamLocal();
const scan = (raw) => W.analyzeLocal(W.buildSafeSummary(raw));
const codes = (res) => Array.from(res.findings, (f) => f.code).sort();

test("CT-BX-01 normal: HTTP password page -> danger, decided locally", () => {
  const res = scan({ event_type: "login_form", is_https: false,
    has_password_field: true, hostname: "shop.example", link_count: "12" });
  assert.equal(res.level, "danger");
  assert.deepEqual(codes(res), ["insecure_password_field"]);
  assert.equal(res.needsAi, false);
  const clean = scan({ event_type: "login_form", is_https: true, has_password_field: true });
  assert.equal(clean.level, "unclear");
  assert.equal(clean.needsAi, true);
});

test("CT-BX-02 edge: exact webmail host vs look-alike, severity aggregation", () => {
  const gmail = scan({ event_type: "login_form", is_https: false,
    has_password_field: true, hostname: "MAIL.GOOGLE.COM" });
  assert.equal(gmail.level, "limited");
  assert.equal(gmail.needsAi, false);
  const fake = W.buildSafeSummary({ hostname: "mail.google.com.evil.example" });
  assert.equal(fake.protected_mode, false);
  const many = scan({ event_type: "page_load", is_https: false,
    form_posts_cross_origin: true, has_risky_download_link: true,
    has_qr_landing_signal: true });
  assert.equal(many.level, "warning");
  assert.deepEqual(codes(many),
    ["cross_origin_form", "insecure_page", "qr_landing", "risky_download_link"]);
});

test("CT-BX-03 error: missing/garbage input fails safe, never leaks hostname", () => {
  const empty = W.buildSafeSummary(undefined);
  assert.equal(empty.event_type, "other");
  assert.equal(empty.link_count, 0);
  assert.equal(scan(undefined).level, "warning"); // unknown => treated as not HTTPS
  const odd = W.buildSafeSummary({ link_count: "lots", password: "hunter2",
    hostname: "secret.example", page_text: "hello" });
  assert.equal(odd.link_count, 0);
  const text = JSON.stringify(odd);
  for (const leak of ["hunter2", "secret.example", "hello", "page_text"]) {
    assert.ok(!text.includes(leak), leak + " leaked into the summary");
  }
});
