# ============================================================================
# Written by: Samip Kafle
# Date: Fri Dec 04 2026
# Description: Builds the Assignment 5 final report (HTML -> PDF) from the
#              real test evidence in docs/report/evidence/.
#   Run:  python docs/report/build_report.py      (needs: pip install playwright)
# ============================================================================

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
from html import escape

import diagrams as D

HERE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(HERE, "evidence")
OUT_HTML = os.path.join(HERE, "report.html")
OUT_PDF = os.path.join(os.path.dirname(HERE), "WAM_Final_Project_Report.pdf")

REPO = "https://github.com/bananaPeppers/WAM"
BRANCH = "main"
TESTED_REVISION = "ff535ea"  # commit containing the final code + tests that were run
REPORT_DATE = "December 4, 2026"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def img(name, cls="shot", alt=""):
    path = os.path.join(EV, name)
    mime = "image/png" if name.endswith(".png") else "image/jpeg"
    with open(path, "rb") as f:
        data = base64.b64encode(f.read()).decode()
    return f'<img class="{cls}" alt="{escape(alt)}" src="data:{mime};base64,{data}"/>'


FIG = [0]
TAB = [0]


def fig(content, caption, cls="fig"):
    FIG[0] += 1
    return (f'<figure class="{cls}">{content}<figcaption><b>Figure {FIG[0]}.</b> '
            f'{caption}</figcaption></figure>')


def pair(base, caption, popup=True):
    left = img(base + "-page.jpg", "page")
    right = img(base + "-popup.png", "popup") if popup else ""
    return fig(f'<div class="pair">{left}{right}</div>', caption)


def table(head, rows, cls="", widths=None, caption=None):
    TAB[0] += 1
    cap = f'<caption><b>Table {TAB[0]}.</b> {caption}</caption>' if caption else ""
    cols = "".join(f'<col style="width:{w}"/>' for w in widths) if widths else ""
    h = "".join(f"<th>{c}</th>" for c in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table class="{cls}">{cap}<colgroup>{cols}</colgroup><thead><tr>{h}</tr></thead><tbody>{body}</tbody></table>'


def status(s):
    s = s.upper()
    css = {"PASS": "pass", "FAIL": "fail", "IMPLEMENTED": "pass", "PARTIAL": "part",
           "NOT IMPLEMENTED": "fail", "CHANGED": "part", "DONE": "pass", "DESCOPED": "fail"}
    return f'<span class="st {css.get(s, "part")}">{s}</span>'


def term(text_, title):
    return f'<div class="term"><div class="tbar">{escape(title)}</div><pre>{escape(text_)}</pre></div>'


def code(s):
    return f"<code>{escape(s)}</code>"


def read(name):
    with open(os.path.join(EV, name), encoding="utf-8", errors="replace") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

COMP_OUT = read("component-tests.txt")
FULL_OUT = read("full-backend-suite.txt")
EXT_OUT = read("extension-tests.txt")
SYS_OUT = read("system-tests.txt")
SYS = json.loads(read("system-results.json"))
SYSR = {r["id"]: r for r in SYS["results"]}

CT_BLOCK = re.compile(r"^(test_CT_\w+) \(.*?\)\n(.*?)(?=^test_CT_|^-{20,}|\Z)", re.S | re.M)


def ct_blocks(output):
    """Yield (test name, PASS/FAIL) from verbose unittest output."""
    for m in CT_BLOCK.finditer(output):
        block = m.group(2)
        ok = re.search(r"(\.\.\. ok$|^ok$)", block, re.M) and not re.search(r"\b(FAIL|ERROR)\b", block)
        yield m.group(1), "PASS" if ok else "FAIL"


ct_status = {}
for name, st in ct_blocks(COMP_OUT):
    parts = name.split("_")
    ct_status[parts[2] + "-" + parts[3]] = st
for line in EXT_OUT.splitlines():
    m = re.search(r"(✔|✖) (CT-BX-\d+)", line)
    if m:
        ct_status[m.group(2)[3:]] = "PASS" if m.group(1) == "✔" else "FAIL"
comp_ran = re.search(r"Ran (\d+) tests", COMP_OUT).group(1)
full_ran = re.search(r"Ran (\d+) tests", FULL_OUT).group(1)
full_ok = "OK" if re.search(r"^OK", FULL_OUT, re.M) else "FAILED"
ext_pass = re.search(r"ℹ pass (\d+)", EXT_OUT).group(1)
CT_PASS = sum(v == "PASS" for v in ct_status.values())
CT_TOTAL = len(ct_status)


def ct_condensed(output):
    lines = [f"{n} ... {'ok' if st == 'PASS' else 'FAIL'}" for n, st in ct_blocks(output)]
    tail = [l for l in output.splitlines() if l.startswith("Ran ") or l.strip() in ("OK", "FAILED")]
    return "\n".join(lines + ["-" * 60] + tail)


# ---------------------------------------------------------------------------
# Component test definitions (IDs match backend/tests/test_components.py and
# extension/tests/wam-local.test.js)
# ---------------------------------------------------------------------------

COMPONENTS = [
    ("C1", "Privacy Guard", "backend/privacy_guard.py + backend/url_utils.py",
     "PrivacyGuard.build_safe_summary, the 10-key input allow-list, hostname canonicaliser, exact protected-host match, look-alike and nesting detectors, SafeFeatureSummary.to_ai_payload",
     [
        ("PG-01", "Normal", "Raw signals for a clean HTTPS login on <i>accounts.example.com</i> are passed to build_safe_summary().",
         "Summary: event_type=login_form, is_https and has_password_field true, host_category=normal, protected_mode=false, no look-alike flag. The hostname is used, then absent from the AI payload.",
         "All fields as expected. The AI payload holds the 13 approved keys; neither the key <i>hostname</i> nor the value appears."),
        ("PG-02", "Edge", "Three hostnames: <i>MAIL。GOOGLE.COM.</i> (ideographic dot, upper case, trailing dot); <i>mail.google.com.evil.example</i>; <i>gοogle.com</i> with a Greek omicron.",
         "First is canonicalised to mail.google.com and enters protected mode. Second is NOT protected and sets hostname_nesting_suspicious. Third sets hostname_looks_suspicious.",
         "protected_mode=true / category protected_email; nested look-alike not protected, nesting flag true; homoglyph flag true."),
        ("PG-03", "Error", "Signals with extra keys password=\"hunter2\", page_text=\"Dear Bob\", weird=\"x\"; then a list instead of a dict.",
         "No personal or unknown key or value reaches the summary; non-dict input raises ValueError (no summary is produced).",
         "Keys and values absent from the payload; ValueError raised for the list."),
     ]),
    ("C2", "Threat Analyzer", "backend/threat_rules.py (fed by the real PrivacyGuard)",
     "Summary from PrivacyGuard → 9 local rules → finding list → highest-severity aggregation → AI-eligibility decision",
     [
        ("TA-01", "Normal", "page_load over HTTP with no password field.",
         "Level warning with exactly one finding insecure_page; needs_ai=false.",
         "warning, [insecure_page], needs_ai=false."),
        ("TA-02", "Edge", "HTTP login that also posts cross-origin, links a risky download and has a QR marker; then a QR-only page_load.",
         "Overall level danger with all four reasons kept; QR-only page is info.",
         "danger with {insecure_password_field, cross_origin_login_form, risky_download_link, qr_landing_login}; QR-only → info."),
        ("TA-03", "Error / guard", "Exact protected host <i>outlook.office.com</i> combined with contradictory risky flags (HTTP, cross-origin form, risky download).",
         "Analyzer refuses deeper inspection: level limited, only protected_mode_active, needs_ai=false.",
         "limited, [protected_mode_active], needs_ai=false."),
     ]),
    ("C3", "Analysis Service", "backend/analysis_service.py + ai_budget.py",
     "PrivacyGuard + ThreatAnalyzer + AIBudgetManager (quota with injectable clock, result cache) + AI client (stand-in at the network boundary)",
     [
        ("AS-01", "Normal", "Clean HTTPS login on <i>private-intranet.example</i> with an enabled AI client.",
         "Level stays unclear, source ai, explanation present; exactly one AI call; the hostname is not in the AI payload.",
         "unclear / ai with explanation; 1 call; hostname absent from payload."),
        ("AS-02", "Edge", "Daily limit = 1, clock fixed at 2026-12-04: same case twice, then a different case (link_count 99); then the clock moves to 2026-12-05.",
         "Sources: ai, ai-cached, local-only (note mentions the limit); only one AI call; next day the new case gets ai again.",
         "ai → ai-cached → local-only (\"daily limit reached\"); 1 call; after day change → ai."),
        ("AS-03", "Error", "AI client raises AIUnavailableError (simulated outage); request repeated.",
         "unclear kept (never downgraded to safe), source local-only, no explanation; failures are not cached, so the second request retries.",
         "unclear / local-only, explanation None; 2 calls recorded."),
     ]),
    ("C4", "Gemini AI adapter", "backend/ai_client.py",
     "GeminiClient + google-genai SDK configuration (timeout, retry policy, system instruction, model) + response normalisation + error translation; only the SDK network layer is replaced",
     [
        ("AI-01", "Normal", "explain() with a real SafeFeatureSummary payload; SDK returns padded advice text.",
         "Trimmed text returned. Request uses the configured model, 20 000 ms timeout, 1 attempt, JSON of the safe payload, and an instruction forbidding threat levels.",
         "All assertions held (model gemini-test, timeout 20000, attempts 1, contents == payload)."),
        ("AI-02", "Edge", "SDK returns an empty/whitespace reply.",
         "Treated as unavailable (AIUnavailableError) so nothing blank is shown as AI output.",
         "AIUnavailableError raised."),
        ("AI-03", "Error", "SDK raises APIError 429 whose message contains a fake key; transport RuntimeError; client with no key.",
         "Each becomes AIUnavailableError; upstream message/secret is not propagated; only a status code is logged.",
         "3 × AIUnavailableError; secret text absent; log: \"Gemini API request failed (HTTP 429).\""),
     ]),
    ("C5", "Flask API Gateway", "backend/app.py",
     "HTTP routing + JSON parsing + personal-field and allow-list validation + AnalysisService + repository counters",
     [
        ("GW-01", "Normal", "POST /analyze with the exact payload shape the extension sends (clean login).",
         "HTTP 200, level unclear, source ai; GET /stats shows {\"ai\": 1}.",
         "200, unclear/ai; stats {\"ai\": 1}."),
        ("GW-02", "Edge", "Same payload plus server-derived protected_mode=true and unknown extra_flag=1 (the class of payload behind the A4 HTTP 400).",
         "HTTP 400 listing [extra_flag, protected_mode]; nothing counted; AI not called.",
         "400, fields [extra_flag, protected_mode]; counters {}; 0 AI calls."),
        ("GW-03", "Error", "Four bad requests: text/plain body, JSON array, missing event_type, and an email field.",
         "All HTTP 400; the e-mail value is never echoed; counters stay empty.",
         "400, 400, 400, 400; value not in response; counters {}."),
     ]),
    ("C6", "Shared-data repository", "backend/repository.py",
     "build_repository selection + InMemoryThreatRepository + MariaDBThreatRepository (with fallback) + /rules and /stats routes reading it",
     [
        ("RP-01", "Normal", "No database configured; POST one HTTP-login request; GET /rules and /stats.",
         "In-memory store selected; /rules returns the 4 shared rules; /stats is {\"local\": 1}.",
         "InMemory store; 4 rules; {\"local\": 1}."),
        ("RP-02", "Edge", "Increment local, local, ai, local-protected; clear the list returned by get_rules().",
         "Counts kept per source; the stored rules are unaffected by changes to a returned copy.",
         "{local: 2, ai: 1, local-protected: 1}; still 4 rules."),
        ("RP-03", "Error", "MariaDB configured at 127.0.0.1:1 (nothing listening) with PyMySQL installed.",
         "Start-up does not crash: falls back to memory, /health returns ok.",
         "Connection refused (MySQL error 2003) logged; in-memory fallback; /health ok."),
     ]),
    ("C7", "Browser local engine", "extension/wam-local.js (Node test runner)",
     "buildSafeSummary (allow-list, exact webmail match, type coercion) + analyzeLocal (7 rules) + overallLevel aggregation + needsAi decision",
     [
        ("BX-01", "Normal", "HTTP login with link_count \"12\" (string); then a clean HTTPS login.",
         "danger [insecure_password_field], needsAi false; clean login → unclear, needsAi true.",
         "As expected for both inputs."),
        ("BX-02", "Edge", "MAIL.GOOGLE.COM with risky flags; mail.google.com.evil.example; HTTP page with cross-origin form + risky download + QR marker.",
         "Exact webmail → limited, no AI; look-alike not protected; multi-signal page → warning with four findings.",
         "limited; protected_mode=false; warning with 4 codes."),
        ("BX-03", "Error", "undefined input; odd input with link_count \"lots\", password, hostname and page_text.",
         "Fails safe: event_type other, link_count 0, treated as not HTTPS (warning); no personal value or hostname in the summary.",
         "As expected; no leaked values."),
     ]),
]

# ---------------------------------------------------------------------------
# System scenario descriptions (expected results in plain language)
# ---------------------------------------------------------------------------

SYS_EXPECT = {
    "SYS-01": "Level safe, source local, green OK badge, no backend request.",
    "SYS-02": "Danger with insecure_password_field, red ! badge, decided locally (0 backend requests).",
    "SYS-03": "Danger with cross_origin_login_form, 0 backend requests.",
    "SYS-04a": "Warning with insecure_page.",
    "SYS-04b": "Warning with cross_origin_form.",
    "SYS-05": "Warning with risky_download_link.",
    "SYS-06a": "Info (blue i badge) with qr_landing.",
    "SYS-06b": "Warning with qr_landing_login.",
    "SYS-07": "Local verdict unclear; backend returns source ai with advice; re-scan returns ai-cached. Every /analyze body uses only allow-listed keys and contains none of the canaries typed into the form.",
    "SYS-08": "Local rules say unclear; backend hostname rules escalate to danger with suspicious_hostname_nesting (1 request).",
    "SYS-09": "Limited check with protected_mode_active, grey ~ badge, and 0 /analyze requests even though the fixture page holds a password field, a risky link and canary text.",
    "SYS-10": "After Pause: level paused with no findings; after Resume: the warning returns.",
    "SYS-11": "Each malformed or personal request gets HTTP 400; values are never echoed; /health still 200.",
    "SYS-12": "Level stays unclear (never safe); source local-only; note says AI analysis unavailable.",
    "SYS-13": "Extension shows the local unclear verdict marked local-only with “AI check unavailable—local checks only.”",
    "SYS-13b": "Danger with insecure_password_field while the backend is still down.",
}

SYS_FEATURES = {
    "SYS-01": "Page scanning, local rules, badge",
    "SYS-02": "Password-field detection, HTTPS check",
    "SYS-03": "Cross-origin form analysis",
    "SYS-04a": "HTTPS check", "SYS-04b": "Cross-origin form analysis",
    "SYS-05": "Link / download analysis",
    "SYS-06a": "QR landing hint", "SYS-06b": "QR landing hint on login",
    "SYS-07": "Backend path, AI advice, cache, privacy allow-list",
    "SYS-08": "Look-alike / nested hostname detection",
    "SYS-09": "Protected webmail mode",
    "SYS-10": "Popup settings: pause / resume",
    "SYS-11": "Gateway validation (invalid input)",
    "SYS-12": "AI failure fallback",
    "SYS-13": "Backend failure fallback", "SYS-13b": "Offline local protection",
}


def sys_actual(r):
    a = r["actual"]
    if r["id"] == "SYS-10":
        badge = f"\"{a['badge_paused']}\"" if a["badge_paused"] else "cleared"
        return (f"after pause: <b>{a['after_pause']}</b> (badge {badge}); "
                f"after resume: <b>{a['after_resume']}</b>")
    if r["id"] == "SYS-11":
        parts = [f"{escape(k)} → <b>{v['status']}</b>" for k, v in a.items() if isinstance(v, dict)]
        return "; ".join(parts) + f"; /health → <b>{a['health']}</b>"
    s = (f"level <b>{escape(str(a['level']))}</b>, source <b>{escape(str(a['source']))}</b>, "
         f"findings [{escape(', '.join(a['codes']))}], badge \"{escape(str(a['badge']))}\", "
         f"backend requests {a['backend_requests']}")
    if a.get("first_scan"):
        f = a["first_scan"]
        s = (f"first scan: <b>{f['level']}</b> / <b>{f['source']}</b> with AI note; re-scan: " + s)
    if a.get("extra"):
        e = a["extra"]
        s += (f". Payload check: {e['requests_checked']} bodies, disallowed keys "
              f"{e['disallowed_keys'] or 'none'}, canaries found {e['canaries_found'] or 'none'}")
    if a.get("note"):
        s += f'. Note: “{escape(a["note"])}”'
    return s


def sys_steps(r):
    return "<ol>" + "".join(f"<li>{escape(s)}</li>" for s in r["steps"]) + "</ol>"


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------

def cover():
    return f"""
<section class="cover">
  <div class="brand">WAM AGENT</div>
  <h1 class="title">Final Project Report and Code Release</h1>
  <div class="subtitle">Assignment 5 · Web Activity Monitoring System</div>
  <table class="kv">
    <tr><td>Institution</td><td>Youngstown State University</td></tr>
    <tr><td>Course</td><td>CSCI 5801 – Software Engineering, Fall 2026</td></tr>
    <tr><td>Team</td><td>Samip Kafle (skafle02@student.ysu.edu)<br/>Bhaskar Babu Koirala (bkoirala02@student.ysu.edu)</td></tr>
    <tr><td>Submitted</td><td>{REPORT_DATE}</td></tr>
    <tr><td>Repository</td><td><a href="{REPO}">{REPO}</a></td></tr>
    <tr><td>Final code branch</td><td><b>{BRANCH}</b></td></tr>
    <tr><td>Tested revision</td><td>{TESTED_REVISION} (final code and tests; this PDF was added in a later commit on the same branch)</td></tr>
  </table>
  <div class="tagline">Privacy-first · Warning-only · Local checks first, optional AI second</div>
  <div class="resultbar">Component tests: {CT_PASS}/{CT_TOTAL} pass · System scenarios: {SYS['passed']}/{SYS['total']} pass · Full automated suite: {int(full_ran) + int(ext_pass)} tests pass</div>
</section>"""


def toc():
    items = ["Executive summary", "Project overview", "Requirements and final status",
             "Project plan and what actually happened", "System design", "UML design",
             "Implementation", "Testing approach and environment", "Component testing",
             "System testing", "Defects found and fixed", "Incomplete features and known limitations",
             "Conclusion", "References", "Appendix A – Installation and run commands",
             "Appendix B – Test output"]
    return '<section class="toc"><h2>Contents</h2><ol>' + "".join(f"<li>{i}</li>" for i in items) + "</ol></section>"


def executive():
    return f"""
<h2>Executive summary</h2>
<p>WAM Agent is a browser extension for Chrome and Edge with a small Flask backend. It warns everyday users about
risky pages in plain language. It checks the <i>structure</i> of each page: whether the connection is HTTPS, whether there is a
password field, where forms submit, what kind of files links download, and whether the visit came from a QR code. It never reads what the
user types. It shows a verdict on the toolbar badge and in a popup, and it never blocks anything. When a sign-in page passes
every local rule, the extension can ask the team's backend for a second opinion: server-side hostname checks for look-alike and nested
domains, and an optional short explanation from Google Gemini that only ever receives non-personal flags.</p>
<p>This report describes the system as built at revision <b>{TESTED_REVISION}</b> on branch <b>{BRANCH}</b>. Requirements,
design and UML from Assignments 1–3 have been updated to match the code. All counts below come from runs on {REPORT_DATE}.</p>
<ul>
<li><b>Component testing:</b> 7 components × 3 cases (normal, edge, error) = <b>{CT_TOTAL} tests, {CT_PASS} passing</b>. Each case exercises
the real parts inside the component together.</li>
<li><b>System testing:</b> <b>{SYS['passed']} of {SYS['total']}</b> end-to-end scenarios pass. They load the real extension into
Chromium, browse the WAM Test Lab pages and talk to the real Flask backend. They include three failure or invalid-input scenarios (AI outage,
backend offline, malformed and personal input).</li>
<li><b>Regression suite:</b> {full_ran} backend tests ({full_ok}) and {ext_pass} extension tests, all passing.</li>
<li><b>Assignment 4 follow-up:</b> the open HTTP 400 integration defect was traced to a contract mismatch and fixed. The browser checks
that were only partly verified in Assignment 4 (payload privacy, zero requests on webmail, cross-origin and HTTP login pages) are now
verified automatically.</li>
<li><b>Not delivered:</b> password generation and strength analysis (removed from scope for privacy), redirect and pop-up detection, and
QR image decoding. Section 11 lists these and the other limitations.</li>
</ul>"""


def overview():
    return """
<h2>1. Project overview</h2>
<h3>1.1 Team</h3>
""" + table(["Member", "Contact", "Main responsibilities (from source headers and commit history)"], [
        ["Samip Kafle", "skafle02@student.ysu.edu", "Flask gateway, Privacy Guard, threat rules, analysis pipeline and AI budget, repository/MariaDB, Docker/Nginx deployment, backend and system test suites, final report"],
        ["Bhaskar Babu Koirala", "bkoirala02@student.ysu.edu", "Browser extension (page scanner, background worker, local engine, popup), Gemini SDK integration, WAM Test Lab pages, manual browser testing (Assignment 4)"],
    ], widths=["20%", "25%", "55%"]) + """
<h3>1.2 Problem</h3>
<p>Many people cannot tell a phishing page from a real one. They do not notice that a sign-in form sends their password over
plain HTTP or to another website, that an address like <i>login.bank.com.evil.net</i> belongs to <i>evil.net</i>, or that a
QR code or a download link may lead somewhere unsafe. Browser warnings are often technical. WAM gives a short, plain-language warning
and one piece of advice at the moment it matters, without collecting anything private.</p>
<h3>1.3 Intended users and stakeholders</h3>
""" + table(["Stakeholder", "Interest in WAM"], [
        ["End users (primary)", "Everyday browser users, especially beginners and older adults. They need understandable warnings that do not get in the way and do not collect their data."],
        ["Development team", "Builds and maintains the extension, backend and tests; operates the homelab deployment."],
        ["Course instructor (reviewer)", "Evaluates requirements, design, implementation and testing against the CSCI 5801 rubric."],
        ["Google Gemini (external service)", "Optional AI provider; receives only non-personal flags, under a server-side key."],
    ], widths=["28%", "72%"]) + """
<h3>1.4 Type of system and development method</h3>
<p>WAM is an interactive, transaction-based application. Each page load is one small transaction (scan → analyze → warn),
and the user stays in control. The team used an agile, incremental method with short iterations. Each feature was built, tested and
then corrected in follow-up commits. Section 10 lists defects found and fixed this way.</p>"""


def requirements():
    R = lambda *a: list(a)
    fr = [
        R("FR-1", "Monitor visited pages for suspicious URLs", status("Partial"),
          "HTTPS check on every page. Look-alike hostnames (punycode/IDN, mixed scripts, digit swaps) and nested domains are detected on the server, which is only consulted for unclear HTTPS login pages. There is no reputation or block-list lookup."),
        R("FR-2", "Warn users about suspicious URLs and pages", status("Implemented"),
          "Toolbar badge (OK / i / ! / ? / ~) and popup with message plus advice for every finding."),
        R("FR-3", "Detect password fields and give security advice", status("Implemented"),
          "Presence of <code>input[type=password]</code> only; advice text per finding (e.g. HTTP password page → “Do not enter your password”)."),
        R("FR-4", "Generate strong passwords / review the entered password", status("Descoped"),
          "Removed in Assignment 3: reviewing a password requires reading it, which conflicts with NFR-2."),
        R("FR-5", "Detect links and QR codes and raise flags", status("Partial"),
          "Download links: executable/script types, data/blob/file targets, HTTPS→HTTP downgrades. QR: landing-page hint (empty referrer + QR marker in the URL). QR images are not decoded; general link reputation is not checked."),
        R("FR-6", "Warn about suspicious redirects and pop-ups", status("Not implemented"),
          "No redirect-chain or window.open monitoring was built. Cross-origin form submission is the closest implemented check."),
        R("FR-7", "Protected mode on webmail (added in A3)", status("Implemented"),
          "Exact hosts mail.google.com, outlook.live.com, outlook.office.com: content not scanned, no backend or AI request."),
        R("FR-8", "Optional AI explanation for unclear cases (added in A3)", status("Implemented"),
          "Gemini via backend for unclear logins; cache; configurable daily cap; local-only fallback."),
        R("FR-9", "Let users pause WAM per site and change settings (A3)", status("Implemented"),
          "Popup: monitoring on/off, pause/resume per site, backend URL, re-scan."),
    ]
    nfr = [
        R("NFR-1", "Run without interrupting normal browsing", status("Implemented"),
          "Warn-only; scans at document_idle; local verdict shown at once, backend reply merged later (SYS-01…07)."),
        R("NFR-2", "Never store user data or personal information", status("Implemented"),
          "No typed values, page text, full URLs or e-mail content are read. Personal fields are rejected with HTTP 400. Counters are stored by result source only. One limitation: for unclear login pages, the hostname is sent to the team's own backend, used for hostname checks and then discarded (Section 11)."),
        R("NFR-3", "Reliable monitoring", status("Implemented"),
          "Local rules work with backend or AI down (SYS-12, SYS-13); MariaDB outage falls back to memory (CT-RP-03)."),
        R("NFR-4", "Easy to maintain", status("Implemented"),
          "Layered modules with injectable dependencies; 60 automated backend/extension tests plus 16 system scenarios; Docker deployment."),
    ]
    ur = [
        R("UR-1", "Extension easy to find and install", status("Partial"),
          "Installed with “Load unpacked” in developer mode; not published to the Chrome Web Store."),
        R("UR-2", "Clean, simple interface", status("Implemented"),
          "Single 320 px popup: verdict card, findings, settings (Figures 6–11)."),
        R("UR-3", "Non-technical warnings for an average person", status("Implemented"),
          "Every finding has a one-sentence message and one action; AI output is labelled “AI note”."),
    ]
    w = ["9%", "27%", "14%", "50%"]
    return ("""
<h2>2. Requirements and final status</h2>
<p>The requirements below come from the project plan (Assignment 1). Items added during the design work (Assignment 3) are marked.
Each row gives the final status and where in this report it is verified.</p>
<h3>2.1 Functional requirements</h3>""" + table(["ID", "Requirement", "Status", "How it was realised"], fr, widths=w, caption="Functional requirements")
            + "<h3>2.2 Non-functional requirements</h3>" + table(["ID", "Requirement", "Status", "Evidence"], nfr, widths=w, caption="Non-functional requirements")
            + "<h3>2.3 Usability requirements</h3>" + table(["ID", "Requirement", "Status", "Evidence"], ur, widths=w, caption="Usability requirements"))


def plan():
    rows = [
        ["1", "Sep 28 – Oct 4", "Finalize requirements, research extension APIs, design architecture", status("Done"), "Assignments 1–3."],
        ["2", "Oct 5 – Oct 11", "Basic extension, permissions, background script, UI", status("Done"), "Manifest V3, service worker, popup."],
        ["3", "Oct 12 – Oct 18", "URL monitoring, phishing URL detection", status("Partial"), "HTTPS check; look-alike/nesting hostname rules (server)."],
        ["4", "Oct 19 – Oct 25", "Link detection and analysis", status("Partial"), "Download-link analysis; no general link reputation."],
        ["5", "Oct 26 – Nov 1", "Password fields, strength analysis, suggestions", status("Changed"), "Detection + advice; strength/generation descoped for privacy."],
        ["6", "Nov 2 – Nov 8", "QR code detection", status("Changed"), "QR landing hint instead of image decoding."],
        ["7", "Nov 9 – Nov 15", "Redirect and pop-up detection", status("Not implemented"), "Time went to privacy, AI integration and testing."],
        ["8", "Nov 16 – Nov 22", "Integrate features, improve UI and warnings", status("Done"), "Gemini, Docker/Nginx/MariaDB deployment, popup labels."],
        ["9", "Nov 23 – Nov 29", "System, compatibility, usability testing", status("Partial"), "A4 automated + partial manual tests; cross-browser not measured."],
        ["10", "Nov 30 – Dec 4", "Final testing, cleanup, documentation", status("Done"), "Component + end-to-end suites, this report."],
    ]
    return ("""
<h2>3. Project plan and what actually happened</h2>
<p>Table 6 compares the ten-week plan from Assignment 1 with the outcome. The plan was feature-per-week. In practice, two decisions
changed the second half of the project. After Assignment 3, the team made privacy the top constraint, which removed password review and
generation. Integration work also took longer than planned: the extension-to-backend contract, the Gemini SDK and the homelab deployment.
Most of the integration landed on December 2, which the commit history shows. The
repository history was consolidated into a fresh history on November 23, so the Assignment 4 revision (52bd660) and its
<code>tests/</code> folder are not in the final repository. The final automated suite lives in <code>backend/tests</code>,
<code>extension/tests</code> and <code>e2e/</code>.</p>"""
            + table(["Week", "Dates", "Planned task", "Outcome", "Notes"], rows,
                    widths=["7%", "15%", "35%", "15%", "28%"], caption="Planned timeline (Assignment 1) versus outcome"))


def design():
    changes = [
        ["Where privacy filtering happens", "Browser builds a flags-only object; server never sees the hostname.",
         "Browser runs its own local guard and rules (wam-local.js). For unclear logins it sends 10 allow-listed raw keys, including the hostname. The server derives look-alike/nesting flags, then drops the hostname before Gemini.",
         "Server-side hostname checks need the hostname; the A4 contract mismatch (HTTP 400) was fixed this way."],
        ["AI quota", "5 AI checks per install per day + shared server cap.",
         "Both caps configurable; default 0 = no limit. A positive value is enforced (thread-safe).",
         "Changed in commit 02003a9 for the demo; caps can be restored by configuration only."],
        ["AI role", "Optional explanation of unclear patterns.",
         "Same, and explicitly cannot change severity: an unclear login stays “unclear” whether AI succeeds, fails, or is over quota.",
         "Prevents an AI reply (or its absence) from making a page look safe."],
        ["Storage", "MariaDB for rules and anonymous counts.",
         "MariaDB in Docker, with automatic in-memory fallback if unreachable.",
         "Keeps the gateway available (CT-RP-03)."],
        ["Deployment", "Small Flask server.",
         "Gunicorn + Flask container behind Nginx at /wam/ on the team's homelab LAN, Docker Compose.",
         "Reproducible deployment; the API key stays in a server-side .env file."],
        ["Detections", "URLs, links, QR destinations, redirects, login forms.",
         "HTTPS, password field, cross-origin forms, risky downloads, QR landing hints, look-alike and nested hostnames. Redirects are not covered.",
         "See Section 11."],
    ]
    comps = [
        ["Page Scanner", "extension/content.js", "Reads only structure: password field present, form actions vs page origin, download-link types, QR markers, link count, hostname. Never reads input values."],
        ["Background Coordinator", "extension/background.js", "Applies pause/monitoring settings, runs the local engine, shows the result, optionally calls the backend for unclear logins, merges the reply, cancels stale scans."],
        ["Local engine", "extension/wam-local.js", "Browser copy of the privacy summary and 7 rules (no hostname rules); decides every page without a network call."],
        ["Popup + badge", "extension/popup.*", "Verdict card, findings with advice, source label (local / local-only / AI-assisted), settings."],
        ["Flask API Gateway", "backend/app.py", "POST /analyze, GET /rules, /stats, /health; rejects non-JSON, personal and unknown fields."],
        ["Privacy Guard", "backend/privacy_guard.py, url_utils.py", "Canonicalises the hostname, decides protected mode and look-alike/nesting flags, builds SafeFeatureSummary without the hostname."],
        ["Threat Analyzer", "backend/threat_rules.py", "9 local rules (7 shared with the browser + 2 hostname rules), severity aggregation, AI eligibility."],
        ["Analysis Service + AI budget", "backend/analysis_service.py, ai_budget.py", "Local-first pipeline; cache; daily cap; local-only fallback; never sends protected-mode pages to AI."],
        ["Gemini adapter", "backend/ai_client.py", "google-genai SDK, model gemini-3.5-flash-lite, 20 s timeout, 1 attempt, short system instruction; errors become AIUnavailableError."],
        ["Repository", "backend/repository.py", "Shared rules and anonymous daily counts in MariaDB, or in memory."],
    ]
    return ("""
<h2>4. System design</h2>
<h3>4.1 Architecture</h3>
<p>Figure 1 shows the final architecture. The design keeps the Assignment 3 principle that <i>every page is first judged
locally in the browser</i>. The network is used only for the one ambiguous case: an HTTPS sign-in page on which no local rule fired.
Only then does the extension send its allow-listed signals to the backend. The backend can raise the verdict (for example to
<i>danger</i> for a nested look-alike domain) or attach an AI explanation. If anything on that path fails, the extension keeps the
local verdict and says so.</p>"""
            + fig(D.architecture(), "Final WAM architecture (as implemented at " + TESTED_REVISION + ").", "fig wide")
            + """<h3>4.2 Architectural pattern</h3>
<p>The primary pattern is still a <b>layered architecture</b> (Figure 2). Each layer only calls the layer below it, so scanning, rules,
AI integration and storage can change independently. Across the network the system is <b>client–server</b>: the extension is the
client and the Flask gateway is a thin server that protects the API key and the shared budget. Inside the backend, the
AnalysisService takes its guard, analyzer, budget and AI client as <i>injected dependencies</i>. This is what lets the component tests
replace only the Gemini network call and the database, while everything else runs for real.</p>"""
            + fig(D.layers(), "Layered view of the final implementation.", "fig wide")
            + "<h3>4.3 Major components</h3>"
            + table(["Component", "Source", "Responsibility"], comps, widths=["20%", "27%", "53%"], caption="Major components")
            + "<h3>4.4 Changes from the Assignment 3 design</h3>"
            + table(["Topic", "Assignment 3 design", "Final implementation", "Reason / evidence"], changes,
                    widths=["14%", "24%", "37%", "25%"], caption="Design changes since Assignment 3"))


def uml():
    return ("""
<h2>5. UML design (updated to the final code)</h2>
<h3>5.1 Use case diagram</h3>
<p>The browser user is the primary actor. The web browser supplies page events, and Google Gemini is a secondary actor. Compared with
Assignment 3, the diagram adds re-scan and the server hostname check. It also shows that AI advice extends the server check rather than
every scan, which matches the code: the backend is called at most once per scan and only for unclear logins.</p>"""
            + fig(D.use_case(), "UML use case diagram (final).", "fig wide")
            + """<h3>5.2 Class diagram</h3>
<p>Figure 4 replaces the Assignment 3 proposal with the classes and modules that exist. The browser modules (top row) are plain
JavaScript files, shown with the «browser module» stereotype. The backend is Python. Diamonds mark composition: AnalysisService owns exactly one guard,
analyzer and budget, and 0..1 AI client, because AI is optional. The two repository classes implement the
<i>ThreatRepository</i> protocol.</p>"""
            + fig(D.class_diagram(), "UML class diagram of the final implementation, with multiplicities.", "fig wide")
            + """<h3>5.3 Sequence diagram</h3>
<p>Figure 5 follows one page load through the three alternatives that the system tests exercise. The first is protected webmail or a
clear local result, with no network call (SYS-01…06, 09). The second is the unclear-login path through the backend and optional AI
(SYS-07, 08, 12). The third is an unreachable backend (SYS-13).</p>"""
            + fig(D.sequence(), "UML sequence diagram for one scan (final).", "fig wide"))


def implementation():
    feats = [
        ["Structural page scan", "content.js reads booleans and counts only. It reports a form as cross-origin when its action resolves to another origin, and treats unparsable actions as cross-origin to be safe.", "SYS-01…06"],
        ["Local threat rules (browser)", "insecure_password_field, cross_origin_login_form, cross_origin_form, insecure_page, risky_download_link, qr_landing_login, qr_landing; highest severity wins.", "SYS-02…06, CT-BX"],
        ["Look-alike and nested hostnames (server)", "Canonicalisation (Unicode dots, IDN/punycode, case, trailing dot, IP literals), mixed-script and digit-swap detection, real domain hidden inside subdomains, excessive depth, common two-label suffixes allowed.", "SYS-08, CT-PG-02"],
        ["Protected webmail mode", "Exact host match only; look-alikes are not protected; content not scanned; no backend call.", "SYS-09, CT-TA-03"],
        ["Optional Gemini advice", "Unclear logins only; sanitised flags; cache; configurable cap; AI never changes severity; labelled “AI note”.", "SYS-07, SYS-12, CT-AS, CT-AI"],
        ["Privacy allow-list (both sides)", "backendPayload() sends 10 keys; the gateway rejects 15 named personal fields and any unknown key with HTTP 400.", "SYS-07, SYS-11, CT-GW"],
        ["Popup and badge", "Severity label and colour, findings with advice, source label, monitoring switch, pause/resume per site, backend URL, re-scan.", "SYS-10, Figures 6–11"],
        ["Graceful degradation", "AI outage or quota → “local-only”; backend down → local verdict kept; MariaDB down → memory store.", "SYS-12, SYS-13, CT-RP-03"],
        ["Deployment", "Dockerfile (Gunicorn), docker-compose.yml, Nginx location /wam/; secrets in a git-ignored .env.", "README"],
        ["WAM Test Lab", "Static site with one page per check, used for demos and the system tests.", "test-site/"],
    ]
    return ("""
<h2>6. Implementation</h2>
<p>The final code is about 3,100 lines across a Manifest V3 extension (plain JavaScript, no build step) and a Python 3 Flask backend.
Table 9 lists the major features and the tests that verify each one. Figures 6–11 are screenshots from the automated end-to-end run
on {d}. They show the real extension popup rendered beside the page it judged.</p>""".format(d=REPORT_DATE)
            + table(["Feature", "What was built", "Verified by"], feats, widths=["22%", "60%", "18%"], caption="Implemented features")
            + pair("sys02-insecure-password", "A password form served over HTTP. WAM shows <b>Danger</b> with advice not to enter the password. The decision is made entirely in the browser (SYS-02).")
            + pair("sys08-nested-hostname", "The same harmless login page served from <i>login.bank.com.evil.net</i>. Local rules found nothing, the backend's nesting rule recognised that the real site is evil.net, and the verdict became <b>Danger</b> (SYS-08).")
            + fig('<div class="pair">' + img("sys07-ai-login-page.jpg", "page") + img("sys07-ai-login-first-popup.png", "popup") + "</div>",
                  "A clean HTTPS sign-in page. WAM marks it <b>Needs a closer look</b> and shows the backend's <b>AI note</b>, labelled “AI-assisted analysis” (SYS-07; Gemini replaced by a deterministic stand-in in the test run).")
            + pair("sys09-webmail", "Protected mode on the webmail host. The fixture page contains a password field, a risky link and canary text, but WAM shows <b>Limited check</b> and made no backend request (SYS-09).")
            + fig('<div class="row3">' + img("sys06a-qr-landing-popup.png", "popup") + img("sys05-risky-download-popup.png", "popup") + img("sys10-paused-popup.png", "popup") + "</div>",
                  "Left to right: QR landing hint (<b>Heads up</b>, SYS-06a); risky download links (<b>Warning</b>, SYS-05); WAM paused on a site from the popup (SYS-10).")
            + fig('<div class="row3">' + img("sys12-ai-outage-popup.png", "popup") + img("sys13-backend-offline-popup.png", "popup") + img("sys01-safe-popup.png", "popup") + "</div>",
                  "Degraded modes stay honest. Left: Gemini outage (backend says local checks only, SYS-12). Middle: backend offline (extension falls back, SYS-13). Right: a safe page (SYS-01)."))


def testing_env():
    return ("""
<h2>7. Testing approach and environment</h2>
<p>Testing follows the course's Chapter 8 levels. Unit and regression tests from earlier work remain in the suite. <b>Component tests</b>
check that the parts inside one component work together through its interface. <b>System tests</b> run user scenarios
through the whole application. Each component has a normal case, an edge or boundary case, and an error case. Only true external boundaries
are replaced: the Gemini network call, the MariaDB server (CT-RP-03 uses a real refused connection), and page hosting in the system
tests.</p>"""
            + table(["Item", "Value"], [
                ["Operating system", "Microsoft Windows 11 Home, version 10.0.26300"],
                ["Python / Flask", "Python 3.14.0, Flask 3.1.3, google-genai 3.7.0, PyMySQL 1.2.4"],
                ["Node.js", "24.11.1 (built-in node:test runner)"],
                ["Browser for system tests", "Chromium 159.0.8154.6 via Playwright 1.65.3, extension loaded unpacked from extension/"],
                ["Backend for system tests", "Real create_app() wiring on 127.0.0.1:5000, in-memory repository, real GeminiClient code path with the google.genai network module replaced (e2e/backend_launcher.py)"],
                ["Page hosting", "Playwright serves test-site/ files under http://wam-lab.test, https://wam-lab.test, https://login.bank.com.evil.net, and a neutral fixture at https://mail.google.com, so HTTP and HTTPS cases run without a TLS server"],
                ["Repository / revision", f"{REPO}, branch {BRANCH}, revision {TESTED_REVISION}"],
            ], widths=["25%", "75%"], caption="Test environment")
            + "<p>Exact commands to reproduce every result are in Appendix A and in the README.</p>")


def component_tests():
    out = ["""
<h2>8. Component testing</h2>
<p>Seven components were tested, with three cases each. Six are backend components (<code>backend/tests/test_components.py</code>) and
one is the browser's local engine (<code>extension/tests/wam-local.test.js</code>). The “Integrated parts” line under each component
lists what runs for real inside it. The status column comes from the captured test output in Appendix B.</p>"""]
    total = passed = 0
    for cid, name, src, parts, cases in COMPONENTS:
        rows = []
        for tid, kind, inp, exp, act in cases:
            st = ct_status.get(tid, "FAIL")
            total += 1
            passed += st == "PASS"
            rows.append([f"<b>CT-{tid}</b><br/><span class='muted'>{kind}</span>", inp, exp, act, status(st)])
        out.append(f'<div class="comp"><h3>{cid} · {name} <span class="src">{escape(src)}</span></h3>'
                   f'<p class="parts"><b>Integrated parts:</b> {escape(parts)}</p>'
                   + table(["ID / case", "Steps / input", "Expected result", "Actual result", "Status"], rows,
                           cls="tests", widths=["11%", "28%", "29%", "23%", "9%"]) + "</div>")
    out.insert(1, f'<p class="summary">Result: <b>{passed}/{total} component tests passed</b> '
                  f'({comp_ran} Python tests in one run, {ext_pass} Node tests in a second run).</p>')
    return "".join(out)


def system_tests():
    ids = ["SYS-01", "SYS-02", "SYS-03", "SYS-04a", "SYS-04b", "SYS-05", "SYS-06a", "SYS-06b", "SYS-07",
           "SYS-08", "SYS-09", "SYS-10", "SYS-11", "SYS-12", "SYS-13", "SYS-13b"]
    rows = []
    for i in ids:
        r = SYSR[i]
        rows.append([f"<b>{i}</b><br/><span class='muted'>{escape(SYS_FEATURES[i])}</span>",
                     f"<b>{escape(r['title']).replace('-&gt;', '→')}</b>{sys_steps(r)}", escape(SYS_EXPECT[i]), sys_actual(r), status(r["status"])])
    cover_rows = [
        ["Page scan + local rules + badge", "SYS-01 – 06, 13b"], ["HTTPS / password-field checks", "SYS-02, 04a, 13b"],
        ["Cross-origin forms", "SYS-03, 04b"], ["Download-link analysis", "SYS-05"], ["QR landing hints", "SYS-06a, 06b"],
        ["Backend path, AI advice, cache", "SYS-07"], ["Payload privacy (canaries)", "SYS-07, 09"],
        ["Look-alike / nested hostnames", "SYS-08"], ["Protected webmail mode", "SYS-09"], ["Popup settings (pause/resume)", "SYS-10"],
        ["Invalid input", "SYS-11"], ["Failure handling (AI, backend)", "SYS-12, 13"],
    ]
    return ("""
<h2>9. System testing</h2>
<p>The system tests (<code>e2e/run_system_tests.py</code>) load the unpacked extension into Chromium and open each scenario page in a
new tab, exactly as a user would. The harness then reads the verdict the service worker stored for that tab, reads the toolbar badge,
renders the extension's real popup bound to that tab, and counts the <code>/analyze</code> bodies the backend received. Three
scenarios cover invalid input or failure: SYS-11 (malformed and personal input), SYS-12 (AI provider outage) and SYS-13 (backend offline).</p>"""
            + f'<p class="summary">Result: <b>{SYS["passed"]}/{SYS["total"]} system scenarios passed</b> (run {SYS["run_at"]}). '
              f'Anonymous counters on the backend before shutdown: {escape(json.dumps(SYS["stats_before_shutdown"]["counts"]))}.</p>'
            + table(["Feature area", "Scenarios"], cover_rows, widths=["55%", "45%"], caption="Feature coverage of the system scenarios")
            + table(["ID", "Scenario and steps", "Expected result", "Actual result", "Status"], rows, cls="tests",
                    widths=["11%", "27%", "24%", "29%", "9%"], caption="End-to-end system scenarios")
            + "<h3>9.1 Additional evidence</h3>"
            + pair("sys03-cross-origin-login", "SYS-03: a login form whose action posts to another site → <b>Danger</b>.")
            + fig('<div class="pair2">' + img("sys04a-insecure-page-page.jpg", "half") + img("sys04b-cross-origin-form-page.jpg", "half") + "</div>",
                  "SYS-04a (HTTP page) and SYS-04b (form posting to another site): both pages judged <b>Warning</b>; screenshots show the pages exercised.")
            + pair("sys12-ai-outage", "SYS-12: Gemini stand-in returns HTTP 503. The page stays <b>Needs a closer look</b>, labelled “Local checks only — AI analysis unavailable”, and is never shown as safe.")
            + term(SYS_OUT.strip(), "python e2e/run_system_tests.py — console output")
            + """<h3>9.2 Failed tests</h3>
<p>No component test or system scenario failed in the final runs. Two failures appeared while the new tests were being
written, and both were mistakes in the test code, not in WAM. CT-PG-03 first searched the serialised payload for the substring
“password”, which also matches the legitimate key <code>has_password_field</code>; it now checks keys and values separately.
CT-BX-02 compared arrays created in Node's separate VM context, so strict equality failed on the prototype; the arrays are now copied first.</p>""")


def defects():
    rows = [
        ["A4 open issue: browser POST /analyze returned HTTP 400", "The extension sent the summary it had already built (with server-derived host_category and protected_mode). The gateway's allow-list rightly rejected those keys, so the backend/AI path never ran.", "07f8a7a: the extension sends only the 10 allow-listed raw keys (backendPayload). Regression: test_old_summary_payload_is_rejected, CT-GW-02, SYS-07, SYS-08.", status("Done")],
        ["Unclear login escalated to “warning” when AI was unavailable", "Fallback path changed the level; AI and local output could be confused.", "5ddc706: unclear is preserved, source local-only, no explanation; popup labels the source. Tests: UnclearStaysUnclear, CT-AS-03, SYS-12.", status("Done")],
        ["Gemini rejected requests (deadline 8 s)", "The API's minimum deadline is 10 s.", "42de02f: 20 s backend timeout, 25 s extension timeout. Tests: TimeoutAndBudgetInvariants, CT-AI-01.", status("Done")],
        ["Info-level pages looked all-clear", "The info level had no badge or label, so it fell back to a green OK.", "1821c5f: blue i badge and “Heads up” label. Test: SYS-06a (badge i).", status("Done")],
        ["Hostname stored on the per-tab verdict", "Transient browsing metadata was persisted in session storage.", "5ddc706: hostname no longer stored. Tests: HostnameStaysPrivate.", status("Done")],
    ]
    return ("<h2>10. Defects found and fixed</h2>"
            + table(["Defect", "Root cause", "Correction and regression evidence", "Status"], rows,
                    widths=["22%", "30%", "38%", "10%"], caption="Defects found during integration and testing"))


def limitations():
    items = [
        ("Not implemented", "Redirect-chain and pop-up detection (FR-6), password generation and strength review (FR-4, descoped for privacy), QR image decoding, and link-reputation or block-list lookups."),
        ("Hostname checks depend on the backend", "Look-alike and nested-domain rules exist only on the server, which is only consulted for HTTPS login pages that passed local checks. A look-alike page without a password field, or any page while the backend is down, gets no hostname warning."),
        ("Hostname leaves the browser in one case", "For unclear login pages the hostname is sent to the team's own backend. It is used for the hostname rules, never stored, never logged by the application and never sent to Gemini (verified by HostnameStaysPrivate, CT-AS-01, SYS-07). It is still browsing metadata, which the Assignment 3 design had kept in the browser."),
        ("Backend transport", "The homelab backend is reached over plain HTTP on the LAN (http://192.168.50.20:8080/wam). The Assignment 3 design called for HTTPS. Requests contain only allow-listed flags plus the hostname."),
        ("Backend URL setting", "Manifest V3 needs a host permission for every backend origin. The popup's URL field only works for origins listed in manifest.json (the LAN host and localhost:5000)."),
        ("AI quota off by default", "Both daily caps default to 0 (unlimited) for the demo. Positive caps are enforced and tested (CT-AS-02, test_concurrent_requests_cannot_exceed_five_calls) but were not exercised in the browser."),
        ("What the system tests substitute", "Page hosting and the Gemini network call are substituted, and the popup is rendered as an extension page bound to the test tab rather than opened by clicking the toolbar icon. No live Gemini call is part of the documented automated runs."),
        ("Coverage of the scan itself", "content.js is verified through the system tests only; there is no DOM unit-test suite for it."),
        ("Not measured", "Cross-browser behaviour (only Chromium automated; Chrome/Edge used manually in A4; Firefox unsupported), accessibility, performance under load, and long-running reliability."),
        ("Distribution", "Installed with “Load unpacked”; not published to the Chrome Web Store."),
        ("Heuristics, not guarantees", "All checks are warning heuristics. A page without warnings is not proven safe, which is why WAM never shows a green verdict for login pages; they stay “Needs a closer look”."),
    ]
    return ("<h2>11. Incomplete features and known limitations</h2><ul class='lim'>"
            + "".join(f"<li><b>{escape(a)}.</b> {b}</li>" for a, b in items) + "</ul>")


def conclusion():
    return f"""
<h2>12. Conclusion</h2>
<p>WAM Agent delivers the core of the original idea: a browser companion that explains risky pages in everyday language at the
moment of use, without blocking the user and without collecting anything private. The final system keeps the three key
decisions from Assignment 3. It does not collect personal field values, it controls AI use through local-first analysis and a
budget, and it keeps webmail content out of scope through protected mode. It adds server-side hostname checks and an AI layer that
can explain but never decide.</p>
<p>The testing now matches the scope of the system. Twenty-one component tests over seven components pass, and {SYS['passed']} end-to-end
scenarios drive the real extension and backend. These include an AI outage, a backend outage and invalid input. They close the browser
checks that Assignment 4 could only partly verify: the backend received only allow-listed keys and none of the typed canary values, and
the webmail page caused zero backend requests. The main gaps are redirect and pop-up detection, which were planned but not built,
and the hostname checks' dependence on the backend. Both are documented above rather than presented as working.</p>"""


def references():
    refs = [
        "Kafle, S., &amp; Koirala, B. B. (2026). <i>Project Selection and Plan: Web Activity Monitoring System (WAM Agent)</i>. CSCI 5801 Assignment 1, Youngstown State University.",
        "Kafle, S., &amp; Koirala, B. B. (2026). <i>WAM Agent: Assignment 3 – Project Architecture Design</i>. Youngstown State University.",
        "Kafle, S., &amp; Koirala, B. B. (2026). <i>WAM Agent: Assignment 4 – Implementation and Testing Report</i>. Youngstown State University.",
        "CSCI 5801 course slides, Chapters 5–6 (architectural design, UML), Chapter 7 (design and implementation, configuration management) and Chapter 8 (software testing).",
        "Google Chrome for Developers. <i>Chrome Extensions: Manifest V3</i>, <i>chrome.storage</i>, <i>chrome.action</i> and <i>Stay secure</i> documentation. https://developer.chrome.com/docs/extensions",
        "Google AI for Developers. <i>Gemini API</i> and <i>Google Gen AI SDK for Python</i> documentation (API keys, rate limits). https://ai.google.dev/gemini-api/docs",
        "Pallets Projects. <i>Flask documentation</i>, version 3.1. https://flask.palletsprojects.com",
        "Microsoft. <i>Playwright for Python</i> documentation (persistent contexts and Chrome extensions). https://playwright.dev/python",
        "Unicode Consortium. <i>UTS #39: Unicode Security Mechanisms</i> (confusable and mixed-script detection). https://www.unicode.org/reports/tr39/",
        "WHATWG. <i>URL Standard</i> (origins and host parsing). https://url.spec.whatwg.org",
        f"bananaPeppers. <i>WAM Agent source repository</i>, branch {BRANCH}, revision {TESTED_REVISION}. {REPO}",
    ]
    return "<h2>13. References</h2><ol class='refs'>" + "".join(f"<li>{r}</li>" for r in refs) + "</ol>"


def appendix():
    cmds = f"""git clone {REPO}.git
cd WAM
git checkout {BRANCH}

# Backend (Python 3.10+)
python -m pip install -r requirements.txt
python -m pip install "google-genai>=1.56"      # optional: enables the Gemini path and its tests
python backend\\app.py                           # http://127.0.0.1:5000  (/health, /analyze, /rules, /stats)

# Extension: chrome://extensions -> Developer mode -> Load unpacked -> select extension\\
# In the popup, set Backend URL to http://127.0.0.1:5000 and click Save.

# Test Lab pages (HTTP cases)
cd test-site; python -m http.server 8000         # open http://localhost:8000

# Automated tests
python -m unittest discover -s backend\\tests -v                         # {full_ran} tests
python -m unittest discover -s backend\\tests -p "test_components.py" -v  # C1-C6, 18 tests
node --test extension\\tests\\wam-local.test.js                            # C7, 3 tests
python -m pip install playwright flask; python -m playwright install chromium
python e2e\\run_system_tests.py                                           # 16 system scenarios

# Optional deployment (homelab): docker compose up -d --build wam-backend
# with WAM_GEMINI_API_KEY and WAM_DB_* set in a git-ignored .env file."""
    return ("<h2>Appendix A – Installation and run commands</h2>"
            "<p>These commands are also in the README's “Installation”, “Running the backend server” and “Running the tests” sections.</p>"
            + term(cmds, "PowerShell — from a clean clone")
            + "<h2>Appendix B – Test output</h2>"
            + term(ct_condensed(COMP_OUT), "python -m unittest discover -s backend/tests -p test_components.py -v  (condensed)")
            + term(EXT_OUT.strip(), "node --test extension/tests/wam-local.test.js")
            + term("\n".join(l for l in FULL_OUT.splitlines() if l.startswith("test_") and "test_CT_" not in l and l.rstrip().endswith("ok"))
                   + "\n" + "-" * 60 + f"\nRan {full_ran} tests\n{full_ok}",
                   "python -m unittest discover -s backend/tests -v  (regression tests other than C1–C6)"))


CSS = """
@page { size: Letter; margin: 0.7in 0.7in 0.75in 0.7in; }
body { font-family: "Segoe UI", Calibri, Arial, sans-serif; font-size: 10.2pt; color: #1c2733; line-height: 1.42; }
h2 { font-size: 16pt; color: #1f4e79; border-bottom: 2px solid #c9d8e6; padding-bottom: 3px; margin: 22px 0 10px; page-break-after: avoid; }
h3 { font-size: 12pt; color: #1f4e79; margin: 16px 0 6px; page-break-after: avoid; }
p { margin: 6px 0 8px; text-align: justify; }
a { color: #1f4e79; }
code { font-family: Consolas, monospace; font-size: 9pt; background: #f1f4f7; padding: 0 3px; border-radius: 3px; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 12px; font-size: 8.9pt; table-layout: fixed; }
caption { caption-side: top; text-align: left; font-size: 9pt; color: #44505c; padding-bottom: 4px; }
th { background: #e7edf3; text-align: left; padding: 5px 6px; border: 1px solid #c3ccd6; }
td { padding: 4px 6px; border: 1px solid #d3dae2; vertical-align: top; word-wrap: break-word; }
thead { display: table-header-group; }
tr { page-break-inside: avoid; }
table.tests td { font-size: 8.5pt; }
td ol { margin: 3px 0 0 14px; padding: 0; }
.muted { color: #6b7886; font-size: 8pt; }
.st { display: inline-block; font-weight: 700; font-size: 7.6pt; padding: 1px 5px; border-radius: 3px; }
.st.pass { background: #e3f4e8; color: #1e7b3c; } .st.fail { background: #fbe4e2; color: #a5281b; } .st.part { background: #fff1d9; color: #8a5a00; }
figure { margin: 10px 0 14px; page-break-inside: avoid; text-align: center; }
figure svg { width: 100%; height: auto; }
figcaption { font-size: 8.8pt; color: #44505c; margin-top: 5px; text-align: left; }
.pair { display: flex; gap: 10px; align-items: flex-start; justify-content: center; }
.pair img.page { width: 66%; border: 1px solid #c3ccd6; }
.pair img.popup { width: 27%; border: 1px solid #c3ccd6; }
.pair2 { display: flex; gap: 10px; } .pair2 img { width: 49%; border: 1px solid #c3ccd6; }
.row3 { display: flex; gap: 10px; justify-content: center; align-items: flex-start; }
.row3 img { width: 31%; border: 1px solid #c3ccd6; }
.term { margin: 10px 0 14px; border-radius: 6px; overflow: hidden; border: 1px solid #1b2430; page-break-inside: avoid; }
.term .tbar { background: #2b3644; color: #cfd8e3; font: 8.3pt Consolas, monospace; padding: 4px 8px; }
.term pre { margin: 0; background: #0f1720; color: #d8e1ea; font: 7.6pt/1.35 Consolas, monospace; padding: 8px 10px; white-space: pre-wrap; word-break: break-all; }
.summary { background: #eef6f0; border-left: 4px solid #2e8b57; padding: 6px 10px; }
.comp { page-break-inside: auto; }
.comp h3 .src { font-weight: 400; font-size: 9pt; color: #6b7886; font-family: Consolas, monospace; }
.parts { font-size: 9pt; color: #3d4a57; margin: 2px 0 4px; }
.cover { text-align: center; padding-top: 1.2in; page-break-after: always; }
.cover .brand { font-size: 34pt; font-weight: 800; color: #1f4e79; letter-spacing: 1px; }
.cover .title { font-size: 22pt; margin: 8px 0 4px; }
.cover .subtitle { font-size: 13pt; color: #44505c; margin-bottom: 36px; }
.cover table.kv { width: 82%; margin: 0 auto; font-size: 10pt; text-align: left; }
.cover table.kv td:first-child { width: 28%; background: #f1f4f7; font-weight: 600; }
.cover .tagline { margin-top: 30px; font-style: italic; color: #44505c; }
.cover .resultbar { margin: 24px auto 0; width: 82%; border: 1px solid #b9c8a8; background: #f3f8ee; padding: 8px; font-weight: 600; font-size: 10pt; }
.toc { page-break-after: always; } .toc ol { font-size: 11pt; line-height: 1.8; }
ul.lim li, ul li { margin-bottom: 4px; }
ol.refs li { margin-bottom: 4px; }
.fig.wide { page-break-inside: avoid; }
"""


def build_html():
    body = "".join([cover(), toc(), executive(), overview(), requirements(), plan(), design(), uml(),
                    implementation(), testing_env(), component_tests(), system_tests(), defects(),
                    limitations(), conclusion(), references(), appendix()])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/>
<title>WAM Agent – Final Project Report</title><style>{CSS}</style></head><body>{body}</body></html>"""


async def to_pdf(html):
    from playwright.async_api import async_playwright
    async with async_playwright() as pw:
        browser = await pw.chromium.launch()
        page = await browser.new_page()
        await page.set_content(html, wait_until="load")
        await page.pdf(path=OUT_PDF, format="Letter", print_background=True,
                       display_header_footer=True,
                       header_template="<div></div>",
                       footer_template='<div style="font-size:8px;color:#6b7886;width:100%;padding:0 0.7in;'
                                       'display:flex;justify-content:space-between;font-family:Segoe UI,Arial">'
                                       '<span>WAM Agent – Final Project Report (CSCI 5801)</span>'
                                       '<span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>',
                       margin={"top": "0.6in", "bottom": "0.7in", "left": "0.7in", "right": "0.7in"})
        await browser.close()


if __name__ == "__main__":
    html = build_html()
    with open(OUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)
    asyncio.run(to_pdf(html))
    print("wrote", OUT_PDF)
