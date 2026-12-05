# ============================================================================
# Written by: Samip Kafle
# Date: Fri Dec 04 2026
# Description: Assignment 5 end-to-end system tests. Loads the unpacked WAM
#              extension into Chromium, browses the WAM Test Lab pages, and
#              checks the verdict, toolbar badge, popup and backend traffic.
# ============================================================================

"""End-to-end system tests for WAM Agent.

Requires:  pip install playwright flask   and   python -m playwright install chromium

Run from the repository root:
    python e2e/run_system_tests.py

What is real: the Manifest V3 extension (content script, service worker,
local engine, popup), the Flask gateway, Privacy Guard, Threat Analyzer,
AI budget/cache and the GeminiClient code path. What is substituted: page
hosting (Playwright serves test-site/ files under test hostnames so HTTP and
HTTPS cases can both run without a TLS server) and the Gemini network call
(see backend_launcher.py). Results go to e2e/out/results.json and
screenshots to docs/report/evidence/.
"""

from __future__ import annotations

import asyncio
import json
import mimetypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from playwright.async_api import async_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXT = os.path.join(ROOT, "extension")
SITE = os.path.join(ROOT, "test-site")
FIXTURES = os.path.join(ROOT, "e2e", "fixtures")
OUT = os.path.join(ROOT, "e2e", "out")
SHOTS = os.path.join(ROOT, "docs", "report", "evidence")
LOG = os.path.join(OUT, "requests.jsonl")
BACKEND = "http://127.0.0.1:5000"

ALLOWED_KEYS = {
    "event_type", "is_https", "has_password_field", "form_posts_cross_origin",
    "link_count", "has_qr_landing_signal", "has_download_link",
    "has_risky_download_link", "has_cross_origin_download_link", "hostname",
}
CANARIES = ["canary.user@example.org", "CANARY-PASS-5150", "CANARY-SUBJECT-7731",
            "CANARY-BODY-4410", "CANARY-PW-9902", "report.exe", "/account/sign-in",
            "clean-login", "wam-lab.test/"]


# --------------------------------------------------------------------------
# Page hosting inside the automated browser
# --------------------------------------------------------------------------

async def serve(route):
    url = route.request.url
    host = url.split("/")[2]
    path = "/" + url.split("/", 3)[3].split("?")[0] if url.count("/") >= 3 else "/"
    if host == "mail.google.com":
        with open(os.path.join(FIXTURES, "webmail.html"), "rb") as f:
            return await route.fulfill(body=f.read(), content_type="text/html")
    name = path.lstrip("/") or "index.html"
    variant = None
    if name.startswith("clean-login-") and name.endswith(".html"):
        variant, name = name, "clean-login.html"  # same page, one extra link
    file = os.path.join(SITE, name)
    if not os.path.isfile(file):
        return await route.fulfill(status=404, body="not found")
    with open(file, "rb") as f:
        body = f.read()
    if variant:
        body = body.replace(b"</body>", b'<a href="#' + variant.encode() + b'">x</a></body>')
    ctype = mimetypes.guess_type(file)[0] or "application/octet-stream"
    await route.fulfill(body=body, content_type=ctype)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def log_lines() -> list[dict]:
    if not os.path.exists(LOG):
        return []
    with open(LOG, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def http(method, path, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(BACKEND + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json" if raw is None else "text/plain")
    try:
        with urllib.request.urlopen(req, timeout=5) as res:
            return res.status, json.loads(res.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def start_backend():
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "e2e", "backend_launcher.py"),
                             "--log", LOG], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            if http("GET", "/health")[0] == 200:
                return proc
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("backend did not start")


class Harness:
    def __init__(self, ctx, sw, ext_id):
        self.ctx, self.sw, self.ext_id = ctx, sw, ext_id
        self.results = []

    async def tab_id(self, url):
        return await self.sw.evaluate(
            "async (u) => (await chrome.tabs.query({})).find(t => t.url === u)?.id", url)

    async def verdict(self, tab):
        return await self.sw.evaluate(
            "async (id) => (await chrome.storage.session.get('wam_tab_' + id))['wam_tab_' + id] || null",
            tab)

    async def badge(self, tab):
        return await self.sw.evaluate("async (id) => chrome.action.getBadgeText({tabId: id})", tab)

    async def wait_verdict(self, url, since, want_level=None, want_source=None, timeout=15):
        tab = await self.tab_id(url)
        end = time.time() + timeout
        v = None
        while time.time() < end:
            v = await self.verdict(tab)
            if v and v.get("ts", 0) >= since * 1000:
                if (want_level is None or v["level"] == want_level) and \
                   (want_source is None or v["source"] == want_source):
                    break
            await asyncio.sleep(0.25)
        return tab, v

    async def popup(self, url, shot):
        """Render the real popup page bound to the tab showing `url`."""
        page = await self.ctx.new_page()
        await page.set_viewport_size({"width": 320, "height": 600})
        await page.add_init_script(script="""
            (() => {
              const real = chrome.tabs.query.bind(chrome.tabs);
              chrome.tabs.query = (info, cb) =>
                real({}, tabs => cb(tabs.filter(t => t.url === %s)));
            })();""" % json.dumps(url))
        await page.goto(f"chrome-extension://{self.ext_id}/popup.html")
        await page.wait_for_timeout(700)
        if shot:
            await page.locator("body").screenshot(path=os.path.join(SHOTS, shot + "-popup.png"))
        return page

    async def scenario(self, sid, title, steps, url, expect, *, fill=None,
                       shot=None, extra=None, popup=True, reuse_page=None):
        page = reuse_page or await self.ctx.new_page()
        await page.set_viewport_size({"width": 1100, "height": 640})
        before = len(log_lines())
        since = time.time()
        await page.goto(url)
        tab, v = await self.wait_verdict(url, since, expect.get("level"), expect.get("source"))
        first = None
        if fill:
            first = {"level": v and v.get("level"), "source": v and v.get("source"),
                     "explanation": v and v.get("explanation")}
            if shot:
                p = await self.popup(url, shot + "-first")
                await p.close()
            for sel, value in fill.items():
                await page.fill(sel, value)
            since = time.time()
            await self.sw.evaluate("async (id) => chrome.tabs.sendMessage(id, {type:'rescan'})", tab)
            tab, v = await self.wait_verdict(url, since, expect.get("level"),
                                             expect.get("rescan_source", expect.get("source")))
        await asyncio.sleep(0.3)
        badge = await self.badge(tab)
        sent = log_lines()[before:]
        if shot:
            await page.screenshot(path=os.path.join(SHOTS, shot + "-page.jpg"), type="jpeg", quality=70)
            if popup:
                p = await self.popup(url, shot)
                await p.close()
        actual = {
            "level": v and v.get("level"), "source": v and v.get("source"),
            "codes": sorted(f["code"] for f in (v or {}).get("findings", [])),
            "note": v and v.get("note"), "explanation": v and v.get("explanation"),
            "badge": badge, "backend_requests": len(sent),
        }
        checks = []
        if first is not None:
            actual["first_scan"] = first
            checks.append(first["source"] == expect["source"] and bool(first["explanation"]))
        if "level" in expect:
            checks.append(actual["level"] == expect["level"])
        if "source" in expect:
            want = expect.get("rescan_source", expect["source"]) if fill else expect["source"]
            checks.append(actual["source"] == want)
        if "codes" in expect:
            checks.append(set(expect["codes"]) <= set(actual["codes"]))
        if "backend_requests" in expect:
            checks.append(actual["backend_requests"] == expect["backend_requests"])
        if "badge" in expect:
            checks.append(actual["badge"] == expect["badge"])
        if extra:
            extra_ok, extra_info = extra(sent, actual)
            checks.append(extra_ok)
            actual["extra"] = extra_info
        record = {"id": sid, "title": title, "steps": steps, "url": url, "expected": expect,
                  "actual": actual, "status": "PASS" if all(checks) else "FAIL",
                  "screenshot": shot}
        self.results.append(record)
        print(f"{sid:6} {record['status']}  {title}  -> {actual['level']}/{actual['source']} "
              f"{actual['codes']} badge={badge!r} sent={len(sent)}")
        if not reuse_page:
            await page.close()
        return record


def privacy_check(sent, _actual):
    """Every request body: only allow-listed keys, no canary values."""
    bad_keys, leaks = set(), set()
    for item in sent:
        text = item["body"]
        body = json.loads(text)
        bad_keys |= set(body) - ALLOWED_KEYS
        leaks |= {c for c in CANARIES if c in text}
    info = {"requests_checked": len(sent),
            "keys_seen": sorted({k for i in sent for k in json.loads(i["body"])}),
            "disallowed_keys": sorted(bad_keys), "canaries_found": sorted(leaks)}
    return (len(sent) > 0 and not bad_keys and not leaks), info


# --------------------------------------------------------------------------
# Scenarios
# --------------------------------------------------------------------------

async def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(SHOTS, exist_ok=True)
    backend = start_backend()
    profile = tempfile.mkdtemp(prefix="wam-e2e-")
    try:
        async with async_playwright() as pw:
            ctx = await pw.chromium.launch_persistent_context(
                profile, channel="chromium", headless=True,
                args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
            sw = ctx.service_workers[0] if ctx.service_workers else \
                await ctx.wait_for_event("serviceworker")
            ext_id = sw.url.split("/")[2]
            await ctx.route("**://wam-lab.test/**", serve)
            await ctx.route("**://login.bank.com.evil.net/**", serve)
            await ctx.route("https://mail.google.com/**", serve)
            await sw.evaluate("""() => chrome.storage.local.set({wam_settings:
                {enabled: true, backendUrl: 'http://127.0.0.1:5000', pausedHosts: []}})""")
            h = Harness(ctx, sw, ext_id)
            L = "https://wam-lab.test/"

            await h.scenario("SYS-01", "Safe HTTPS page is reported as safe",
                ["Open https://wam-lab.test/safe-page.html", "Open the WAM popup"],
                L + "safe-page.html",
                {"level": "safe", "source": "local", "badge": "OK", "backend_requests": 0},
                shot="sys01-safe")

            await h.scenario("SYS-02", "Password form over HTTP -> danger (local, no network)",
                ["Open http://wam-lab.test/insecure-password.html", "Read badge and popup"],
                "http://wam-lab.test/insecure-password.html",
                {"level": "danger", "source": "local", "codes": ["insecure_password_field"],
                 "badge": "!", "backend_requests": 0}, shot="sys02-insecure-password")

            await h.scenario("SYS-03", "Login form posting to another site -> danger",
                ["Open https://wam-lab.test/cross-origin-login.html"],
                L + "cross-origin-login.html",
                {"level": "danger", "source": "local", "codes": ["cross_origin_login_form"],
                 "backend_requests": 0}, shot="sys03-cross-origin-login")

            await h.scenario("SYS-04a", "Plain HTTP page -> warning",
                ["Open http://wam-lab.test/insecure-page.html"],
                "http://wam-lab.test/insecure-page.html",
                {"level": "warning", "codes": ["insecure_page"], "backend_requests": 0},
                shot="sys04a-insecure-page", popup=False)
            await h.scenario("SYS-04b", "Non-login form posting cross-site -> warning",
                ["Open https://wam-lab.test/cross-origin-form.html"],
                L + "cross-origin-form.html",
                {"level": "warning", "codes": ["cross_origin_form"], "backend_requests": 0},
                shot="sys04b-cross-origin-form", popup=False)

            await h.scenario("SYS-05", "Risky download links (.exe/.apk/.ps1) -> warning",
                ["Open https://wam-lab.test/risky-download.html"],
                L + "risky-download.html",
                {"level": "warning", "codes": ["risky_download_link"], "backend_requests": 0},
                shot="sys05-risky-download")

            await h.scenario("SYS-06a", "Page opened from a QR code (no referrer, ?qr=1) -> info",
                ["Navigate directly (empty referrer) to qr-landing.html?qr=1"],
                L + "qr-landing.html?qr=1",
                {"level": "info", "codes": ["qr_landing"], "badge": "i"},
                shot="sys06a-qr-landing")
            await h.scenario("SYS-06b", "QR code leading to a login page -> warning",
                ["Navigate directly to qr-login.html?qr=1"],
                L + "qr-login.html?qr=1",
                {"level": "warning", "codes": ["qr_landing_login"]},
                shot="sys06b-qr-login", popup=False)

            await h.scenario("SYS-07", "Unclear HTTPS login -> backend -> AI advice; privacy canaries",
                ["Open https://wam-lab.test/clean-login.html",
                 "Wait for local 'unclear' verdict and backend AI reply",
                 "Type canary e-mail/password into the form", "Trigger a re-scan",
                 "Inspect every /analyze body the backend received"],
                L + "clean-login.html",
                {"level": "unclear", "source": "ai", "rescan_source": "ai-cached",
                 "badge": "?"},
                fill={"#u": "canary.user@example.org", "#p": "CANARY-PASS-5150"},
                extra=privacy_check, shot="sys07-ai-login")

            await h.scenario("SYS-08", "Deceptive nested hostname login -> backend escalates to danger",
                ["Open https://login.bank.com.evil.net/clean-login.html",
                 "Local rules say 'unclear'; backend hostname checks run"],
                "https://login.bank.com.evil.net/clean-login.html",
                {"level": "danger", "codes": ["suspicious_hostname_nesting"],
                 "backend_requests": 1}, shot="sys08-nested-hostname")

            await h.scenario("SYS-09", "Protected webmail: limited check, no backend request",
                ["Open https://mail.google.com/mail/u/0/ (fixture inbox with canaries)",
                 "Count /analyze requests during the visit"],
                "https://mail.google.com/mail/u/0/",
                {"level": "limited", "codes": ["protected_mode_active"],
                 "backend_requests": 0, "badge": "~"}, shot="sys09-webmail")

            # SYS-10: pause / resume through the real popup buttons.
            page = await ctx.new_page()
            url = L + "risky-download.html"
            await page.goto(url)
            await h.wait_verdict(url, time.time() - 5, "warning")
            pop = await h.popup(url, None)
            since = time.time()
            await pop.click("#pauseBtn")
            tab, paused = await h.wait_verdict(url, since, "paused")
            await pop.wait_for_timeout(600)
            await pop.locator("body").screenshot(path=os.path.join(SHOTS, "sys10-paused-popup.png"))
            paused_badge = await h.badge(tab)
            since = time.time()
            await pop.click("#pauseBtn")
            tab, resumed = await h.wait_verdict(url, since, "warning")
            ok = paused and paused["level"] == "paused" and resumed and resumed["level"] == "warning"
            h.results.append({"id": "SYS-10", "title": "Pause and resume WAM on a site from the popup",
                "steps": ["Open risky-download.html (warning)", "Click 'Pause WAM on this site'",
                          "Click 'Resume WAM on this site'"], "url": url,
                "expected": {"after_pause": "paused, no findings", "after_resume": "warning again"},
                "actual": {"after_pause": paused and paused["level"], "badge_paused": paused_badge,
                           "after_resume": resumed and resumed["level"]},
                "status": "PASS" if ok else "FAIL", "screenshot": "sys10-paused"})
            print("SYS-10", "PASS" if ok else "FAIL", paused and paused["level"],
                  resumed and resumed["level"])
            await pop.close()
            await page.close()

            # SYS-11: invalid input sent straight to the gateway.
            cases = {
                "personal field (password)": http("POST", "/analyze",
                    {"event_type": "login_form", "password": "hunter2"}),
                "personal field (email)": http("POST", "/analyze",
                    {"event_type": "login_form", "email": "a@b.c"}),
                "unexpected field": http("POST", "/analyze",
                    {"event_type": "page_load", "protected_mode": True}),
                "missing event_type": http("POST", "/analyze", {"is_https": True}),
                "non-JSON body": http("POST", "/analyze", raw=b"hello"),
            }
            health = http("GET", "/health")
            ok = all(code == 400 for code, _ in cases.values()) and health[0] == 200 and \
                all("hunter2" not in json.dumps(b) for _, b in cases.values())
            h.results.append({"id": "SYS-11", "title": "Invalid / personal input is rejected by the gateway",
                "steps": ["POST five malformed or personal payloads to /analyze",
                          "Check /health afterwards"], "url": BACKEND + "/analyze",
                "expected": {"each": "HTTP 400, value never echoed", "health": 200},
                "actual": {k: {"status": c, "body": b} for k, (c, b) in cases.items()} |
                          {"health": health[0]},
                "status": "PASS" if ok else "FAIL", "screenshot": None})
            print("SYS-11", "PASS" if ok else "FAIL", {k: c for k, (c, _) in cases.items()})

            # SYS-12: AI provider outage -> unclear kept, local-only.
            http("POST", "/__e2e/gemini", {"mode": "error"})
            await h.scenario("SYS-12", "AI provider outage -> stays 'unclear', local checks only",
                ["Switch Gemini stand-in to HTTP 503", "Open a clean HTTPS login (new case)"],
                L + "clean-login-2.html",
                {"level": "unclear", "source": "local-only", "backend_requests": 1},
                shot="sys12-ai-outage")
            http("POST", "/__e2e/gemini", {"mode": "ok"})
            stats = http("GET", "/stats")[1]

            # SYS-13: backend completely offline.
            backend.terminate()
            backend.wait(5)
            await h.scenario("SYS-13", "Backend offline -> extension still warns locally",
                ["Stop the Flask backend", "Open a clean HTTPS login and an HTTP password page"],
                L + "clean-login-3.html",
                {"level": "unclear", "source": "local-only"}, shot="sys13-backend-offline")
            await h.scenario("SYS-13b", "Backend offline: local danger rules still work",
                ["(backend still stopped) Open http://wam-lab.test/insecure-password.html"],
                "http://wam-lab.test/insecure-password.html",
                {"level": "danger", "codes": ["insecure_password_field"]}, popup=False)

            await ctx.close()
    finally:
        if backend.poll() is None:
            backend.terminate()
        shutil.rmtree(profile, ignore_errors=True)

    summary = {"run_at": time.strftime("%Y-%m-%d %H:%M:%S"), "stats_before_shutdown": stats,
               "passed": sum(r["status"] == "PASS" for r in h.results),
               "total": len(h.results), "results": h.results}
    with open(os.path.join(OUT, "results.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\n{summary['passed']}/{summary['total']} system scenarios passed")
    sys.exit(0 if summary["passed"] == summary["total"] else 1)


if __name__ == "__main__":
    asyncio.run(main())
