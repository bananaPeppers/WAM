# ============================================================================
# Written by: Samip Kafle
# Date: Fri Dec 04 2026
# Description: Inline SVG diagrams for the final report (architecture,
#              deployment, UML use case, class and sequence diagrams).
# ============================================================================

from __future__ import annotations

from html import escape

INK = "#1f2d3d"
MUTED = "#5b6b7b"
LINE = "#5d7389"
TEAL = "#1f7a8c"

FILL = {
    "browser": "#eef6f8", "server": "#f3f1fa", "ext": "#ffffff", "local": "#e8f5ee",
    "guard": "#e8f5ee", "ai": "#fff4e5", "db": "#f0eefa", "net": "#eef2f7",
    "ui": "#e8f1fb", "warn": "#fdecea",
}

DEFS = f"""<defs>
<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
<path d="M0,0 L10,5 L0,10 z" fill="{LINE}"/></marker>
<marker id="ao" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">
<path d="M0,0 L10,5 L0,10" fill="none" stroke="{LINE}" stroke-width="1.4"/></marker>
<marker id="dia" viewBox="0 0 12 12" refX="1" refY="6" markerWidth="10" markerHeight="10" orient="auto">
<path d="M1,6 L6,1 L11,6 L6,11 z" fill="#fff" stroke="{LINE}" stroke-width="1.2"/></marker>
<marker id="tri" viewBox="0 0 12 12" refX="11" refY="6" markerWidth="11" markerHeight="11" orient="auto">
<path d="M1,1 L11,6 L1,11 z" fill="#fff" stroke="{LINE}" stroke-width="1.2"/></marker>
</defs>"""


def svg(w, h, body):
    return (f'<svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg" '
            f'font-family="Segoe UI, Arial, sans-serif">{DEFS}{body}</svg>')


def text(x, y, s, size=12, weight=400, color=INK, anchor="middle", italic=False):
    st = ' font-style="italic"' if italic else ""
    return (f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}"{st}>{escape(s)}</text>')


def box(x, y, w, h, title, sub=None, fill="#fff", stroke=LINE, rx=7, tsize=12.5, ssize=10.5):
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
           f'stroke="{stroke}" stroke-width="1.2"/>']
    lines = sub if isinstance(sub, list) else ([sub] if sub else [])
    total = 15 + 13 * len(lines)
    ty = y + h / 2 - total / 2 + 12
    out.append(text(x + w / 2, ty, title, tsize, 600))
    for i, s in enumerate(lines):
        out.append(text(x + w / 2, ty + 15 + 13 * i, s, ssize, 400, MUTED))
    return "".join(out)


def region(x, y, w, h, title, fill, dash=False):
    d = ' stroke-dasharray="6 4"' if dash else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" '
            f'stroke="#9fb8c8" stroke-width="1.3"{d}/>' + text(x + 14, y + 20, title, 12, 700, TEAL, "start"))


def arrow(x1, y1, x2, y2, label=None, dash=False, lx=None, ly=None, size=10.5, color=MUTED,
          head="ah", anchor="middle"):
    d = ' stroke-dasharray="5 4"' if dash else ""
    m = f' marker-end="url(#{head})"' if head else ""
    out = f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{LINE}" stroke-width="1.3"{d}{m}/>'
    if label:
        lx = (x1 + x2) / 2 if lx is None else lx
        ly = (y1 + y2) / 2 - 5 if ly is None else ly
        out += text(lx, ly, label, size, 400, color, anchor)
    return out


def path(d, dash=False, head="ah"):
    da = ' stroke-dasharray="5 4"' if dash else ""
    m = f' marker-end="url(#{head})"' if head else ""
    return f'<path d="{d}" fill="none" stroke="{LINE}" stroke-width="1.3"{da}{m}/>'


# ---------------------------------------------------------------------------
# Figure 1 -- final architecture
# ---------------------------------------------------------------------------

def architecture():
    b = []
    b.append(region(10, 10, 980, 250, "BROWSER  |  WAM extension (Manifest V3) — every check starts here", FILL["browser"]))
    b.append(box(30, 50, 140, 62, "Web page", ["any http/https site"], "#fff"))
    b.append(box(205, 50, 175, 62, "Page Scanner", ["content.js: booleans, counts,", "hostname — never values"], "#fff"))
    b.append(box(415, 50, 185, 62, "Background Coordinator", ["background.js (service worker)"], "#fff"))
    b.append(box(640, 40, 330, 82, "Local engine — wam-local.js", ["Privacy summary + 7 offline rules", "protected webmail = limited mode", "decides most pages with no network"], FILL["local"]))
    b.append(arrow(170, 81, 203, 81))
    b.append(arrow(380, 81, 413, 81))
    b.append(arrow(600, 81, 638, 81))
    b.append(box(30, 165, 205, 70, "Popup + toolbar badge", ["popup.html / popup.js", "verdict, findings, advice, settings"], FILL["ui"]))
    b.append(box(270, 165, 210, 70, "Browser storage", ["settings & paused sites (local)", "per-tab verdict (session)"], "#fff"))
    b.append(box(515, 165, 215, 70, "Client allow-list", ["backendPayload(): 10 approved keys", "unclear logins only"], FILL["guard"]))
    b.append(arrow(470, 112, 380, 163, "save verdict", lx=400, ly=140, size=9.5))
    b.append(arrow(272, 200, 237, 200))
    b.append(arrow(530, 112, 590, 163))
    b.append(text(857, 175, "AI is only consulted when local", 10.5, 400, MUTED))
    b.append(text(857, 190, "rules find nothing on an HTTPS", 10.5, 400, MUTED))
    b.append(text(857, 205, "login page and the site is not", 10.5, 400, MUTED))
    b.append(text(857, 220, "protected webmail.", 10.5, 400, MUTED))
    # network
    b.append(arrow(622, 235, 622, 318, None))
    b.append(text(632, 276, "HTTP POST /analyze  (JSON, allow-listed signals)", 10.5, 600, INK, "start"))
    b.append(path("M 560 318 L 560 290 L 300 290 L 300 237", dash=True))
    b.append(text(310, 284, "verdict JSON: level, source, findings, explanation", 10.5, 400, MUTED, "start"))
    # server
    b.append(region(10, 320, 980, 290, "HOMELAB SERVER  |  Docker on the team's LAN (Nginx → Gunicorn/Flask → MariaDB)", FILL["server"]))
    b.append(box(30, 360, 150, 66, "Nginx", ["reverse proxy", "/wam/ → backend:5000"], "#fff"))
    b.append(box(215, 360, 190, 66, "Flask API Gateway", ["app.py: JSON + allow-list", "personal fields → 400"], "#fff"))
    b.append(box(440, 360, 175, 66, "AnalysisService", ["local-first pipeline"], "#fff"))
    b.append(box(650, 350, 320, 86, "PrivacyGuard + ThreatAnalyzer", ["hostname → look-alike / nesting flags,", "then discarded; SafeFeatureSummary;", "same rules as the browser + hostname rules"], FILL["guard"]))
    b.append(arrow(180, 393, 213, 393))
    b.append(arrow(405, 393, 438, 393))
    b.append(arrow(615, 393, 648, 393))
    b.append(box(440, 470, 175, 66, "AIBudgetManager", ["daily cap (0 = off) + cache"], FILL["ai"]))
    b.append(box(650, 470, 160, 66, "GeminiClient", ["google-genai SDK", "20 s, 1 attempt"], FILL["ai"]))
    b.append(box(845, 470, 125, 66, "Google Gemini", ["safe flags only,", "no hostname"], "#fff", stroke="#c98a2b"))
    b.append(arrow(527, 426, 527, 468))
    b.append(arrow(615, 503, 648, 503))
    b.append(arrow(810, 503, 843, 503))
    b.append(box(215, 470, 190, 66, "Repository", ["MariaDB, or in-memory", "fallback if unreachable"], "#fff"))
    b.append(box(215, 556, 190, 44, "MariaDB", ["rules + anonymous daily counts"], FILL["db"], tsize=11.5, ssize=9.5))
    b.append(arrow(310, 426, 310, 468, "count result source", lx=320, ly=452, size=9.5, anchor="start"))
    b.append(arrow(310, 536, 310, 554))
    b.append(text(30, 500, "Failure paths:", 10.5, 700, INK, "start"))
    b.append(text(30, 516, "AI error / quota →", 10, 400, MUTED, "start"))
    b.append(text(30, 530, "  'unclear', local-only", 10, 400, MUTED, "start"))
    b.append(text(30, 548, "backend down →", 10, 400, MUTED, "start"))
    b.append(text(30, 562, "  browser keeps local verdict", 10, 400, MUTED, "start"))
    b.append(text(690, 590, "No typed values, page text, full URLs or e-mail content are collected or sent.", 10.5, 600, "#2e7d4f"))
    return svg(1000, 620, "".join(b))


# ---------------------------------------------------------------------------
# Figure 2 -- layered view
# ---------------------------------------------------------------------------

def layers():
    rows = [
        ("Presentation", "popup.html / popup.js / popup.css, toolbar badge", FILL["ui"]),
        ("Monitoring & privacy", "content.js (Page Scanner), background.js (coordinator), client allow-list", FILL["browser"]),
        ("Analysis (local)", "wam-local.js in the browser · privacy_guard.py + threat_rules.py on the server", FILL["local"]),
        ("Service / integration", "app.py (gateway) · analysis_service.py · ai_budget.py · ai_client.py → Gemini", FILL["ai"]),
        ("Data", "chrome.storage (settings, per-tab verdicts) · repository.py → MariaDB / in-memory", FILL["db"]),
    ]
    b = []
    for i, (name, desc, fill) in enumerate(rows):
        y = 10 + i * 52
        b.append(f'<rect x="10" y="{y}" width="980" height="44" rx="7" fill="{fill}" stroke="#9fb8c8"/>')
        b.append(text(24, y + 27, name, 13, 700, TEAL, "start"))
        b.append(text(240, y + 27, desc, 12, 400, INK, "start"))
    return svg(1000, 272, "".join(b))


# ---------------------------------------------------------------------------
# Figure 3 -- UML use case
# ---------------------------------------------------------------------------

def actor(x, y, name):
    return (f'<circle cx="{x}" cy="{y}" r="11" fill="#fff" stroke="{INK}" stroke-width="1.4"/>'
            f'<line x1="{x}" y1="{y+11}" x2="{x}" y2="{y+45}" stroke="{INK}" stroke-width="1.4"/>'
            f'<line x1="{x-18}" y1="{y+24}" x2="{x+18}" y2="{y+24}" stroke="{INK}" stroke-width="1.4"/>'
            f'<line x1="{x}" y1="{y+45}" x2="{x-15}" y2="{y+70}" stroke="{INK}" stroke-width="1.4"/>'
            f'<line x1="{x}" y1="{y+45}" x2="{x+15}" y2="{y+70}" stroke="{INK}" stroke-width="1.4"/>'
            + text(x, y + 88, name, 12, 600))


def uc(cx, cy, label, rx=118, ry=24, fill="#fff"):
    lines = label.split("\n")
    out = f'<ellipse cx="{cx}" cy="{cy}" rx="{rx}" ry="{ry}" fill="{fill}" stroke="{TEAL}" stroke-width="1.5"/>'
    for i, s in enumerate(lines):
        out += text(cx, cy + 4 - 7 * (len(lines) - 1) + 14 * i, s, 11.5)
    return out


def use_case():
    b = [f'<rect x="150" y="10" width="640" height="590" fill="none" stroke="{INK}" stroke-width="1.4"/>',
         text(470, 32, "WAM Agent (system boundary)", 14, 700)]
    b.append(actor(60, 220, "Browser user"))
    b.append(actor(885, 185, "Web browser"))
    b.append(actor(885, 445, "Google Gemini"))
    cases = {
        "browse": (330, 85, "Browse a page\n(automatic scan)"),
        "status": (330, 165, "View current page status"),
        "warn": (330, 245, "Receive risk warning\n(badge + popup)"),
        "details": (330, 325, "Read findings and advice"),
        "pause": (330, 405, "Pause / resume WAM\non this site"),
        "settings": (330, 485, "Change settings\n(monitoring, backend URL)"),
        "rescan": (330, 552, "Re-scan page"),
        "protected": (640, 105, "Protected webmail mode"),
        "check": (640, 235, "Check page structure\nwith local rules"),
        "server": (640, 365, "Server check of an unclear\nlogin (hostname rules)"),
        "ai": (640, 495, "Optional AI advice"),
    }
    for k, (x, y, label) in cases.items():
        fill = FILL["local"] if k in ("check", "protected", "server") else (FILL["ai"] if k == "ai" else "#fff")
        b.append(uc(x, y, label, rx=112 if k in ("browse", "status", "warn", "details", "pause", "settings", "rescan") else 128, fill=fill))
    for k in ("browse", "status", "warn", "details", "pause", "settings", "rescan"):
        x, y, _ = cases[k]
        b.append(arrow(80, 262, x - 112, y, head=None))
    b.append(arrow(866, 228, 768, 235, head=None))
    b.append(arrow(866, 488, 768, 497, head=None))
    b.append(arrow(442, 85, 524, 222, "«include»", dash=True, head="ao", lx=470, ly=140))
    b.append(arrow(640, 129, 640, 209, "«extend» [exact webmail host]", dash=True, head="ao", lx=650, ly=172, anchor="start"))
    b.append(arrow(640, 341, 640, 261, "«extend» [HTTPS login, no local finding]", dash=True, head="ao", lx=650, ly=304, anchor="start"))
    b.append(arrow(640, 471, 640, 391, "«extend» [AI key set, quota left]", dash=True, head="ao", lx=650, ly=434, anchor="start"))
    b.append(text(470, 592, "WAM only advises: it never blocks a page, submits a form, or reads typed values.", 10.5, 400, MUTED))
    return svg(960, 610, "".join(b))


# ---------------------------------------------------------------------------
# Figure 4 -- UML class diagram (final code)
# ---------------------------------------------------------------------------

def cls(x, y, w, name, attrs, methods, stereo=None, fill="#fff"):
    head = 24 + (14 if stereo else 0)
    h = head + 8 + 14 * len(attrs) + 8 + 14 * len(methods) + 6
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="{INK}" stroke-width="1.2"/>']
    ty = y + 17
    if stereo:
        out.append(text(x + w / 2, ty, f"«{stereo}»", 10, 400, MUTED, italic=True))
        ty += 14
    out.append(text(x + w / 2, ty, name, 12.5, 700))
    yy = y + head
    out.append(f'<line x1="{x}" y1="{yy}" x2="{x+w}" y2="{yy}" stroke="{INK}"/>')
    for i, a in enumerate(attrs):
        out.append(text(x + 7, yy + 16 + 14 * i, a, 10.3, 400, INK, "start"))
    yy2 = yy + 8 + 14 * len(attrs) + 4
    out.append(f'<line x1="{x}" y1="{yy2}" x2="{x+w}" y2="{yy2}" stroke="{INK}"/>')
    for i, m in enumerate(methods):
        out.append(text(x + 7, yy2 + 16 + 14 * i, m, 10.3, 400, INK, "start"))
    return "".join(out), h


def class_diagram():
    b = []
    C = {}

    def add(key, *a, **k):
        s, h = cls(*a, **k)
        b.append(s)
        C[key] = (a[0], a[1], a[2], h)

    add("content", 10, 10, 215, "PageScanner", ["(content.js)"], ["+ scanPage(): RawSignals", "+ sendScan(): void"], "browser module", FILL["browser"])
    add("bg", 265, 10, 235, "BackgroundCoordinator", ["(background.js)", "- pendingScans: Map<tab, Abort>"], ["+ handleScan(signals, tab)", "+ backendPayload(signals): dict", "+ askBackend(url, payload)"], "browser module", FILL["browser"])
    add("local", 540, 10, 225, "WamLocal", ["(wam-local.js)", "+ PROTECTED_EMAIL_HOSTS"], ["+ buildSafeSummary(raw)", "+ analyzeLocal(summary)"], "browser module", FILL["local"])
    add("popup", 805, 10, 185, "Popup", ["(popup.js)"], ["+ render(verdict, settings)", "+ rescan(): void"], "browser module", FILL["ui"])

    add("gw", 10, 225, 215, "FlaskGateway", ["(app.py)"], ["+ create_app(service, repo)", "POST /analyze  GET /rules", "GET /stats  GET /health"], "server module")
    add("svc", 265, 225, 235, "AnalysisService", ["- guard, analyzer, budget, ai"], ["+ analyze_raw(raw): AnalysisResult", "+ analyze_summary(s)", "- _local_only(verdict, note)"])
    add("guard", 540, 225, 225, "PrivacyGuard", ["ALLOWED_INPUT_FIELDS (10)", "PERSONAL_FIELDS (15)"], ["+ build_safe_summary(raw)", "is_protected_email_host(h)"])
    add("sum", 805, 225, 185, "SafeFeatureSummary", ["13 bool/int/category fields", "(no hostname, no text)"], ["+ to_ai_payload(): dict", "+ cache_key(): str"], "dataclass", FILL["guard"])

    add("repo", 10, 420, 215, "ThreatRepository", [], ["+ get_rules(): list", "+ increment_counter(name)", "+ get_counts(): dict"], "interface")
    add("budget", 265, 420, 235, "AIBudgetManager", ["+ daily_limit: int (0 = no limit)", "- _count_by_day, - _cache"], ["+ reserve_call(): bool", "+ cache_get(key) / cache_put()"])
    add("ta", 540, 420, 225, "ThreatAnalyzer", [], ["+ analyze(summary): ThreatResult"])
    add("tr", 805, 420, 185, "ThreatResult", ["+ level: str", "+ needs_ai: bool"], [], "dataclass")

    add("mem", 10, 590, 100, "InMemory…", [], [], None)
    add("maria", 120, 590, 105, "MariaDB…", [], [], None)
    add("gem", 265, 590, 235, "GeminiClient", ["+ model: str", "+ enabled: bool"], ["+ explain(safe_payload): str", "raises AIUnavailableError"])
    add("res", 540, 590, 225, "AnalysisResult", ["level, source, explanation, note"], ["+ to_dict(): dict"], "dataclass")
    add("tf", 805, 590, 185, "ThreatFinding", ["code, level, message, advice"], [], "dataclass")

    def mid(k, side):
        x, y, w, h = C[k]
        return {"l": (x, y + h / 2), "r": (x + w, y + h / 2), "t": (x + w / 2, y), "b": (x + w / 2, y + h)}[side]

    def rel(a, sa, b_, sb, label=None, m1=None, m2=None, dash=False, head="ao", tail=None):
        (x1, y1), (x2, y2) = mid(a, sa), mid(b_, sb)
        t = f' marker-start="url(#{tail})"' if tail else ""
        d = ' stroke-dasharray="5 4"' if dash else ""
        hd = f' marker-end="url(#{head})"' if head else ""
        b.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{LINE}" stroke-width="1.2"{d}{hd}{t}/>')
        horizontal = abs(y2 - y1) < abs(x2 - x1)
        if label:
            if horizontal:
                b.append(text((x1 + x2) / 2, y1 + 15, label, 9.2, 400, MUTED))
            else:
                b.append(text(x1 + 6, (y1 + y2) / 2 + 4, label, 9.8, 400, MUTED, "start"))
        if horizontal:
            if m1:
                b.append(text(x1 + 5, y1 - 5, m1, 9.8, 600, TEAL, "start"))
            if m2:
                b.append(text(x2 - 5, y2 - 5, m2, 9.8, 600, TEAL, "end"))
        else:
            if m1:
                b.append(text(x1 + 6, y1 + 14, m1, 9.8, 600, TEAL, "start"))
            if m2:
                b.append(text(x2 + 6, y2 - 6, m2, 9.8, 600, TEAL, "start"))

    def route(d, label=None, lx=0, ly=0, dash=False, tail=None, anchor="start"):
        t = f' marker-start="url(#{tail})"' if tail else ""
        da = ' stroke-dasharray="5 4"' if dash else ""
        b.append(f'<path d="{d}" fill="none" stroke="{LINE}" stroke-width="1.2"{da}{t} marker-end="url(#ao)"/>')
        if label:
            b.append(text(lx, ly, label, 9.8, 400, MUTED, anchor))

    rel("content", "r", "bg", "l", None, "1", "1")
    rel("bg", "r", "local", "l", None, "1", "1")
    rel("local", "r", "popup", "l", None, dash=True)
    b.append(text(245, 112, "scan msg", 9.2, 400, MUTED))
    b.append(text(520, 112, "uses", 9.2, 400, MUTED))
    b.append(text(785, 112, "uses", 9.2, 400, MUTED))
    rel("bg", "b", "svc", "t", "HTTP POST /analyze (0..1 per scan)", dash=True)
    rel("gw", "r", "svc", "l", None, "1", "1", tail="dia")
    rel("svc", "r", "guard", "l", None, "1", "1", tail="dia")
    rel("guard", "r", "sum", "l", None, "1", "0..*")
    b.append(text(785, 300, "creates", 9.2, 400, MUTED))
    rel("gw", "b", "repo", "t", "uses", "1", "1")
    rel("svc", "b", "budget", "t", None, "1", "1", tail="dia")
    route("M 500 290 H 515 V 450 H 538", "1", 522, 444, tail="dia")
    route("M 500 312 H 528 V 634 H 538", "returns", 532, 600, dash=True)
    route("M 265 305 H 245 V 640 H 263", "ai 0..1", 250, 575, tail="dia")
    rel("ta", "r", "tr", "l", None, "1", "1")
    b.append(text(785, 478, "creates", 9.2, 400, MUTED))
    rel("tr", "b", "tf", "t", "findings", "1", "0..*", tail="dia")
    b.append(f'<line x1="60" y1="590" x2="80" y2="{C["repo"][1]+C["repo"][3]}" stroke="{LINE}" stroke-dasharray="5 4" marker-end="url(#tri)"/>')
    b.append(f'<line x1="172" y1="590" x2="150" y2="{C["repo"][1]+C["repo"][3]}" stroke="{LINE}" stroke-dasharray="5 4" marker-end="url(#tri)"/>')
    return svg(1000, 705, "".join(b))


# ---------------------------------------------------------------------------
# Figure 5 -- UML sequence diagram
# ---------------------------------------------------------------------------

def sequence():
    lanes = ["User", "Page Scanner", "Background", "WamLocal", "Popup / badge",
             "Flask Gateway", "AnalysisService", "Budget / cache", "Gemini"]
    xs = [55 + i * 111 for i in range(len(lanes))]
    H = 900
    b = []
    for x, name in zip(xs, lanes):
        b.append(f'<rect x="{x-50}" y="8" width="100" height="32" rx="5" fill="{FILL["net"]}" stroke="{LINE}"/>')
        b.append(text(x, 29, name, 11.2, 700))
        b.append(f'<line x1="{x}" y1="40" x2="{x}" y2="{H-30}" stroke="#9fb0c0" stroke-dasharray="4 4"/>')
    y = [62]

    def msg(a, c, label, ret=False, step=30):
        x1, x2 = xs[a], xs[c]
        if a == c:
            b.append(path(f"M {x1} {y[0]} h 30 v 14 h -28", dash=ret))
            b.append(text(x1 + 36, y[0] + 11, label, 10.2, 400, INK, "start"))
            y[0] += step + 8
            return
        b.append(arrow(x1, y[0], x2 + (-2 if x2 > x1 else 2), y[0], dash=ret))
        b.append(text((x1 + x2) / 2, y[0] - 5, label, 10.2, 400, INK))
        y[0] += step

    def frame(top, bottom, label, guards):
        b.append(f'<rect x="150" y="{top}" width="{xs[-1]+55-150}" height="{bottom-top}" fill="none" stroke="{INK}" stroke-width="1.1"/>')
        b.append(f'<path d="M150 {top} h46 v14 l-7 7 h-39 z" fill="#fff" stroke="{INK}"/>')
        b.append(text(170, top + 15, label, 10.5, 700))
        for gy, g, sep in guards:
            if sep:
                b.append(f'<line x1="150" y1="{gy}" x2="{xs[-1]+55}" y2="{gy}" stroke="{INK}" stroke-dasharray="6 4"/>')
            b.append(text(206 if not sep else 158, gy + 14, g, 10.2, 700, TEAL, "start"))

    msg(0, 1, "1 open web page")
    msg(1, 2, "2 scan: booleans, link count, hostname")
    msg(2, 3, "3 buildSafeSummary() + analyzeLocal()")
    msg(3, 2, "4 local verdict {level, findings, needsAi}", ret=True)
    top = y[0]
    y[0] += 22
    msg(2, 4, "5 store verdict, set badge (no network)")
    g2 = y[0]
    y[0] += 28
    msg(2, 4, "6 show local 'unclear' verdict immediately")
    msg(2, 5, "7 POST /analyze (allow-listed signals)")
    msg(5, 5, "8 validate: personal / unknown key → 400")
    msg(5, 6, "9 analyze_raw(signals)")
    msg(6, 6, "10 PrivacyGuard: hostname → flags, drop it; rules")
    msg(6, 7, "11 cache_get(key) / reserve_call()")
    msg(7, 6, "12 hit, slot granted, or limit reached", ret=True)
    msg(6, 8, "13 explain(safe flags, no hostname)")
    msg(8, 6, "14 advice text, or AIUnavailableError", ret=True)
    msg(6, 5, "15 AnalysisResult (level kept, source ai / local-only)", ret=True)
    msg(5, 2, "16 200 verdict JSON", ret=True)
    msg(2, 4, "17 update verdict, badge, 'AI note'")
    g3 = y[0]
    y[0] += 28
    msg(2, 4, "18 fetch fails / 25 s timeout → keep local, 'local checks only'")
    bottom = y[0] - 6
    frame(top - 10, bottom, "alt", [
        (top - 10, "[protected webmail, or a local rule fired]", False),
        (g2 - 10, "[HTTPS login, no local finding → unclear, not protected]", True),
        (g3 - 10, "[backend unreachable]", True)])
    y[0] = bottom + 30
    msg(0, 4, "19 open popup: status, findings, advice; may pause or re-scan")
    b.append(text(500, y[0] + 8, "Typed values, page text, full URLs and e-mail content never appear in any message.", 10.5, 600, "#2e7d4f"))
    return svg(1000, y[0] + 20, "".join(b))
