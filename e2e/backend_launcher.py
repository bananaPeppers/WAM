# ============================================================================
# Written by: Samip Kafle
# Date: Fri Dec 04 2026
# Description: Starts the REAL WAM Flask gateway for end-to-end system tests.
#              Only the Gemini network call is replaced (by a deterministic
#              stand-in), and every /analyze body the extension sends is
#              recorded so the tests can prove what left the browser.
# ============================================================================

"""Test-only launcher for the WAM backend.

Usage:  python e2e/backend_launcher.py [--port 5000] [--log e2e/out/requests.jsonl]

* Uses the production ``create_app`` / ``build_default_service`` wiring with an
  in-memory repository.
* ``WAM_GEMINI_API_KEY`` is set to a dummy value and ``google.genai`` is
  replaced by a stand-in module, so the real GeminiClient code path runs but
  no request goes to Google. A test-only route ``POST /__e2e/gemini`` switches
  the stand-in between ``ok`` (returns advice) and ``error`` (HTTP 503).
* Every raw /analyze request body is appended to the JSONL log.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.join(os.path.dirname(HERE), "backend")
sys.path.insert(0, BACKEND)

STATE = {"mode": "ok", "calls": 0}
AI_TEXT = ("A sign-in form passed WAM's basic checks. Before typing your "
           "password, confirm the address bar shows the exact site you expect.")


class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _APIError(Exception):
    def __init__(self, code):
        super().__init__("stand-in provider error")
        self.code = code


class _Models:
    def generate_content(self, model=None, contents=None, config=None):
        STATE["calls"] += 1
        if STATE["mode"] == "error":
            raise _APIError(503)
        return _Obj(text=AI_TEXT)


class _Client:
    def __init__(self, **_kw):
        self.models = _Models()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def install_gemini_stand_in() -> None:
    genai = types.ModuleType("google.genai")
    errors = types.ModuleType("google.genai.errors")
    typ = types.ModuleType("google.genai.types")
    genai.Client = _Client
    errors.APIError = _APIError
    typ.HttpOptions = lambda **kw: _Obj(**kw)
    typ.HttpRetryOptions = lambda **kw: _Obj(**kw)
    typ.GenerateContentConfig = lambda **kw: _Obj(**kw)
    genai.errors, genai.types = errors, typ
    google = types.ModuleType("google")
    google.genai = genai
    sys.modules.update({"google": google, "google.genai": genai,
                        "google.genai.errors": errors, "google.genai.types": typ})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--log", default=os.path.join(HERE, "out", "requests.jsonl"))
    parser.add_argument("--no-ai", action="store_true", help="run without any AI key")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    open(args.log, "w").close()

    os.environ.pop("WAM_DB_HOST", None)
    if args.no_ai:
        os.environ.pop("WAM_GEMINI_API_KEY", None)
    else:
        os.environ["WAM_GEMINI_API_KEY"] = "e2e-dummy-key"
        install_gemini_stand_in()

    from flask import jsonify, request  # noqa: E402
    from app import create_app  # noqa: E402
    from repository import InMemoryThreatRepository  # noqa: E402

    app = create_app(repository=InMemoryThreatRepository())

    @app.before_request
    def record_analyze_body():
        if request.path == "/analyze":
            with open(args.log, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"body": request.get_data(as_text=True)}) + "\n")

    @app.post("/__e2e/gemini")
    def set_gemini_mode():
        STATE["mode"] = (request.get_json(silent=True) or {}).get("mode", "ok")
        return jsonify(STATE)

    @app.get("/__e2e/gemini")
    def get_gemini_state():
        return jsonify(STATE)

    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
