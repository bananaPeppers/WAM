# WAM Agent — Web Activity Monitor

WAM Agent is a privacy-first browser safety helper. A browser extension checks
each page's **structure** (is it HTTPS? is there a password field? does a form
post to a different site?) and shows a plain-language warning. A small
**Flask** backend is a gateway for *optional* AI help and for shared,
anonymous data. WAM **warns only** — it never blocks pages, and it never
reads your passwords, messages, or other typed information.

---

## Repository layout

```
WAM/
├─ backend/                 Flask backend
│  ├─ url_utils.py          origin / HTTPS / hostname helpers (pure)
│  ├─ privacy_guard.py      builds the safe, non-personal signal summary
│  ├─ threat_rules.py       local threat rules
│  ├─ ai_budget.py          daily AI quota + result cache
│  ├─ analysis_service.py   the warning pipeline
│  ├─ app.py                Flask API gateway / entry point
│  ├─ ai_client.py          optional Gemini client (disabled without a key)
│  ├─ repository.py         shared storage (in-memory default / MariaDB)
│  ├─ settings.py           config + environment loading
│  ├─ config.example.py     copy to config.py for your self-hosted MariaDB
│  └─ tests/                backend regression + Assignment 5 component tests
├─ extension/               browser extension (Manifest V3, plain JavaScript)
│  ├─ tests/                Node tests for the browser local engine
│  ├─ manifest.json
│  ├─ content.js            page scanner (structure only, never reads values)
│  ├─ background.js         background worker + optional AI call
│  ├─ wam-local.js          shared local privacy guard + threat analyzer
│  ├─ popup.html / popup.js / popup.css   overview, warnings, settings
├─ e2e/                     end-to-end system tests (Playwright + real backend)
├─ test-site/               WAM Test Lab: one static page per check
├─ docs/                    final project report (PDF) and test evidence
├─ deploy/, Dockerfile, docker-compose.yml   homelab deployment
├─ requirements.txt         runtime dependencies
└─ requirements-test.txt    test-only dependencies
```

---

## Installation (Windows / PowerShell)

1. Get the code (final code is on the **`main`** branch):

   ```powershell
   git clone https://github.com/bananaPeppers/WAM.git
   cd WAM
   ```

2. Install Python 3 (3.10 or newer). Check it:

   ```powershell
   python --version
   ```

3. From the project folder, install the one required dependency (Flask):

   ```powershell
   python -m pip install -r requirements.txt
   ```

No database, API key, or internet connection is needed to run the system —
it falls back to in-memory storage and local-only checks.

---

## Running the backend server

```powershell
python backend\app.py
```

The gateway listens on `http://127.0.0.1:5000`. Endpoints:

| Method | Path       | Purpose                                            |
| ------ | ---------- | --------------------------------------------------- |
| POST   | `/analyze` | Analyze an approved, non-personal feature summary  |
| GET    | `/rules`   | Shared threat rules                                |
| GET    | `/stats`   | Anonymous daily usage counts                       |
| GET    | `/health`  | Health check                                       |

`/analyze` **rejects** any request that contains a personal field (e.g.
`password`, `email`, `page_text`) or any field outside the approved allow-list.

---

## Running the tests

All automated tests run offline. They need no API key, database, or internet
connection: Gemini and MariaDB are replaced at their network boundaries with
simulated responses and in-memory storage. Run every command from the
repository root.

Install the test dependencies (Python 3.10+, Node.js 18+ for step 2):

```powershell
python -m pip install -r requirements-test.txt
python -m playwright install chromium
```

1. **Backend tests** — the 39 regression tests plus the 18 Assignment 5
   backend component tests (57 in total):

   ```powershell
   python -m unittest discover -s backend\tests -v
   ```

   Only the Assignment 5 backend component tests (6 components x 3 cases):

   ```powershell
   python -m unittest discover -s backend\tests -p "test_components.py" -v
   ```

2. **Browser local engine component tests** (3 tests, no install needed):

   ```powershell
   node --test extension\tests\wam-local.test.js
   ```

   Steps 1 and 2 together are the 21 Assignment 5 component tests.

3. **End-to-end system tests** (16 scenarios). This loads the real extension
   into Chromium, browses the Test Lab pages and drives the real Flask
   backend with a simulated Gemini reply:

   ```powershell
   python e2e\run_system_tests.py
   ```

   Results go to `e2e/out/results.json` (git-ignored). The script also writes
   screenshots to `docs/report/evidence/`, which holds the evidence used in
   the final report.

---

<!-- ========================================================================
  extension/manifest.json reference (valid JSON has no comment syntax)
  Written by: Bhaskar Koirala
  Date: Wed Dec 02 2026
  Description: Registers background.js as the Manifest V3 worker,
  content.js as the page scanner, and popup.html as the toolbar action.
  The permissions enable browser storage and tab APIs. The host permissions
  authorize requests to the configured LAN and loopback backend origins.
  ======================================================================== -->

## Loading the browser extension (Chrome / Edge)

1. Start the backend (above) if you want the optional AI path.
2. Open `chrome://extensions`, turn on **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder.
4. Open any site and click the **WAM Agent** toolbar icon to see the overview,
   warnings, and settings. Try an `http://` page with a login form to see a
   danger warning.

The popup lets you enable/disable monitoring, pause WAM on the current site,
and set the backend URL.

---

## Using your self-hosted MariaDB (optional)

By default the backend uses in-memory storage, so it runs anywhere. To use your
own MariaDB server for the shared threat rules and anonymous counts:

```powershell
Copy-Item backend\config.example.py backend\config.py
```

Edit `backend\config.py` with your server's host, port, user, password, and
database. `config.py` is git-ignored. The backend creates its tables
automatically and, if the database is unreachable, falls back to in-memory
storage so the server still starts. Installing the driver:

```powershell
python -m pip install PyMySQL
```

(You can also provide the settings as environment variables: `WAM_DB_HOST`,
`WAM_DB_PORT`, `WAM_DB_USER`, `WAM_DB_PASSWORD`, `WAM_DB_NAME`.)

## Gemini on the homelab

The Docker image includes the Google Gen AI SDK. In the existing Ubuntu
deployment checkout, pull the update and edit the existing git-ignored `.env`.
Keep its database and network settings.

```bash
git pull --ff-only origin main
chmod 600 .env
nano .env
```

Set `WAM_GEMINI_API_KEY` to the key from Google AI Studio in that file.
`WAM_GEMINI_MODEL` defaults to `gemini-3.5-flash-lite`. `WAM_AI_DAILY_LIMIT`
defaults to `0`, which means **no daily limit**; set it to a positive number
(e.g. `5`) to cap attempts per day in the backend worker. Failed attempts
count toward a positive limit, and cached responses use no slot. The extension
has a separate per-install daily budget (`DEFAULT_BUDGET_LIMIT` in
`background.js`), also `0`/unlimited by default. A blank key keeps WAM in
local-only mode for ambiguous cases.

```bash
docker compose up -d --build --no-deps wam-backend
docker compose ps wam-backend
```

Reload the updated unpacked extension from Chrome or Edge's extensions page.
The extension shows the local result immediately and allows up to 12 seconds
for the backend response. The Gemini SDK uses an 8-second HTTP timeout and
one attempt per request.

### Tests

Run the default offline suite with mocked Gemini responses.

```bash
python -m pip install -r requirements-docker.txt
python -m unittest discover -s backend/tests -v
```

For an optional live test, use the existing LAN URL and send a synthetic,
ambiguous sign-in event through Flask. Run this after deploying, while the
backend has a free daily slot. The first response should have `source: "ai"`,
`level: "unclear"`, and a nonempty explanation. An identical second request
should return `source: "ai-cached"`. If the first response is already cached,
change the synthetic `link_count` and try again.

```bash
WAM_URL=http://192.168.50.20:8080/wam
curl -fsS --max-time 15 "$WAM_URL/health"
payload='{"event_type":"login_form","is_https":true,"has_password_field":true,"form_posts_cross_origin":false,"link_count":123}'
for attempt in 1 2; do
  curl -fsS --max-time 15 "$WAM_URL/analyze" \
    -H 'Content-Type: application/json' --data "$payload"
done
```

If you get `local-only`, read the response note and check
`docker compose logs --tail=50 wam-backend`. Gemini warnings include only a
generic failure message or an HTTP status code.

---

## Privacy design in one line

The Privacy Guard builds a fresh object with only approved, non-personal flags
(for example `has_password_field=true`, `is_https=false`), and the gateway
rejects anything else — so sensitive content is never collected in the first
place, not merely filtered out later.
