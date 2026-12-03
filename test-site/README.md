<!-- ============================================================================
  Written by: Bhaskar Koirala
  Date: Wed Dec 02 2026
  Description: Reference for running the frontend demo pages and interpreting their expected verdicts.
  ============================================================================ -->

# WAM Test Lab

A small static site for exercising the WAM Agent browser extension. Each page
is built to trigger exactly one WAM check. `index.html` is the landing page
that links to them all.

Pure HTML/CSS/JS — no build step. The tiny `app.js` only shows the serving
protocol and blocks the demo forms from submitting; it does not change what the
extension sees.

## Run it

**Over HTTP (needed for the insecure-connection tests):**

```bash
cd test-site
python -m http.server 8000
# open http://localhost:8000
```

`http://localhost:8000` is HTTP as far as the extension is concerned, so the
`insecure_page` and `insecure_password_field` checks fire. You can also serve
it on your LAN over plain HTTP (e.g. through your homelab Nginx on an
`http://192.168.x.x:PORT` vhost).

**Over HTTPS (needed for the clean-login / AI and "safe" tests):**

Deploy the folder behind TLS — e.g. an HTTPS Nginx vhost on your homelab, or any
static host (Netlify, GitHub Pages, Cloudflare Pages). Over HTTPS the browser
reports a secure connection, so the HTTP-only tests no longer apply.

> There is no single protocol that shows every test. Serve over HTTP to see the
> insecure ones; serve over HTTPS to see the clean-login/AI and safe ones. The
> rest work either way.

## Before testing

1. Load/enable the WAM extension and set its **Backend URL** to your backend
   (e.g. `http://192.168.50.20:8080/wam`).
2. Open a test page, then click the **WAM Agent** toolbar icon. Use its
   **Re-scan page** button if a verdict looks stale.

## What each page tests

| Page | Expected finding | Level | Serving needed |
| --- | --- | --- | --- |
| `cross-origin-login.html` | `cross_origin_login_form` | danger | any |
| `cross-origin-form.html` | `cross_origin_form` | warning | any |
| `risky-download.html` | `risky_download_link` | warning | any |
| `qr-landing.html` | `qr_landing` | info | any (reach via home-page link) |
| `qr-login.html` | `qr_landing_login` | warning | any (reach via home-page link) |
| `insecure-password.html` | `insecure_password_field` | danger | **HTTP** |
| `insecure-page.html` | `insecure_page` | warning | **HTTP** |
| `clean-login.html` | unclear → backend/AI | unclear/ai | **HTTPS** |
| `safe-page.html` | none | safe | **HTTPS** |

### Notes
- **QR tests** only fire when the page is opened with **no referrer**. The
  landing-page cards use `rel="noreferrer"` to mimic a QR scan; each QR page
  shows the current referrer so you can confirm it's empty.
- **Hostname-based checks** (`lookalike_hostname`, `suspicious_hostname_nesting`,
  protected webmail) are decided by the backend from the real domain your
  browser loaded, so they can't be triggered from page content on a normal
  domain. They're listed on the landing page for reference only.
- All forms are inert — nothing is ever submitted or sent anywhere.
