# Sentinel — Ethical Hacking Assistant

An **authorised-assessment console** for penetration testers and blue teams:
scope-gated recon, web auditing, log/secret analysis, reviewed Python
generation, and client-ready reports.

It is not a "do anything" hacker bot. Three independent controls make that
structural rather than a prompt:

1. **Authorisation gate** — no host enters scope without a written-authorisation
   attestation. Private/loopback/link-local/metadata addresses are rejected
   outright.
2. **Runtime scope guard** — generated or uploaded Python runs with a socket
   interceptor that only permits connections to in-scope hosts, even if the
   code was written by an LLM.
3. **Policy review** — scripts are statically checked for malware, shells,
   credential theft, DoS, phishing and worm behaviour before they can be saved
   or executed.

Every scope change, tool call and script run is appended to
`workspace/runs.jsonl`.

---

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python app.py
```

The console prints an **audit token** at startup (also stored in
`workspace/.audit_token`). Open <http://localhost:8080>, click **Locked** in the
top bar and paste it. Without the token every mutating endpoint returns `401`.

| Env var | Purpose |
|---|---|
| `PORT` | HTTP port (default `8080`) |
| `SENTINEL_TOKEN` | Fixed audit token instead of a generated one |
| `SENTINEL_AUTO_LOGIN=1` | Let the console unlock itself (trusted preview only) |
| `GROQ_API_KEY` | Optional LLM drafting; offline engine is used when unset |
| `SENTINEL_GUARD=0` | Disable the runtime guard (**never** in real use) |
| `SENTINEL_WORKSPACE` | Alternative workspace directory |

---

## Workflow

1. **Scope** — add the host, its port allow-list and the authorisation
   reference (SOW/ticket). Tick the attestation. The host is resolved and every
   address is policy-checked.
2. **Assistant** — natural-language requests route to registered tools. Try
   *"DNS posture for scanme.nmap.org"*, *"TLS audit example.com"* or *"write a
   log parser script"*.
3. **Toolkit** — 14 tools across recon, web, blue-team, crypto and code review.
4. **Python lab** — load a template, review, save, run. Output is streamed back
   with an exit code.
5. **Findings → Reports** — collect findings and export a markdown report with
   severity tables, evidence and remediation.

---

## Tools

| Tool | Scope needed | What it does |
|---|---|---|
| `dns_lookup` | target | A/AAAA/CNAME/MX/TXT/NS/SOA + SPF/DMARC posture |
| `port_scan` | target | TCP connect scan, authorised ports only |
| `tls_audit` | target | TLS version, cipher, chain, expiry |
| `http_headers` | target | OWASP secure headers, cookie flags, banners |
| `reverse_dns` | target IP | PTR lookup |
| `web_recon` | target | Sensitive-path discovery (`.git`, `.env`, `security.txt`, admin) |
| `link_crawl` | target | Same-origin link enumeration |
| `xss_check` | target | Single-request reflection test (no payload execution) |
| `python_review` | local | Injection/secret/unsafe-call review |
| `secret_scan` | local | AWS/GitHub/Slack/Stripe keys, private keys, JWTs |
| `log_triage` | local | Auth failures, SQLi, traversal, scanner traffic, top IPs |
| `password_strength` | local | Entropy estimate + common-password check |
| `hash_text` | local | MD5/SHA-1/SHA-256/SHA-512 |
| `diff_scan` | local | Config diff with risky-addition detection |

## API additions

| Endpoint | Purpose |
|---|---|
| `POST /api/software/build` | Generate a project from a natural-language request |
| `GET/POST /api/projects` | List / create projects in the workspace |
| `GET /api/projects/<name>.zip` | Download a project as a ZIP |
| `POST /api/tts` | Bengali neural speech (device voice is the client fallback) |
| `GET /manifest.webmanifest` | PWA manifest |
| `GET /sw.js` | Offline service worker |

Each finding carries a severity, evidence and a remediation mapped to
OWASP/PTES/NIST/CIS.

---

## Refusals

Requests for malware, ransomware, keyloggers, credential theft, phishing kits,
DoS/flooding, reverse shells and exploit payloads are refused with the
defensive equivalent offered instead. This applies to the LLM path *and* the
offline path *and* the save/run endpoints — a blocked script never reaches disk.

---

## Architecture

```
app.py                     Flask routes, auth decorator, scope store
sentinel/
  config.py                paths, token, feature flags
  scope.py                 authorisation gate + policy (DNS/IP checks, 100-port cap)
  policy.py                static Python review (block/warn rules, AST syntax gate)
  runner.py                subprocess runner with guard bootstrap + timeout
  guard/sitecustomize.py   socket interceptor: scope-only egress
  assistant.py             LLM tool loop + offline intent router
  tools.py                 tool registry (schemas + scope enforcement + audit)
  templates.py             8 reviewed Python templates
  toolkit/net.py           DNS, port scan, TLS, headers, PTR
  toolkit/web.py           path discovery, reflection check, crawl
  toolkit/analysis.py      code review, secrets, logs, hashing, diffs
  audit.py                 append-only runs log + markdown reports
  envcheck.py              transparent-proxy detection
  static/index.html        single-page console
legacy/zara/               previous Zara chat app (archived)
workspace/                 runtime state (git-ignored)
```

### Scope guard internals

`runner.py` launches the script via a bootstrap that loads
`sentinel/guard/sitecustomize.py` by path, then wraps
`socket.socket.connect`, `connect_ex` and `socket.create_connection`. A
connection is allowed only if the host (or its literal IP) is on the engagement
list; anything else raises `PermissionError` and is logged to the run's
`guard.log`.

---

## 📱 Phone / Android APK

Sentinel is a **PWA** (installable web app) *and* ships a native Android wrapper.

### Fastest: install as an app from the browser

1. Open your Sentinel URL in Chrome on the phone.
2. Menu (⋮) → **Add to Home screen** (an in-app banner also prompts you).
3. Launches full-screen, works offline for the shell, tag-along 🔊 button reads
   answers aloud in Bengali.

### APK from GitHub (no Android Studio)

`.github/workflows/build-apk.yml` builds a debug APK on GitHub's runners:

1. Repo → **Actions** → **Build Android APK** → **Run workflow**.
2. Download the artifact **sentinel-debug-apk** → unzip → `app-debug.apk`.
3. Copy to your phone and install (allow *Install unknown apps* for the file manager).

Tagging a version (`git tag v1.0.0 && git push --tags`) also attaches the APK to
the GitHub Release automatically.

The APK is a Capacitor native shell (`mobile/www/`, `capacitor.config.json`,
`android/`). On first launch it asks for your Sentinel server URL, saves it, and
loads the console — one codebase, and the scope/guard logic stays on the server
where it can't be bypassed by unpacking the APK.

### Backend options for the phone

- Same Wi-Fi as your laptop: `http://192.168.x.x:8080`
- Public: deploy to Render/Railway/VPS and use the HTTPS URL (recommended)
- The debug APK allows cleartext HTTP for LAN testing; release builds do not.

## 🛠 Software Factory — 18 project types, one prompt

Ask in English or Bangla; Sentinel generates a complete, runnable project and
hands you a ZIP. Every project ships `README.md`, `COMPLIANCE.md`, `.gitignore`,
`LICENSE`, `requirements.txt`, `Dockerfile`, `docker-compose.yml`, `Makefile`,
`.github/workflows/ci.yml`, and a real test suite.

| # | Type | You get | Example prompt |
|---|------|---------|----------------|
| 1 | Full-stack web app | Flask + SQLite, login, CSV export | "shop app with login" |
| 2 | REST API | CRUD endpoints, tests, Docker | "REST API for invoices" |
| 3 | CLI tool | argparse subcommands, dry-run | "command line tool" |
| 4 | Scraper | robots.txt checks, rate limit, caching | "scraper for prices" |
| 5 | Automation | file organiser, state file, dry-run | "organise my files" |
| 6 | Telegram bot | commands, polling, token via env | "telegram bot" |
| 7 | Desktop app | Tkinter GUI + SQLite | "desktop expense tracker" |
| 8 | Game | playable arcade loop | "snake game" |
| 9 | Data pipeline | CSV → summary.json + HTML report | "data pipeline with report" |
| 10 | PWA | manifest, service worker, offline | "installable mobile app" |
| 11 | Bengali voice app | Web Speech, bn-BD voices | "বাংলা ভয়েস অ্যাপ" |
| 12 | Python library | package layout, tests, pyproject | "python library" |
| 13 | Encryption tool | AES-GCM + HMAC fallback, tests | "encryption tool" |
| 14 | Password manager | scrypt/PBKDF2 vault, no plaintext | "password manager" |
| 15 | Monitor | uptime + content-change alerts | "uptime monitor" |
| 16 | Licence tool | issue/verify Ed25519 keys (your product) | "licence key generator" |
| 17 | Security scanner | refuses unscoped targets | "scan my own site" |
| 18 | OSINT lookup | DNS/whois, public records only | "osint dns tool" |

Tested end to end: all 18 archetypes generate, every generated `.py` parses and
passes policy review, and **17/17 runnable projects execute in a clean
environment** (GUI types are syntax-verified because CI has no `python3-tk`).

### "It feels illegal" — how that is handled

Sentinel does **not** refuse because a request sounds shady. Scrapers, scanners,
encryption tools and licence generators are ordinary software. Every generated
project carries a `COMPLIANCE.md` stamped with a lane:

- `safe` — normal software, no special duties.
- `grey` — legal *with conditions* (authorisation, ToS, rate limits, privacy).
  The checklist lists exactly what to confirm before shipping.

The decision stays with the operator, where it belongs. The only hard line is
**actual malware behaviour**, decided by inspecting what generated code *does* —
reverse shells, credential theft, mass in-place encryption, DDoS floods — never
by intent keywords. A request for something like ransomware receives the lawful
sibling tool (a self-owned encryption tool) instead of a refusal, so you are
never left empty-handed.

### API

```bash
curl -X POST localhost:8080/api/software/build \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"request":"make a shop app with login and csv export"}'

# one request -> one ZIP (what the UI's Download button calls)
curl -X POST localhost:8080/api/software/zip -o project.zip \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"request":"make a snake game"}'
```

## Honest limitations

- **Static review is not a sandbox.** It stops obvious offensive tooling, not a
  determined attacker. Keep the server trusted and the token private.
- **`port_scan` needs direct egress.** Behind a transparent proxy every port
  accepts (see `/api/env`); Sentinel detects this and marks results unreliable
  rather than reporting 65535 "open" ports.
- **Testing is read-only reconnaissance.** No exploitation, persistence,
  brute-force or denial-of-service is implemented — by design.
- Single-user console. Put it behind a VPN for team use; the audit token is the
  only authentication.

## Testing

```bash
python -m unittest discover -s tests -v
```
