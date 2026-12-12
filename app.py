"""Sentinel — Ethical Hacking Assistant.

Endpoints
---------
GET  /                      -> single-page console
POST /api/unlock            -> exchange audit token for an in-memory session
GET  /api/status            -> scope/tool/llm status
GET  /api/scope             -> list authorised targets
POST /api/scope             -> add target (requires auth + attestation)
DEL  /api/scope/<host>      -> remove target
GET  /api/tools             -> tool catalogue
POST /api/tools/run         -> run a tool (requires auth + scope)
POST /api/chat              -> assistant chat
POST /api/scripts           -> save generated / uploaded python (reviewed)
GET  /api/scripts           -> list workspace scripts
GET  /api/scripts/<name>    -> fetch a script
POST /api/scripts/run       -> execute a script with the scope guard
DEL  /api/scripts/<name>    -> delete a script
GET  /api/templates         -> curated python templates
POST /api/reports           -> generate a markdown report from findings
GET  /api/reports           -> list reports
GET  /api/reports/<name>    -> download a report

All mutating endpoints require `Authorization: Bearer <audit token>` where the
token is printed once at startup. This keeps a random web visitor from using
your engagement scope.
"""
from __future__ import annotations

import os
import re
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory, Response
from flask_cors import CORS

from sentinel import audit, software, speech, templates
from sentinel import factory_build
from sentinel import factory as factory_mod
from sentinel.assistant import chat
from sentinel.config import (AUTO_LOGIN, PROJECTS_DIR, REPORTS_DIR, SCRIPTS_DIR, STATIC_DIR,
                             audit_token, ensure_dirs, llm_configured)
from sentinel.envcheck import probe as env_probe
from sentinel.policy import review
from sentinel.runner import run_script
from sentinel.scope import Scope, ScopeError
from sentinel.tools import public_tools, run_tool

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB

# CORS: the mobile/pages shell may live on another origin, but we do NOT want
# every website in the world able to drive an operator's console. Same-origin
# requests need no CORS at all; cross-origin is allow-listed explicitly.
_ALLOWED_ORIGINS = [o.strip() for o in os.environ.get(
    "SENTINEL_ALLOWED_ORIGINS",
    "https://zaramoni9697-blip.github.io,capacitor://localhost,https://localhost",
).split(",") if o.strip()]

CORS(app, resources={r"/api/*": {
    "origins": _ALLOWED_ORIGINS,
    "allow_headers": ["Content-Type", "Authorization"],
    "methods": ["GET", "POST", "DELETE", "OPTIONS"],
    "max_age": 600,
}})

scope = Scope()
TOKEN = audit_token()
_SESSIONS: set[str] = {TOKEN}  # token already held by the local operator

ensure_dirs()

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.py$")


def _authorised() -> bool:
    header = request.headers.get("Authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    return token in _SESSIONS


def requires_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _authorised():
            return jsonify({"error": "Unauthorised. Unlock with the audit token."}), 401
        return fn(*args, **kwargs)
    return wrapper


def _scope_result(result: dict, tool: str) -> dict:
    result.setdefault("findings", [])
    return result


@app.route("/")
def index():
    resp = send_from_directory(str(STATIC_DIR), "index.html")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/favicon.ico")
def favicon():
    return Response(status=204)


# --------------------------------------------------------------------------- #
# Mobile PWA: manifest + service worker so the console installs to a phone
# --------------------------------------------------------------------------- #
MANIFEST = {
    "name": "Sentinel — Ethical Hacking Assistant",
    "short_name": "Sentinel",
    "description": "Scope-gated security assessment console with software builder.",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#0b0f14",
    "theme_color": "#0b0f14",
    "categories": ["security", "productivity", "developer"],
    "icons": [
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
    ],
}

SERVICE_WORKER = """const CACHE = 'sentinel-v1';
const SHELL = ['/', '/static/icon-192.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || e.request.url.includes('/api/')) return;
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request).then(res => {
    const copy = res.clone();
    caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {});
    return res;
  }).catch(() => caches.match('/'))));
});
"""


@app.route("/manifest.webmanifest")
def manifest():
    resp = jsonify(MANIFEST)
    resp.headers["Content-Type"] = "application/manifest+json"
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp


@app.route("/sw.js")
def service_worker():
    resp = Response(SERVICE_WORKER, mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


# --------------------------------------------------------------------------- #
@app.route("/api/status")
def api_status():
    return jsonify({
        "authorised": _authorised(),
        "auto_login": AUTO_LOGIN,
        "scope_count": len(scope.hosts()),
        "scope": scope.entries(),
        "llm": llm_configured(),
        "tool_count": len(public_tools(scope)),
        "template_count": len(templates.public()),
        "scripts": len(list(SCRIPTS_DIR.glob("*.py"))),
        "reports": len(list(REPORTS_DIR.glob("*.md"))),
        "runs": audit.read_runs(5),
    })


@app.route("/api/unlock", methods=["POST"])
def api_unlock():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", "")).strip()
    if token and token == TOKEN:
        _SESSIONS.add(token)
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "Invalid audit token."}), 401


@app.route("/api/token", methods=["GET"])
def api_token():
    """Local-only convenience: only answers on loopback to reveal the token."""
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"error": "Token hint is only available locally."}), 403
    return jsonify({"token": TOKEN})


# --------------------------------------------------------------------------- #
@app.route("/api/scope", methods=["GET"])
def api_scope():
    return jsonify({"entries": scope.entries(), "default_ports": [22, 80, 443, 8080, 8443]})


@app.route("/api/scope", methods=["POST"])
@requires_auth
def api_scope_add():
    data = request.get_json(silent=True) or {}
    try:
        entry = scope.add(
            str(data.get("host", "")),
            authorised=bool(data.get("authorised")),
            ports=data.get("ports"),
            note=str(data.get("note", "")),
            resolve_now=bool(data.get("resolve", True)),
        )
    except ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    audit.log_run(tool="scope.add", target=entry.host, params={"ports": entry.ports,
                 "note": entry.note}, ok=True, summary="target authorised")
    return jsonify({"ok": True, "entry": entry.to_dict(), "entries": scope.entries()})


@app.route("/api/scope/<path:host>", methods=["DELETE"])
@requires_auth
def api_scope_remove(host: str):
    try:
        removed = scope.remove(host)
    except ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    if removed:
        audit.log_run(tool="scope.remove", target=host, params={}, ok=True,
                      summary="target removed")
    return jsonify({"ok": removed, "entries": scope.entries()})


# --------------------------------------------------------------------------- #
@app.route("/api/env", methods=["GET"])
def api_env():
    data = env_probe()
    data["llm"] = llm_configured()
    return jsonify(data)


@app.route("/api/tools", methods=["GET"])
def api_tools():
    return jsonify({"tools": public_tools(scope)})


@app.route("/api/tools/run", methods=["POST"])
@requires_auth
def api_tools_run():
    data = request.get_json(silent=True) or {}
    tool_id = str(data.get("tool", ""))
    params = data.get("params") or {}
    try:
        result = run_tool(tool_id, params, scope)
    except ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # keep the UI alive, log the traceback-ish message
        audit.log_run(tool=tool_id, target=str(params.get("target", "")), params=params,
                      ok=False, summary=f"error: {exc}")
        return jsonify({"error": f"Tool failed: {exc}"}), 500
    return jsonify(result)


# --------------------------------------------------------------------------- #
@app.route("/api/chat", methods=["POST"])
@requires_auth
def api_chat():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message", ""))[:4000]
    history = data.get("history") or []
    if not isinstance(history, list):
        history = []
    clean_history = [{"role": h.get("role"), "content": str(h.get("content", ""))[:2000]}
                     for h in history[-10:] if isinstance(h, dict)]
    try:
        result = chat(message, clean_history, scope)
    except ScopeError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Assistant error: {exc}"}), 500
    return jsonify(result)


# --------------------------------------------------------------------------- #
@app.route("/api/templates", methods=["GET"])
def api_templates():
    return jsonify({"templates": templates.public()})


@app.route("/api/templates/<template_id>", methods=["GET"])
def api_template_get(template_id: str):
    tpl = templates.get(template_id)
    if not tpl:
        return jsonify({"error": "Unknown template."}), 404
    verdict = review(tpl["code"])
    return jsonify({"id": template_id, **tpl, "verdict": verdict.to_dict()})


@app.route("/api/scripts", methods=["GET"])
def api_scripts_list():
    ensure_dirs()
    out = []
    for p in sorted(SCRIPTS_DIR.glob("*.py")):
        st = p.stat()
        out.append({"name": p.name, "size": st.st_size,
                    "modified": st.st_mtime})
    return jsonify({"scripts": out})


@app.route("/api/scripts", methods=["POST"])
@requires_auth
def api_scripts_save():
    ensure_dirs()
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    source = str(data.get("content", ""))
    if not name:
        return jsonify({"error": "A filename is required."}), 400
    if not name.endswith(".py"):
        name += ".py"
    name = re.sub(r"[^A-Za-z0-9._-]", "-", name)[:80]
    if not SAFE_NAME.match(name):
        return jsonify({"error": "Filename must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\\.py$"}), 400

    verdict = review(source)
    if not verdict.allowed:
        audit.log_run(tool="script.save", target=name, params={"bytes": len(source)},
                      ok=False, summary="policy blocked: " + "; ".join(verdict.reasons[:3]))
        return jsonify({"error": "Script rejected by the ethics policy.",
                        "verdict": verdict.to_dict()}), 422

    path = SCRIPTS_DIR / name
    path.write_text(source, encoding="utf-8")
    audit.log_run(tool="script.save", target=name, params={"bytes": len(source)},
                  ok=True, summary="script saved")
    return jsonify({"ok": True, "name": name, "verdict": verdict.to_dict()})


@app.route("/api/scripts/<name>", methods=["GET"])
def api_scripts_get(name: str):
    if not SAFE_NAME.match(name):
        return jsonify({"error": "Bad name."}), 400
    path = SCRIPTS_DIR / name
    if not path.exists():
        return jsonify({"error": "Not found."}), 404
    return jsonify({"name": name, "content": path.read_text(encoding="utf-8")})


@app.route("/api/scripts/<name>", methods=["DELETE"])
@requires_auth
def api_scripts_delete(name: str):
    if not SAFE_NAME.match(name):
        return jsonify({"error": "Bad name."}), 400
    path = SCRIPTS_DIR / name
    if not path.exists():
        return jsonify({"error": "Not found."}), 404
    path.unlink()
    return jsonify({"ok": True})


@app.route("/api/scripts/run", methods=["POST"])
@requires_auth
def api_scripts_run():
    data = request.get_json(silent=True) or {}
    source = str(data.get("content", ""))
    if not source.strip():
        name = str(data.get("name", ""))
        if not SAFE_NAME.match(name):
            return jsonify({"error": "Provide script content or a valid name."}), 400
        path = SCRIPTS_DIR / name
        if not path.exists():
            return jsonify({"error": "Not found."}), 404
        source = path.read_text(encoding="utf-8")

    verdict = review(source)
    if not verdict.allowed:
        return jsonify({"error": "Refused: script fails the ethics policy.",
                        "verdict": verdict.to_dict()}), 422

    result = run_script(source, timeout=int(data.get("timeout") or 45), argv=[])
    audit.log_run(tool="script.run", target=str(data.get("name", "(inline)")),
                  params={"bytes": len(source)}, ok=result.ok,
                  summary=(result.stdout or result.stderr)[:200], duration_ms=result.duration_ms)
    return jsonify({"result": result.to_dict(), "verdict": verdict.to_dict()})


# --------------------------------------------------------------------------- #
# Software builder
# --------------------------------------------------------------------------- #
@app.route("/api/software/kinds", methods=["GET"])
def api_software_kinds():
    return jsonify({"kinds": software.public_kinds()})


@app.route("/api/software/build", methods=["POST"])
@requires_auth
def api_software_build():
    """Generate a complete project from any request."""
    data = request.get_json(silent=True) or {}
    text = str(data.get("request", ""))[:2000]
    if not text.strip():
        return jsonify({"error": "Describe the software you want — any language."}), 400
    name = str(data.get("name", "")).strip() or None

    result = factory_build.build(text, name)
    audit.log_run(tool="software.build", target=result["name"],
                  params={"kind": result["kind"], "files": len(result["files"])},
                  ok=result["verdict"]["allowed"], summary=text[:200])
    return jsonify(result)


@app.route("/api/software/zip", methods=["POST"])
@requires_auth
def api_software_zip():
    """Build and return a ZIP in one request — no workspace write needed."""
    import io
    import zipfile

    data = request.get_json(silent=True) or {}
    text = str(data.get("request", ""))[:2000]
    if not text.strip():
        return jsonify({"error": "Describe the software you want."}), 400
    result = factory_build.build(text, str(data.get("name", "")).strip() or None)
    if not result["verdict"]["allowed"]:
        return jsonify({"error": "Generated project failed policy review.",
                        "verdict": result["verdict"]}), 422

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, content in result["files"].items():
            zf.writestr(f"{result['name']}/{rel}", content)
        zf.writestr(f"{result['name']}/GENERATED-BY-SENTINEL.txt",
                    f"Request: {text}\nKind: {result['kind_label']}\n"
                    f"Files: {len(result['files'])}\nRun: {result['run']}\n")
    buf.seek(0)
    audit.log_run(tool="software.zip", target=result["name"],
                  params={"files": len(result["files"])}, ok=True, summary=text[:200])
    return Response(buf.read(), mimetype="application/zip",
                    headers={"Content-Disposition":
                             f"attachment; filename={result['name']}.zip",
                             "X-Sentinel-Files": str(len(result["files"]))})


@app.route("/api/software/archetypes", methods=["GET"])
def api_archetypes():
    out = []
    for a in factory_mod.ARCHETYPES.values():
        comp = factory_mod.COMPLIANCE.get(a.id, factory_mod.DEFAULT_COMPLIANCE)
        out.append({"id": a.id, "label": a.label, "description": a.description,
                    "lane": comp["lane"], "run": a.run})
    return jsonify({"archetypes": out})


@app.route("/api/projects", methods=["GET"])
def api_projects_list():
    ensure_dirs()
    out = []
    for d in sorted(PROJECTS_DIR.glob("*"), reverse=True):
        if not d.is_dir():
            continue
        files = [p for p in d.rglob("*") if p.is_file()]
        out.append({"name": d.name, "files": len(files),
                    "bytes": sum(p.stat().st_size for p in files),
                    "modified": d.stat().st_mtime})
    return jsonify({"projects": out})


@app.route("/api/projects", methods=["POST"])
@requires_auth
def api_projects_create():
    ensure_dirs()
    data = request.get_json(silent=True) or {}
    files = data.get("files") or {}
    name = re.sub(r"[^A-Za-z0-9._-]", "-", str(data.get("name", "project")))[:60] or "project"
    if not isinstance(files, dict) or not files:
        return jsonify({"error": "No files supplied."}), 400
    if len(files) > 60:
        return jsonify({"error": "Too many files (max 60)."}), 400

    # Re-validate server-side; never trust the client.
    project = software.Project(name=name, kind=str(data.get("kind", "custom")),
                               description=str(data.get("description", "")), files=files)
    verdict = software.validate(project)
    if not verdict["allowed"]:
        return jsonify({"error": "Project rejected by policy.", "verdict": verdict}), 422

    root = PROJECTS_DIR / name
    written = 0
    for rel, content in files.items():
        rel = str(rel).replace("\\", "/").lstrip("/")
        parts = rel.split("/")
        # Allow top-level dotfiles we generate (.env.example, .gitignore) but never
        # path segments like ".." or nested hidden dirs (.git/, .ssh/).
        if not rel or ".." in parts or any(p.startswith(".") and p not in
                                           (".env.example", ".gitignore", ".env.sample") for p in parts):
            continue
        dest = root / rel
        try:
            dest.resolve().relative_to(root.resolve())
        except ValueError:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content), encoding="utf-8")
        written += 1
    audit.log_run(tool="project.create", target=name, params={"files": written},
                  ok=True, summary=f"{written} files written")
    return jsonify({"ok": True, "name": name, "files": written})


@app.route("/api/projects/<name>.zip", methods=["GET"])
def api_project_zip(name: str):
    import io
    import zipfile
    if not re.match(r"^[A-Za-z0-9._-]{1,60}$", name):
        return jsonify({"error": "Bad name."}), 400
    root = PROJECTS_DIR / name
    if not root.is_dir():
        return jsonify({"error": "Not found."}), 404
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in root.rglob("*"):
            if p.is_file():
                zf.write(p, p.relative_to(root).as_posix())
    buf.seek(0)
    return Response(buf.read(), mimetype="application/zip",
                    headers={"Content-Disposition": f"attachment; filename={name}.zip"})


@app.route("/api/projects/<name>/<path:relpath>", methods=["GET"])
def api_project_file(name: str, relpath: str):
    if not re.match(r"^[A-Za-z0-9._-]{1,60}$", name) or ".." in relpath:
        return jsonify({"error": "Bad path."}), 400
    root = (PROJECTS_DIR / name).resolve()
    target = (root / relpath).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return jsonify({"error": "Bad path."}), 400
    if not target.is_file():
        return jsonify({"error": "Not found."}), 404
    return jsonify({"path": relpath, "content": target.read_text(encoding="utf-8", errors="replace")})


# --------------------------------------------------------------------------- #
# Bengali speech
# --------------------------------------------------------------------------- #
@app.route("/api/tts", methods=["POST"])
def api_tts():
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", ""))[:1500]
    audio, meta = speech.speak(text)
    if audio is None:
        return jsonify({"available": False, "reason": meta}), 503
    return Response(audio, mimetype="audio/mpeg",
                    headers={"Cache-Control": "public, max-age=86400", "X-Voice": meta})


@app.route("/api/tts/status", methods=["GET"])
def api_tts_status():
    return jsonify({"available": speech.available(),
                    "provider": "edge-neural" if speech.available() else None,
                    "voice_fallback": "device SpeechSynthesis"})


@app.route("/api/runs", methods=["GET"])
def api_runs():
    return jsonify({"runs": audit.read_runs(int(request.args.get("limit", 50)))})


@app.route("/api/reports", methods=["GET"])
def api_reports():
    return jsonify({"reports": audit.list_reports()})


@app.route("/api/reports", methods=["POST"])
@requires_auth
def api_reports_create():
    data = request.get_json(silent=True) or {}
    findings = data.get("findings") or []
    if not isinstance(findings, list):
        findings = []
    title = str(data.get("title") or "Authorised security assessment")[:120]
    notes = str(data.get("notes") or "")
    path = audit.save_report(title=title, findings=[f for f in findings if isinstance(f, dict)],
                             notes=notes)
    audit.log_run(tool="report.create", target=path.name, params={}, ok=True,
                  summary=f"{len(findings)} findings")
    return jsonify({"ok": True, "name": path.name})


@app.route("/api/reports/<name>", methods=["GET"])
def api_reports_get(name: str):
    if not re.match(r"^[A-Za-z0-9._-]{1,120}\.md$", name):
        return jsonify({"error": "Bad name."}), 400
    path = REPORTS_DIR / name
    if not path.exists():
        return jsonify({"error": "Not found."}), 404
    return Response(path.read_text(encoding="utf-8"), mimetype="text/markdown",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "Request too large."}), 413


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print("=" * 62)
    print(" Sentinel — Ethical Hacking Assistant")
    print(f" Audit token  : {TOKEN}")
    print(f" Open         : http://localhost:{port}")
    print(" The token is also stored in workspace/.audit_token")
    print("=" * 62)
    app.run(host="0.0.0.0", port=port, debug=False)
