"""Web reconnaissance: robots.txt / sitemap / security.txt, endpoint discovery,
and an active XSS reflection *check* (non-destructive, low volume)."""
from __future__ import annotations

import re
import socket
import ssl
from urllib.parse import urljoin, urlparse

from ..scope import Scope, ScopeError

USER_AGENT = "Sentinel-Security-Assistant/1.0 (+authorised assessment)"
MAX_BODY = 400_000

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
    "/.git/HEAD", "/.env", "/admin", "/login", "/api", "/swagger.json",
    "/openapi.json", "/server-status", "/phpinfo.php", "/backup.zip",
    "/wp-admin", "/actuator", "/.DS_Store", "/crossdomain.xml", "/graphql",
]


def _finding(title, severity, detail, target, evidence=None, remediation=None) -> dict:
    return {"title": title, "severity": severity, "detail": detail, "target": target,
            "evidence": evidence or "", "remediation": remediation or ""}


def _http_get(entry, scope: Scope, path: str, *, port: int | None = None,
              timeout: float = 7.0) -> dict:
    """Minimal HTTP/1.1 GET to an in-scope host, honouring TLS."""
    port = port or 443
    scheme = "https" if port in (443, 8443) else "http"
    ip = scope.ordered_ips(entry.host)[0]
    out = {"path": path, "status": None, "headers": {}, "body": "", "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            conn = ctx.wrap_socket(sock, server_hostname=entry.host) if scheme == "https" else sock
            req = (f"GET {path} HTTP/1.1\r\nHost: {entry.host}\r\n"
                   f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
                   "Connection: close\r\n\r\n")
            conn.sendall(req.encode())
            conn.settimeout(timeout)
            raw = b""
            while len(raw) < MAX_BODY:
                try:
                    chunk = conn.recv(16384)
                except (socket.timeout, ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                raw += chunk
            if scheme == "https":
                conn.close()
    except (ssl.SSLError, OSError) as exc:
        out["error"] = str(exc)
        return out

    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    if lines:
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        out["status"] = int(m.group(1)) if m else None
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out["headers"][k.strip().lower()] = v.strip()
    out["body"] = body.decode("utf-8", "replace")
    return out


def web_recon(scope: Scope, host: str, port: int = 443, paths=None) -> dict:
    entry = scope.check(host)
    if entry.ports and port not in entry.ports:
        raise ScopeError(f"Port {port} is not authorised for {entry.host}.")
    if str(paths or "").strip():
        wanted = ["/" + p.strip().lstrip("/") for p in str(paths).split(",") if p.strip()]
        wanted = wanted[:20]
    else:
        wanted = [p for p in COMMON_PATHS]

    hits, findings, errors = [], [], 0
    for path in wanted:
        r = _http_get(entry, scope, path, port=port)
        if r["error"]:
            errors += 1
            continue
        status = r["status"]
        if status and status < 400:
            snippet = re.sub(r"\s+", " ", r["body"])[:160]
            hits.append({"path": path, "status": status,
                         "length": len(r["body"]), "snippet": snippet})
    if errors >= len(wanted):
        return {"summary": "Target refused all HTTP connections", "findings": [],
                "hits": [], "error": "connection failed"}

    hitmap = {h["path"]: h for h in hits}
    if "/.git/HEAD" in hitmap:
        findings.append(_finding("Exposed .git directory", "critical",
            "Source code and history may be downloadable.", entry.host,
            hitmap["/.git/HEAD"]["snippet"], "Block /.git/ at the web server; rotate any leaked secrets."))
    if "/.env" in hitmap:
        findings.append(_finding("Exposed .env file", "critical",
            "Environment files commonly contain API keys and DB credentials.", entry.host,
            hitmap["/.env"]["snippet"], "Return 404 for dotfiles; rotate leaked keys."))
    if "/backup.zip" in hitmap or "/.DS_Store" in hitmap:
        findings.append(_finding("Backup/artifact file exposed", "high",
            "Archives or metadata files are publicly readable.", entry.host, "", "Remove backups from web root."))
    if "/server-status" in hitmap:
        findings.append(_finding("Apache server-status exposed", "medium",
            "Leaks request data and internal paths.", entry.host, "", "Require local access for /server-status."))
    if "/phpinfo.php" in hitmap:
        findings.append(_finding("phpinfo() exposed", "high",
            "Discloses configuration, paths and versions.", entry.host, "", "Delete phpinfo.php."))
    if "/.well-known/security.txt" in hitmap or "/security.txt" in hitmap:
        findings.append(_finding("security.txt present", "info",
            "Good practice: a vulnerability disclosure contact is published.", entry.host, "", ""))
    if "/robots.txt" in hitmap:
        body = hitmap["/robots.txt"]["snippet"]
        disallows = re.findall(r"(?:Disallow|Allow):\s*(\S+)", hitmap["/robots.txt"].get("snippet", ""))
        findings.append(_finding("robots.txt found", "info",
            "robots.txt is not an access control; review listed paths for sensitive areas.",
            entry.host, body, ""))
        for d in _disallowed_paths(entry, scope, port)[:6]:
            findings.append(_finding("Path disclosed by robots.txt", "low",
                f"{d} — do not rely on robots.txt to hide content.", entry.host, "", "Enforce auth server-side."))
    if "/admin" in hitmap or "/wp-admin" in hitmap:
        findings.append(_finding("Admin interface reachable", "medium",
            "Administrative panels should be restricted by IP/VPN/MFA.", entry.host,
            hitmap.get("/admin", hitmap.get("/wp-admin"))["snippet"], "Put admin behind VPN or allow-listing."))
    if "/.git/HEAD" in hitmap or "/.env" in hitmap:
        pass

    return {
        "summary": f"{len(hits)} accessible of {len(wanted)} tested paths ({errors} errors)",
        "hits": hits, "findings": findings,
    }


def _disallowed_paths(entry, scope: Scope, port: int) -> list[str]:
    r = _http_get(entry, scope, "/robots.txt", port=port)
    if not r["body"]:
        return []
    return list(dict.fromkeys(re.findall(r"(?:Disallow|Allow):\s*(\S+)", r["body"])))


# --------------------------------------------------------------------------- #
def xss_reflection_check(scope: Scope, host: str, port: int = 443, path: str = "/",
                         param: str = "q") -> dict:
    """Send a harmless marker parameter and see if it is reflected unencoded.

    This is a reflection test only -- no alert() payload is executed, nothing is
    stored server-side, and the volume is a single request.
    """
    entry = scope.check(host)
    if entry.ports and port not in entry.ports:
        raise ScopeError(f"Port {port} is not authorised for {entry.host}.")
    marker = "sentinel<xss>probe"
    sep = "&" if "?" in path else "?"
    url_path = f"{path}{sep}{param}={marker}"
    r = _http_get(entry, scope, url_path, port=port)
    findings = []
    if r["error"]:
        return {"summary": f"Request failed: {r['error']}", "findings": [], "error": r["error"]}
    reflected_raw = marker in r["body"]
    reflected_encoded = "sentinel&lt;xss&gt;probe" in r["body"]
    if reflected_raw:
        findings.append(_finding("Unencoded reflection of user input (possible XSS)", "high",
            f"The marker was returned unencoded in the response body for parameter '{param}'.",
            f"{entry.host}{path}", marker,
            "HTML-encode all reflected values; add a strict Content-Security-Policy."))
    elif reflected_encoded:
        findings.append(_finding("Input reflected with encoding", "info",
            "The marker was returned HTML-encoded, which is the desired behaviour.",
            f"{entry.host}{path}", "", "Keep output encoding in place."))
    else:
        findings.append(_finding("No reflection observed", "info",
            "The test parameter did not appear in the response.", f"{entry.host}{path}",
            "", "Nothing to fix; consider automated regression tests."))
    return {
        "summary": ("REFLECTED unencoded" if reflected_raw else
                    "reflected encoded" if reflected_encoded else "not reflected"),
        "status": r["status"], "findings": findings,
        "request_path": url_path,
    }


# --------------------------------------------------------------------------- #
def link_crawl(scope: Scope, host: str, port: int = 443, path: str = "/",
               limit: int = 25) -> dict:
    """Fetch one in-scope page and list same-origin links (passive crawl)."""
    entry = scope.check(host)
    if entry.ports and port not in entry.ports:
        raise ScopeError(f"Port {port} is not authorised for {entry.host}.")
    r = _http_get(entry, scope, path, port=port)
    if r["error"]:
        return {"summary": f"Fetch failed: {r['error']}", "findings": [], "links": []}
    base = f"https://{entry.host}{path}"
    links = set()
    for m in re.finditer(r'href=["\']([^"\']+)["\']', r["body"], re.I):
        href = m.group(1).strip()
        if href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absolute = urljoin(base, href)
        parsed = urlparse(absolute)
        if parsed.hostname and parsed.hostname.lower().lstrip("www.") == entry.host.lstrip("www."):
            links.add(parsed.path or "/")
        if len(links) >= limit:
            break
    findings = []
    sensitive = [l for l in links if re.search(r"(admin|config|backup|db|debug|internal)", l, re.I)]
    for s in sensitive[:5]:
        findings.append(_finding("Potential sensitive link discovered", "low",
            f"Link path {s} looks administrative.", entry.host, "", "Ensure it is authenticated."))
    return {"summary": f"{len(links)} same-origin links found", "links": sorted(links),
            "findings": findings, "status": r["status"]}
