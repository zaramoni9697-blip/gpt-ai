"""Network inspection tools: DNS, port scan, TLS audit, HTTP headers, reverse DNS."""
from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone

try:  # optional dependency
    import dns.resolver  # type: ignore
    import dns.exception  # type: ignore
    _HAS_DNS = True
except ImportError:  # pragma: no cover
    _HAS_DNS = False

from ..scope import Scope, ScopeError, resolve

USER_AGENT = "Sentinel-Security-Assistant/1.0 (+authorised assessment)"
SAFE_PORTS = [22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 3306,
              5432, 6379, 8000, 8080, 8443, 9000, 27017]


def _finding(title, severity, detail, target, evidence=None, remediation=None) -> dict:
    return {
        "title": title, "severity": severity, "detail": detail, "target": target,
        "evidence": evidence or "", "remediation": remediation or "",
    }


# --------------------------------------------------------------------------- #
def dns_lookup(scope: Scope, host: str, record_types=None) -> dict:
    entry = scope.check(host)
    types = [str(t).upper() for t in (record_types or ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"])]
    types = [t for t in types if t in {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "PTR"}][:10]
    records: dict[str, list[str]] = {}
    findings: list[dict] = []

    if _HAS_DNS:
        for rtype in types:
            try:
                ans = dns.resolver.resolve(entry.host, rtype, lifetime=4)
                values = []
                for r in ans:
                    if rtype == "MX":
                        values.append(f"{r.preference} {r.exchange}".strip())
                    elif rtype == "TXT":
                        values.append(r.to_text().strip('"')[:300])
                    elif rtype == "SOA":
                        values.append(f"{r.mname} {r.rname} serial={r.serial}")
                    else:
                        values.append(r.to_text())
                if values:
                    records[rtype] = values
            except Exception:
                continue
    else:  # stdlib fallback
        try:
            for family, _, _, canon, sockaddr in socket.getaddrinfo(entry.host, None):
                if family == socket.AF_INET:
                    records.setdefault("A", []).append(sockaddr[0])
                elif family == socket.AF_INET6:
                    records.setdefault("AAAA", []).append(sockaddr[0])
                if canon and canon != entry.host:
                    records.setdefault("CNAME", []).append(canon)
        except socket.gaierror as exc:
            raise ScopeError(f"Lookup failed: {exc}") from exc
        records = {k: sorted(set(v)) for k, v in records.items()}

    txt = " ".join(records.get("TXT", [])).lower()
    if "v=spf1" not in txt:
        findings.append(_finding("No SPF record", "medium",
            "SPF is missing, so the domain can be spoofed in email.",
            entry.host, "TXT records: " + str(records.get("TXT", [])),
            "Publish a v=spf1 TXT record listing authorised senders."))
    if "-all" not in txt and "v=spf1" in txt:
        findings.append(_finding("SPF does not end with -all", "low",
            "SoftFail/neutral SPF policy allows spoofed mail to be delivered.",
            entry.host, "", "End the SPF record with '-all'."))
    if not any("v=dmarc1" in t.lower() for t in records.get("TXT", [])) and \
            not any("_dmarc" in str(k) for k in records):
        findings.append(_finding("DMARC record likely missing", "medium",
            "Without DMARC, spoofed mail is not quarantined.",
            entry.host, "Checked _dmarc TXT (not queried separately).",
            "Publish a _dmarc TXT record with p=quarantine or p=reject."))
    if len(records.get("A", [])) + len(records.get("AAAA", [])) > 1:
        findings.append(_finding("Multiple A/AAAA records", "info",
            f"{len(records.get('A', []))} IPv4 and {len(records.get('AAAA', []))} IPv6 addresses.",
            entry.host, "", ""))

    summary = f"{sum(len(v) for v in records.values())} records across {len(records)} types"
    return {"summary": summary, "records": records, "ips": entry.ips, "findings": findings}


# --------------------------------------------------------------------------- #
def port_scan(scope: Scope, host: str, ports=None, timeout: float = 1.0) -> dict:
    entry = scope.check(host)
    scan_ports = entry.ports
    if ports:
        from ..scope import parse_ports
        scan_ports = [p for p in parse_ports(ports) if p in entry.ports]
        if not scan_ports:
            raise ScopeError("Requested ports are outside the authorised port list.")
    timeout = max(0.2, min(float(timeout), 3.0))
    ips = scope.ordered_ips(entry.host)
    ip = ips[0]

    def _open(port: int, timeout_s: float) -> tuple[bool, socket.socket | None]:
        for addr in ips:
            sock = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
            sock.settimeout(timeout_s)
            try:
                if sock.connect_ex((addr, port)) == 0:
                    return True, sock
            except OSError:
                pass
            sock.close()
        return False, None

    open_ports: list[dict] = []
    started = time.monotonic()
    for port in scan_ports:
        ok, sock = _open(port, timeout)
        if ok and sock is not None:
            try:
                open_ports.append({"port": port, "service": _guess_service(port),
                                   "banner": _grab_banner(sock, port)})
            finally:
                sock.close()

    findings = []
    risky = {23: ("critical", "Telnet exposed — cleartext credentials."),
             21: ("high", "FTP exposed — often cleartext."),
             3306: ("high", "MySQL reachable from the internet."),
             5432: ("high", "PostgreSQL reachable from the internet."),
             6379: ("critical", "Redis reachable — commonly unauthenticated."),
             27017: ("critical", "MongoDB reachable — check auth immediately."),
             1433: ("high", "MSSQL reachable from the internet."),
             8080: ("medium", "Alternate HTTP port open — verify it needs exposure."),
             22: ("info", "SSH exposed — enforce keys, no root login, rate limiting."),
             80: ("info", "HTTP exposed — redirect to HTTPS."),
             443: ("info", "HTTPS exposed.")}
    for p in open_ports:
        if p["port"] in risky:
            sev, detail = risky[p["port"]]
            findings.append(_finding(f"Port {p['port']} ({p['service']}) open", sev,
                detail, f"{entry.host}:{p['port']}", p["banner"] or "",
                "Restrict with firewall/security groups if not required publicly."))
    findings.append(_finding("Safe port scan complete", "info",
        f"{len(open_ports)}/{len(scan_ports)} TCP ports accepted connections.",
        entry.host, "", ""))

    return {
        "summary": f"{len(open_ports)} open of {len(scan_ports)} scanned in "
                   f"{int((time.monotonic()-started)*1000)} ms",
        "target_ip": ip, "open_ports": open_ports, "tested": len(scan_ports),
        "findings": findings,
    }


def _guess_service(port: int) -> str:
    return {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
            110: "pop3", 143: "imap", 443: "https", 465: "smtps", 587: "submission",
            993: "imaps", 995: "pop3s", 1433: "mssql", 3306: "mysql", 5432: "postgres",
            6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
            9000: "http-alt", 27017: "mongodb"}.get(port, "unknown")


def _grab_banner(sock: socket.socket, port: int) -> str:
    try:
        if port in (80, 8000, 8080, 3000):
            sock.sendall(b"HEAD / HTTP/1.0\r\nUser-Agent: Sentinel\r\n\r\n")
        elif port in (443, 8443):
            return ""
        else:
            pass
        sock.settimeout(0.8)
        data = sock.recv(256)
        return data.decode("utf-8", "replace").strip().splitlines()[0][:120] if data else ""
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
def tls_audit(scope: Scope, host: str, port: int = 443) -> dict:
    entry = scope.check(host)
    if entry.ports and port not in entry.ports:
        raise ScopeError(f"Port {port} is not authorised for {entry.host}.")
    findings: list[dict] = []
    result: dict = {"host": entry.host, "port": port}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((entry.host, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=entry.host) as tls:
                cert = tls.getpeercert()
                result.update({
                    "tls_version": tls.version(),
                    "cipher": (tls.cipher() or ("?",))[0],
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20],
                })
                if tls.version() in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append(_finding("Obsolete TLS version negotiated", "high",
                        f"Server accepted {tls.version()}.", entry.host, "",
                        "Disable TLS 1.0/1.1; require TLS 1.2+."))
                else:
                    findings.append(_finding("Modern TLS in use", "info",
                        f"Negotiated {tls.version()} with {result['cipher']}.", entry.host, "", ""))
                if cert.get("notAfter"):
                    exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                    result["days_to_expiry"] = days
                    if days < 0:
                        findings.append(_finding("Certificate expired", "high",
                            f"Expired {abs(days)} days ago.", entry.host, cert.get("notAfter"),
                            "Renew the certificate immediately."))
                    elif days < 30:
                        findings.append(_finding("Certificate expiring soon", "medium",
                            f"{days} days left.", entry.host, cert.get("notAfter"),
                            "Schedule renewal."))
                    else:
                        findings.append(_finding("Certificate validity on track", "info",
                            f"{days} days remaining.", entry.host, "", ""))
    except ssl.SSLCertVerificationError as exc:
        result["error"] = str(exc)
        findings.append(_finding("Certificate verification failed", "high", str(exc),
            entry.host, "", "Fix chain/hostname/validity issues before go-live."))
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)
        findings.append(_finding("TLS handshake failed", "medium", str(exc),
            entry.host, "", "Confirm the service is TLS-enabled on this port."))

    result["findings"] = findings
    result["summary"] = (f"{result.get('tls_version', 'no TLS')} · "
                         f"{result.get('days_to_expiry', '?')} days to expiry")
    return result


# --------------------------------------------------------------------------- #
def http_headers(scope: Scope, host: str, port: int = 80, path: str = "/") -> dict:
    entry = scope.check(host)
    path = "/" + str(path).lstrip("/")[:120]
    ip = scope.ordered_ips(entry.host)[0]
    scheme = "https" if port in (443, 8443) else "http"
    request = (f"GET {path} HTTP/1.1\r\nHost: {entry.host}\r\n"
               f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n")

    raw = b""
    status_line = ""
    headers: dict[str, str] = {}
    try:
        tls_sock = None
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=7) as sock:
            if scheme == "https":
                tls_sock = ctx.wrap_socket(sock, server_hostname=entry.host)
                conn = tls_sock
            else:
                conn = sock
            conn.sendall(request.encode())
            conn.settimeout(7)
            while len(raw) < 400_000:
                try:
                    chunk = conn.recv(16384)
                except (socket.timeout, ssl.SSLError, OSError):
                    break
                if not chunk:
                    break
                raw += chunk
            if tls_sock:
                tls_sock.close()
    except (ssl.SSLError, OSError) as exc:
        return {"summary": f"Connection failed: {exc}", "error": str(exc), "findings": []}

    head, _, body = raw.partition(b"\r\n\r\n")
    text = head.decode("latin-1", "replace")
    lines = text.split("\r\n")
    if lines:
        status_line = lines[0].strip()
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    lower = {k.lower(): v for k, v in headers.items()}
    checks = [
        ("strict-transport-security", "high", "Add Strict-Transport-Security (HSTS)."),
        ("content-security-policy", "medium", "Add a Content-Security-Policy."),
        ("x-content-type-options", "low", "Add X-Content-Type-Options: nosniff."),
        ("x-frame-options", "medium", "Add X-Frame-Options: DENY/SAMEORIGIN (or CSP frame-ancestors)."),
        ("referrer-policy", "low", "Add a Referrer-Policy header."),
        ("permissions-policy", "low", "Add a Permissions-Policy header."),
    ]
    findings = []
    for name, sev, remediation in checks:
        if name not in lower:
            findings.append(_finding(f"Missing header: {name}", sev,
                f"{entry.host}{path} did not return {name}.", entry.host,
                status_line, remediation))
    server = lower.get("server", "")
    if server:
        findings.append(_finding("Server banner discloses software", "low",
            f"Server header: {server}", entry.host, "", "Reduce banner detail / version info."))
    for h in ("x-powered-by",):
        if h in lower:
            findings.append(_finding("Technology disclosure", "low",
                f"{h}: {lower[h]}", entry.host, "", f"Remove the {h} header."))
    cookies = [v for k, v in lower.items() if k == "set-cookie"]
    for c in cookies:
        lc = c.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in lc]
        if missing:
            findings.append(_finding("Cookie missing security flags", "medium",
                f"Missing: {', '.join(missing)}", entry.host, c[:200],
                "Set Secure; HttpOnly; SameSite on session cookies."))

    body_lower = body[:20000].lower()
    for token, label in ((b"<title>", "HTML page"), (b"wp-content", "WordPress"),
                         (b"__next_data__", "Next.js"), (b"django", "Django")):
        if token in body_lower and label not in [f.get("detail") for f in findings]:
            if label != "HTML page":
                findings.append(_finding(f"Detected {label}", "info",
                    "Framework fingerprint in response body.", entry.host, "", ""))

    return {
        "summary": f"{status_line or 'no response'} · {len(findings)} header issues",
        "status": status_line, "headers": headers, "body_bytes": len(body),
        "findings": findings,
    }


# --------------------------------------------------------------------------- #
def reverse_dns(scope: Scope, ip: str) -> dict:
    entry = None
    for e in scope.entries():
        if ip in e.get("ips", []):
            entry = scope.get(e["host"])
            break
    if entry is None:
        raise ScopeError(f"{ip} is not a resolved address of any in-scope host.")
    findings: list[dict] = []
    try:
        name, aliases, addrs = socket.gethostbyaddr(ip)
        result = {"ip": ip, "ptr": name, "aliases": aliases, "addresses": addrs}
        findings.append(_finding("PTR record found", "info", name, ip, "", ""))
    except (socket.herror, OSError) as exc:
        result = {"ip": ip, "ptr": None, "error": str(exc)}
        findings.append(_finding("No PTR record", "info",
            "Reverse DNS not configured.", ip, str(exc), "Set a PTR if you send mail."))
    result["findings"] = findings
    result["summary"] = result.get("ptr") or "no PTR"
    return result
