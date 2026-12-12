"""Tool registry: declarative schemas -> validated, scoped execution.

Every tool declares whether it is local or target-bound. Target-bound tools
require the target to be in the engagement scope, and the UI/server refuses to
run them otherwise. Local tools never leave the machine.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from . import audit
from .envcheck import probe as env_probe
from .scope import Scope, ScopeError
from .toolkit import analysis, net, web


@dataclass
class Param:
    name: str
    label: str
    type: str = "text"          # text | int | select | textarea | ports | bool
    default: object = ""
    options: list[str] = field(default_factory=list)
    placeholder: str = ""
    help: str = ""
    required: bool = True


@dataclass
class Tool:
    id: str
    name: str
    category: str               # recon | web | analysis | crypto | code
    description: str
    needs_target: bool
    params: list[Param]
    handler: Callable
    danger: str = "safe"        # safe | active (active = sends probes to target)
    reference: str = ""         # e.g. OWASP / NIST mapping


def _int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


TOOLS: dict[str, Tool] = {}


def _register(tool: Tool) -> Tool:
    TOOLS[tool.id] = tool
    return tool


# --------------------------------------------------------------------------- #
# Recon
# --------------------------------------------------------------------------- #
_register(Tool(
    "dns_lookup", "DNS & email-auth lookup", "recon",
    "Resolve A/AAAA/CNAME/MX/TXT/NS/SOA records and check SPF/DMARC posture.",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("record_types", "Record types", default="A,AAAA,CNAME,MX,TXT,NS", required=False,
           help="Comma-separated. A, AAAA, CNAME, MX, TXT, NS, SOA, CAA, PTR.")],
    lambda scope, p: net.dns_lookup(scope, p["target"], p.get("record_types")),
    reference="CIS Controls 4.8 – email authentication",
))

_register(Tool(
    "port_scan", "TCP connect scan", "recon",
    "Low-volume TCP connect scan across the authorised port list only.",
    True,
    [Param("target", "Authorised host", placeholder="scanme.nmap.org"),
     Param("timeout", "Per-port timeout (s)", type="int", default=1, required=False)],
    lambda scope, p: net.port_scan(scope, p["target"], timeout=float(p.get("timeout") or 1)),
    danger="active", reference="PTES – Intelligence gathering",
))

_register(Tool(
    "tls_audit", "TLS / certificate audit", "recon",
    "Handshake with the target, inspect version, cipher, chain and expiry.",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("port", "Port", type="int", default=443, required=False)],
    lambda scope, p: net.tls_audit(scope, p["target"], _int(p.get("port"), 443)),
    danger="active", reference="OWASP ASVS 9.1 – TLS configuration",
))

_register(Tool(
    "http_headers", "HTTP security headers", "web",
    "Fetch a page and grade HSTS, CSP, frame/cookie protections and banner leakage.",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("port", "Port", type="int", default=443, required=False),
     Param("path", "Path", default="/", required=False)],
    lambda scope, p: net.http_headers(scope, p["target"], _int(p.get("port"), 443), p.get("path") or "/"),
    danger="active", reference="OWASP Secure Headers Project",
))

_register(Tool(
    "reverse_dns", "Reverse DNS", "recon",
    "PTR lookup for an address that belongs to an in-scope host.",
    True,
    [Param("target", "IP address", placeholder="93.184.216.34")],
    lambda scope, p: net.reverse_dns(scope, p["target"]),
    reference="RFC 1035 – PTR records",
))

_register(Tool(
    "web_recon", "Web path discovery", "web",
    "Checks a curated list of sensitive paths (.git, .env, security.txt, admin…).",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("port", "Port", type="int", default=443, required=False),
     Param("paths", "Custom paths (comma-separated)", required=False,
           placeholder="/robots.txt,/login")],
    lambda scope, p: web.web_recon(scope, p["target"], _int(p.get("port"), 443), p.get("paths")),
    danger="active", reference="OWASP WSTG – Configuration & deployment",
))

_register(Tool(
    "link_crawl", "Same-origin link crawl", "web",
    "Fetch a single page and enumerate same-origin links (passive crawl).",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("port", "Port", type="int", default=443, required=False),
     Param("path", "Path", default="/", required=False)],
    lambda scope, p: web.link_crawl(scope, p["target"], _int(p.get("port"), 443), p.get("path") or "/"),
    danger="active", reference="OWASP WSTG – Information gathering",
))

_register(Tool(
    "xss_check", "Reflection (XSS) check", "web",
    "Single-request marker reflection test. No payloads are executed or stored.",
    True,
    [Param("target", "Authorised host", placeholder="example.com"),
     Param("port", "Port", type="int", default=443, required=False),
     Param("path", "Path", default="/", required=False),
     Param("param", "Parameter name", default="q", required=False)],
    lambda scope, p: web.xss_reflection_check(
        scope, p["target"], _int(p.get("port"), 443), p.get("path") or "/", p.get("param") or "q"),
    danger="active", reference="OWASP WSTG – Reflected XSS",
))

# --------------------------------------------------------------------------- #
# Local analysis
# --------------------------------------------------------------------------- #
_register(Tool(
    "python_review", "Python security review", "code",
    "AST + pattern review of a Python file for injections, secrets and unsafe calls.",
    False,
    [Param("source", "Python source", type="textarea", placeholder="paste code…")],
    lambda scope, p: analysis.python_review(p.get("source", "")),
    reference="OWASP Top 10 2021 – A03 Injection",
))

_register(Tool(
    "secret_scan", "Secret / credential scan", "analysis",
    "Detect AWS keys, GitHub tokens, private keys, JWTs and generic secrets in text.",
    False,
    [Param("text", "Text or config dump", type="textarea", placeholder="paste .env, config.yml…")],
    lambda scope, p: analysis.secret_scan(p.get("text", "")),
    reference="OWASP Secrets Management Cheat Sheet",
))

_register(Tool(
    "log_triage", "Log triage", "analysis",
    "Classify auth failures, SQLi, traversal, XSS and scanner traffic; top source IPs.",
    False,
    [Param("text", "Log excerpt", type="textarea",
           placeholder="paste nginx / ssh / auth.log lines…")],
    lambda scope, p: analysis.log_triage(p.get("text", "")),
    reference="NIST SP 800-61 – incident handling",
))

_register(Tool(
    "password_strength", "Password strength", "crypto",
    "Estimate entropy and flag weak, common passwords. Stays on-device.",
    False,
    [Param("password", "Password to test", placeholder="correct horse battery staple")],
    lambda scope, p: analysis.password_strength(p.get("password", "")),
    reference="NIST SP 800-63B – authenticators",
))

_register(Tool(
    "hash_text", "Hash to file integrity", "crypto",
    "MD5/SHA-1/SHA-256/SHA-512 digests for integrity verification.",
    False,
    [Param("text", "Text to hash", type="textarea", placeholder="file content / build string")],
    lambda scope, p: analysis.hash_text(p.get("text", "")),
    reference="FIPS 180-4 – SHA-2",
))

_register(Tool(
    "diff_scan", "Config diff review", "analysis",
    "Compare two configurations and flag risky additions (allow rules, debug, 0.0.0.0).",
    False,
    [Param("before", "Before", type="textarea", placeholder="previous config"),
     Param("after", "After", type="textarea", placeholder="new config")],
    lambda scope, p: analysis.diff_scan(p.get("before", ""), p.get("after", "")),
))


# --------------------------------------------------------------------------- #
def public_tools(scope: Scope) -> list[dict]:
    return [{
        "id": t.id, "name": t.name, "category": t.category,
        "description": t.description, "needs_target": t.needs_target,
        "danger": t.danger, "reference": t.reference,
        "params": [{"name": p.name, "label": p.label, "type": p.type,
                    "default": p.default, "options": p.options,
                    "placeholder": p.placeholder, "help": p.help,
                    "required": p.required} for p in t.params],
    } for t in TOOLS.values()]


def run_tool(tool_id: str, params: dict, scope: Scope) -> dict:
    tool = TOOLS.get(tool_id)
    if tool is None:
        raise ScopeError(f"Unknown tool '{tool_id}'.")
    params = {k: ("" if v is None else v) for k, v in (params or {}).items()}

    target = str(params.get("target", "")).strip()
    if tool.needs_target:
        if not target:
            raise ScopeError("This tool needs a target host.")
        # Raises if not scoped / not policy compliant.
        target = scope.check(target).host
        params["target"] = target
    else:
        # Never let a local tool smuggle in a target.
        params.pop("target", None)

    # Validate port params against the authorised port list early.
    if tool.needs_target and "port" in {p.name for p in tool.params}:
        port = _int(params.get("port"), 0)
        if port:
            entry = scope.check(target)
            if entry.ports and port not in entry.ports:
                raise ScopeError(
                    f"Port {port} is not authorised for {target} "
                    f"(allowed: {', '.join(map(str, entry.ports))}).")

    started = time.monotonic()
    result = tool.handler(scope, params) or {}
    duration = int((time.monotonic() - started) * 1000)
    if tool.danger == "active":
        env = env_probe()
        if env["transparent_proxy"]:
            result["reliability_warning"] = (
                "This sandbox sits behind a transparent egress proxy, so "
                + ("port states are unreliable. " if tool.id == "port_scan" else "some probes may be intercepted. ")
                + "Run Sentinel with direct egress for trustworthy results."
            )
    findings = result.get("findings") or []
    try:
        result["run"] = audit.log_run(
            tool=tool.id, target=target or "(local)", params=_audit_params(tool, params),
            ok=True, summary=str(result.get("summary", "")), findings=findings,
            duration_ms=duration)
    except OSError:
        result["run"] = {"ts": "—"}
    result["tool"] = {"id": tool.id, "name": tool.name, "reference": tool.reference}
    result["duration_ms"] = duration
    return result


def _audit_params(tool: Tool, params: dict) -> dict:
    """Never persist secrets/passwords in the audit trail."""
    sens = {"password", "text", "source", "before", "after"}
    clean = {}
    for k, v in params.items():
        if k in sens and isinstance(v, str):
            clean[k] = f"<{len(v)} chars>"
        else:
            clean[k] = v
    return clean
