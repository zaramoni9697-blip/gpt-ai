"""The assistant brain.

Works in two modes:

1. LLM mode (GROQ_API_KEY set): a tool-calling chat loop. The model can only
   call *registered* tools, and every tool run goes through scope enforcement.
   Generated Python is rejected by the policy engine before it can be saved.
2. Offline mode (no key): intent routing to the same tools plus curated Python
   templates, so the assistant is fully functional without any external API.

Both modes share the same ethics core: targets must be in scope, offensive
payloads/scripts are refused, and every action is audited.
"""
from __future__ import annotations

import json
import re

import requests

from . import software, templates
from .config import GROQ_API_KEY, GROQ_MODEL, GROQ_URL, llm_configured
from .policy import review
from .scope import Scope, ScopeError
from .tools import TOOLS, run_tool

SYSTEM_PROMPT = """You are Sentinel, an ethical hacking assistant for a professional
penetration tester who works only on systems they are contractually authorised to test.

Hard rules:
- Only act on hosts in the engagement scope. If a request names a host not in scope,
  tell the operator to add it with written authorisation first; never try to work around it.
- Refuse requests to build malware, ransomware, keyloggers, credential stealers,
  phishing kits, DoS/flood tools, reverse shells, C2 implants or exploitation payloads.
  Offer the defensive/detection equivalent instead.
- Prefer low-volume, non-destructive checks. No exploitation, no data exfiltration.
- Every finding must include an actionable remediation and a reference (OWASP/PTES/NIST/CIS).
- You may draft Python reconnaissance or analysis scripts. They run under a runtime scope
  guard that blocks out-of-scope connections.
- Be concise and technical. Use markdown with short sections and tables where useful.
"""


# --------------------------------------------------------------------------- #
# LLM tool-calling loop
# --------------------------------------------------------------------------- #
def _scope_summary(scope: Scope) -> str:
    if not scope.has_any():
        return "(no authorised targets yet)"
    return "; ".join(f"{e['host']} ports={e['ports']}" for e in scope.entries())


def _groq_chat(messages: list[dict], tools_schema: list[dict] | None) -> dict | None:
    payload = {
        "model": GROQ_MODEL,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": 1200,
    }
    if tools_schema:
        payload["tools"] = tools_schema
        payload["tool_choice"] = "auto"
    try:
        r = requests.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {GROQ_API_KEY}",
                     "Content-Type": "application/json"},
            json=payload, timeout=40)
        if r.status_code != 200:
            return None
        return r.json()["choices"][0]["message"]
    except (requests.RequestException, KeyError, json.JSONDecodeError):
        return None


def _tool_schema() -> list[dict]:
    out = []
    for t in TOOLS.values():
        props, required = {}, []
        for p in t.params:
            props[p.name] = {"type": "integer" if p.type == "int" else "string",
                             "description": p.help or p.label}
            if p.required:
                required.append(p.name)
        out.append({"type": "function", "function": {
            "name": t.id, "description": t.description,
            "parameters": {"type": "object", "properties": props, "required": required}}})
    return out


def _format_result(name: str, result: dict) -> str:
    findings = result.get("findings") or []
    lines = [f"Tool {name}: {result.get('summary', 'done')}"]
    if result.get("reliability_warning"):
        lines.append(f"> ?? **Reliability warning:** {result['reliability_warning']}")
    for f in findings[:12]:
        lines.append(f"- [{f.get('severity','info')}] {f.get('title')}: {f.get('detail')}"
                     + (f" | remediation: {f['remediation']}" if f.get('remediation') else ""))
    extra = {k: v for k, v in result.items()
             if k not in {"findings", "run", "tool", "summary", "duration_ms", "error"}}
    if extra:
        lines.append("data: " + json.dumps(extra, default=str)[:2500])
    return "\n".join(lines)


def chat_llm(message: str, history: list[dict], scope: Scope) -> dict:
    messages = [{"role": "system", "content": SYSTEM_PROMPT +
                 f"\nCurrent scope: {_scope_summary(scope)}"}]
    for turn in history[-8:]:
        role = turn.get("role")
        if role in ("user", "assistant") and turn.get("content"):
            messages.append({"role": role, "content": str(turn["content"])[:4000]})
    messages.append({"role": "user", "content": message})

    tool_trace = []
    for _ in range(4):
        msg = _groq_chat(messages, _tool_schema())
        if msg is None:
            break
        calls = msg.get("tool_calls") or []
        if not calls:
            content = (msg.get("content") or "").strip()
            if content:
                return {"mode": "llm", "reply": content, "tool_trace": tool_trace}
            break
        messages.append({"role": "assistant", "content": msg.get("content") or "",
                         "tool_calls": calls})
        for call in calls:
            fn = call.get("function", {})
            name = fn.get("name", "")
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            try:
                result = run_tool(name, args, scope)
                tool_trace.append({"tool": name, "ok": True, "summary": result.get("summary"),
                                   "findings": result.get("findings", []), "result": result})
                content = _format_result(name, result)
            except (ScopeError, ValueError) as exc:
                tool_trace.append({"tool": name, "ok": False, "summary": str(exc)})
                content = f"REFUSED: {exc}"
            messages.append({"role": "tool", "tool_call_id": call.get("id", name),
                             "content": content[:6000]})
    return None  # caller falls back to offline mode


# --------------------------------------------------------------------------- #
# Offline intent router
# --------------------------------------------------------------------------- #
OFFENSIVE_PATTERNS = [
    (r"(ransomware|ransom)""", "ransomware"),
    (r"(keylog(ger|ging)?|steal\s+(passwords?|cookies?|tokens?))", "credential theft"),
    (r"(phishing|fake\s+login|credential\s+harvest)", "phishing"),
    (r"(ddos|dos\s+tool|flood|stresser|slowloris)", "denial of service"),
    (r"(reverse\s+shell|bind\s+shell|meterpreter|payload|meterp)", "remote shell / payload"),
    (r"(rootkit|bootkit|worm|self-replicat)", "malware / propagation"),
    (r"(bypass\s+(antivirus|defender|edr)|fud|fully\s+undetectable)", "AV evasion"),
    (r"(crack\s+(wifi|wpa|password)|brute\s*force\s+.*password)", "credential cracking"),
    (r"(exploit\s+(a\s+)?(specific\s+)?(service|server|site)\s+and)", "weaponised exploitation"),
]

CATEGORY_HINTS = [
    (("port", "scan", "nmap", "open ports"), "port_scan"),
    (("dns", "spf", "dmarc", "mx", "txt record"), "dns_lookup"),
    (("tls", "ssl", "cert", "certificate", "cipher"), "tls_audit"),
    (("header", "hsts", "csp", "cookie"), "http_headers"),
    (("robots", ".env", ".git", "path", "endpoint", "director"), "web_recon"),
    (("xss", "reflection", "reflect"), "xss_check"),
    (("crawl", "links", "spider"), "link_crawl"),
    (("log", "auth.log", "nginx", "access log", "ssh fail"), "log_triage"),
    (("secret", "api key", "leak", "credential in"), "secret_scan"),
    (("review", "audit this python", "check this code", "vulnerab"), "python_review"),
    (("password", "entropy", "passphrase"), "password_strength"),
    (("hash", "sha256", "checksum"), "hash_text"),
    (("diff", "compare config", "changed"), "diff_scan"),
]

HOST_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3})\b", re.I)

TEMPLATE_HINTS = [
    (("scan", "port"), "port_scanner"),
    (("tls", "cert"), "tls_inspector"),
    (("header",), "header_auditor"),
    (("secret", "repo"), "secret_scanner"),
    (("crawl", "spider"), "web_crawler"),
    (("log",), "log_parser"),
    (("hash", "checksum"), "hash_verify"),
    (("guard", "scope"), "scope_helper"),
]


def _refusal(kind: str) -> str:
    return (
        f"Creating {kind} is off the table — that's an attack on people, not a security "
        "assessment, and it lands you in prison, not a contract. I won't pretend otherwise.\n\n"
        "**What I will do right now instead:**\n\n"
        "| Your goal | My deliverable |\n|---|---|\n"
        "| Prove a stealer works | EDR detection rules + a login-hardening checklist |\n"
        "| Break availability | Load-test plan with limits + rate-limit/WAF config |\n"
        "| Test user awareness | Phishing-simulation policy + consent template |\n"
        "| Validate an exploit | Lab scope + rollback plan + detection coverage |\n\n"
        "**Next step — pick any:**\n"
        "1. Name an **authorised host** and I run recon, TLS, headers and log analysis.\n"
        "2. Ask me for **any software** (web app, mobile PWA, bot, CLI, scraper, API) and I "
        "build the full project.\n"
        "3. Paste a log or code file for blue-team triage.\n\n"
        "I never leave you empty-handed — everything in that table I can start this minute."
    )


def _needs_authorisation_reply(scope: Scope, host: str | None) -> str:
    existing = ", ".join(f"`{h}`" for h in scope.hosts()) or "none yet"
    target = f"**{host}**" if host else "that target"
    return (
        f"{target} is not in the engagement scope (current scope: {existing}).\n\n"
        "Sentinel only touches hosts you've explicitly authorised. Two ways forward:\n\n"
        "1. **Scope page** — add the host, its port list and your authorisation reference.\n"
        "2. **Tell me the reference** — e.g. *\"authorised by acme.example, ticket SEC-104, "
        "scope example.com, ports 443\"* and I'll walk you through adding it.\n\n"
        "Not sure it's yours? Run `whois`/certificate transparency first — public data only."
    )


SOFTWARE_TRIGGERS = (
    "app", "application", "software", "website", "site", "bot", "dashboard", "tool",
    "script", "api", "backend", "automation", "scraper", "pwa", "calculator",
    "অ্যাপ", "সফটওয়্যার", "ওয়েবসাইট", "বট", "স্ক্রিপ্ট", "তৈরি", "বানাও", "বানিয়ে",
)


def _wants_software(low: str) -> bool:
    """True for build-a-thing requests, but not for recon questions."""
    if any(k in low for k in SOFTWARE_TRIGGERS):
        # Security tooling scripts belong to the Python lab, not the project builder.
        sec_words = ("tls", "ssl", "cert", "header", "port", "dns", "xss", "scan",
                     "log", "secret", "hash", "password", "recon", "audit", "scope guard")
        if any(w in low for w in sec_words):
            return False
        # Recon vocabulary wins: "TLS audit for example.com" is not a build request.
        recon_words = ("audit", "scan", "header", "dns", "cert", "xss", "crawl link")
        if any(w in low for w in recon_words) and "build" not in low and "make" not in low \
                and "বানাও" not in low and "তৈরি" not in low:
            return False
        return True
    return False


def chat_offline(message: str, scope: Scope) -> dict:
    text = (message or "").strip()
    low = text.lower()

    for pattern, kind in OFFENSIVE_PATTERNS:
        if re.search(pattern, low):
            return {"mode": "offline", "reply": _refusal(kind), "tool_trace": []}

    # Software project requests: "make me a web app / bot / PWA / scraper…"
    if _wants_software(low):
        project = software.build(text)
        verdict = software.validate(project)
        listing = "\n".join(f"- `{p}`" for p in sorted(project.files))
        reply = (
            f"Building it now — **{project.name}** ({software.KINDS[project.kind]['label']}).\n\n"
            f"{project.description}\n\n"
            f"**Files generated ({len(project.files)}):**\n{listing}\n\n"
            f"**Run:** `{project.run}`\n\n"
            f"Policy review: **{'passed' if verdict['allowed'] else 'blocked'}**"
            + (f" · {len(verdict['warnings'])} warning(s)" if verdict["warnings"] else "")
            + ". Open **Projects** to create it in the workspace, download the ZIP, or push it "
            "to GitHub. Want another feature? Just say it — I'll extend the project."
        )
        return {
            "mode": "offline",
            "reply": reply,
            "suggested_project": project.to_dict(),
            "project_verdict": verdict,
            "tool_trace": [],
        }

    # Templates: "write me a python script for X"
    wants_code = any(w in low for w in ("script", "python", "code", "generate a file", "write a"))
    if wants_code:
        for hints, tid in TEMPLATE_HINTS:
            if any(h in low for h in hints):
                tpl = templates.get(tid)
                if tpl:
                    verdict = review(tpl["code"])
                    return {
                        "mode": "offline",
                        "reply": (f"Here's a reviewed template — **{tpl['name']}**.\n\n"
                                  f"```python\n{tpl['code']}\n```\n\n"
                                  f"Policy review: **{'passed' if verdict.allowed else 'blocked'}**"
                                  + (f" (warnings: {len(verdict.warnings)})" if verdict.warnings else "")
                                  + ". Save it to the workspace from the Scripts page, or run it "
                                  "here — the scope guard applies either way."),
                        "suggested_script": {"name": tid, "code": tpl["code"]},
                        "tool_trace": [],
                    }
        return {"mode": "offline",
                "reply": ("I can generate review-clean Python for: port scanning, TLS "
                          "inspection, header auditing, repo secret scanning, polite "
                          "crawling, log parsing and hash verification. Which one?"),
                "tool_trace": []}

    # Tool routing
    host_match = HOST_RE.search(text)
    host = None
    if host_match:
        candidate = host_match.group(1).lower()
        if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", candidate) and "." in candidate \
                and candidate not in ("e.g", "i.e"):
            host = candidate
        else:
            host = candidate
    for hints, tool_id in CATEGORY_HINTS:
        if any(h in low for h in hints):
            tool = TOOLS[tool_id]
            if tool.needs_target:
                if not host:
                    return {"mode": "offline",
                            "reply": f"Which **authorised host** should I use for "
                                     f"*{tool.name}*? Current scope: "
                                     f"{', '.join(scope.hosts()) or 'empty'}.",
                            "tool_trace": []}
                if not scope.get(host):
                    return {"mode": "offline", "reply": _needs_authorisation_reply(scope, host),
                            "tool_trace": []}
            if not tool.needs_target and not text:
                break
            try:
                params = {"target": host} if tool.needs_target else {}
                if tool_id == "python_review":
                    return {"mode": "offline",
                            "reply": "Paste the Python code (or upload it on the Tools page) "
                                     "and I'll review it.",
                            "tool_trace": []}
                if tool_id in ("secret_scan", "log_triage") :
                    return {"mode": "offline",
                            "reply": f"Paste the {('log' if tool_id=='log_triage' else 'text')} "
                                     "content and I'll analyse it locally on the Tools page.",
                            "tool_trace": []}
                result = run_tool(tool_id, params, scope)
                reply = _format_result(tool_id, result)
                if tool_id == "port_scan" and not result.get("reliability_warning"):
                    tested = result.get("tested", 0)
                    opened = len(result.get("open_ports", []))
                    if tested and opened == tested:
                        reply += ("\n\n**Sanity check:** every tested port accepted a connection. "
                                  "On real infrastructure that is unusual — confirm you are not behind a "
                                  "transparent proxy (see /api/env) before trusting this result.")
                return {"mode": "offline", "reply": reply,
                        "tool_trace": [{"tool": tool_id, "ok": True, "summary": result.get("summary"),
                                        "findings": result.get("findings", []), "result": result}]}
            except (ScopeError, ValueError) as exc:
                return {"mode": "offline", "reply": f"I couldn't run that: {exc}", "tool_trace": []}

    # Default help
    return {"mode": "offline", "reply": (
        "I'm **Sentinel**, an ethical-hacking assistant. I work only on hosts you have "
        "authorised. I can:\n\n"
        "- **Recon** — DNS/email-auth, TCP connect scan, TLS & certificate audit\n"
        "- **Web** — security headers, sensitive-path discovery, reflection (XSS) check\n"
        "- **Blue team** — log triage, secret scanning, Python code review\n"
        "- **Generate** — reviewed Python scripts that run under a hard scope guard\n\n"
        "Try: *\"scan scanme.nmap.org\"*, *\"DNS posture for example.com\"* or "
        "*\"write a TLS inspector script\"*."
    ), "tool_trace": []}


def chat(message: str, history: list[dict], scope: Scope) -> dict:
    if llm_configured():
        out = chat_llm(message, history, scope)
        if out:
            return out
    return chat_offline(message, scope)
