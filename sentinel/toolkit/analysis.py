"""Local-only analysis tools (no network): Python security review, secret
scanning, log triage, password strength/breach helpers and hashing."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from ..policy import review

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}

PY_RULES = [
    ("sql_injection", re.compile(r"(execute|executemany)\s*\(\s*(f[\"']|[\"'].*%s|\".*\"\s*\+|.*\.format\()", re.I),
     "SQL query built with string formatting", "critical",
     "Use parameterised queries: cur.execute(sql, params)."),
    ("shell_injection", re.compile(r"(os\.system|os\.popen|subprocess\.\w+\([^)]*shell\s*=\s*True)", re.I),
     "Shell command execution", "high",
     "Avoid shell=True; pass argument lists and validate input."),
    ("eval_exec", re.compile(r"\b(eval|exec)\s*\(", re.I),
     "Dynamic code execution", "high", "Replace eval/exec with explicit parsing."),
    ("pickle", re.compile(r"(pickle|dill)\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*SafeLoader)", re.I),
     "Unsafe deserialisation", "high", "Use json or safe_load(SafeLoader=...)."),
    ("hardcoded_secret", re.compile(
        r"(password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*[\"'][^\"']{6,}[\"']", re.I),
     "Hard-coded credential", "high", "Move secrets to environment variables/secret manager."),
    ("weak_hash", re.compile(r"hashlib\.(md5|sha1)\s*\(", re.I),
     "Weak hash algorithm", "medium", "Use SHA-256+ or a password KDF (scrypt/argon2)."),
    ("insecure_random", re.compile(r"random\.(random|randint|choice)\s*\(", re.I),
     "Non-cryptographic randomness", "medium",
     "Use secrets module for tokens and passwords."),
    ("tls_verify_off", re.compile(r"(verify\s*=\s*False|_create_unverified_context|CERT_NONE)", re.I),
     "TLS verification disabled", "high", "Never disable certificate verification."),
    ("debug_true", re.compile(r"\b(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)", re.I),
     "Debug mode enabled", "medium", "Disable debug in production."),
    ("binding_all", re.compile(r"host\s*=\s*[\"']0\.0\.0\.0[\"']", re.I),
     "Service bound to all interfaces", "low", "Bind to localhost unless intentionally public."),
    ("http_url", re.compile(r"[\"']http://[a-z0-9.-]+", re.I),
     "Cleartext HTTP URL", "low", "Prefer HTTPS endpoints."),
]

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("AWS secret key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), "critical"),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "critical"),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "critical"),
    ("Stripe key", re.compile(r"\b[sr]k_(live|test)_[0-9A-Za-z]{16,}\b"), "critical"),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("Generic API key", re.compile(r"(?i)\b(api[_-]?key|secret|token)\b\s*[:=]\s*[\"']([A-Za-z0-9_\-]{16,})[\"']"), "high"),
]


def _mask(value: str) -> str:
    value = value.strip()
    return value[:4] + "…" + value[-4:] if len(value) > 10 else "…"


def _finding(title, severity, detail, target="", evidence="", remediation="") -> dict:
    return {"title": title, "severity": severity, "detail": detail, "target": target,
            "evidence": evidence or "", "remediation": remediation or ""}


# --------------------------------------------------------------------------- #
def python_review(source: str) -> dict:
    if not source.strip():
        return {"summary": "No code supplied", "findings": [], "verdict": None}
    verdict = review(source)
    findings = []
    for name, pattern, title, sev, fix in PY_RULES:
        for i, line in enumerate(source.splitlines(), 1):
            if pattern.search(line):
                findings.append(_finding(title, sev, f"{name} at line {i}", "",
                                         line.strip()[:200], fix))
                break
    verdict_dict = verdict.to_dict()
    if not verdict.allowed:
        for reason in verdict.reasons:
            findings.insert(0, _finding("Blocked pattern", "critical", reason, "",
                                        "", "Remove the offensive capability."))
    for w in verdict.warnings:
        findings.append(_finding("Review note", "info", w, "", "", ""))
    findings.append(_finding("Static review complete", "info",
        f"{len(findings)} issues before this summary line; syntax OK." if verdict.allowed
        else "Code rejected by policy.", "", "", ""))
    return {"summary": f"{len(findings)} findings · policy "
                       f"{'ALLOW' if verdict.allowed else 'BLOCK'}",
            "findings": findings, "verdict": verdict_dict}


def secret_scan(text: str) -> dict:
    findings = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for name, pattern, sev in SECRET_PATTERNS:
            m = pattern.search(line)
            if m:
                masked = _mask(m.group(0))
                findings.append(_finding(f"Possible {name}", sev,
                    f"Line {line_no}", "", f"{m.group(0)[:12]}… (masked {masked})",
                    "Revoke and rotate the credential; purge it from git history."))
    if not findings:
        findings.append(_finding("No secrets matched", "info",
            f"Scanned {len(text.splitlines())} lines against "
            f"{len(SECRET_PATTERNS)} credential signatures.", "", "", ""))
    return {"summary": f"{len(findings)} potential secrets", "findings": findings}


# --------------------------------------------------------------------------- #
LOG_PATTERNS = {
    "auth_failure": re.compile(r"(failed password|authentication failure|invalid user|login failed)", re.I),
    "auth_success_after_fail": re.compile(r"accepted password|session opened", re.I),
    "web_scan": re.compile(r"(\.env|\.git|phpmyadmin|wp-login|/admin|/shell|xmlrpc|\.php\?|union\s+select)", re.I),
    "sql_injection": re.compile(r"(union\s+(all\s+)?select|'\s*or\s*'1'='1|sleep\(\d|information_schema)", re.I),
    "path_traversal": re.compile(r"(\.\./\.\./|%2e%2e%2f|/etc/passwd)", re.I),
    "xss_attempt": re.compile(r"(<script|onerror\s*=|javascript:)", re.I),
    "command_injection": re.compile(r"(;\s*(cat|wget|curl|nc)\s|\|\s*(bash|sh)\b|\$\(.*\))", re.I),
    "sensitive_path": re.compile(r"(/\.aws/|/\.ssh/|id_rsa|config\.json|backup)", re.I),
}


def log_triage(text: str, limit: int = 5000) -> dict:
    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    ips: dict[str, int] = {}
    ip_re = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
    for i, line in enumerate(text.splitlines()):
        if i > limit:
            break
        for name, pattern in LOG_PATTERNS.items():
            if pattern.search(line):
                counts[name] = counts.get(name, 0) + 1
                examples.setdefault(name, [])
                if len(examples[name]) < 3:
                    examples[name].append(line.strip()[:220])
        m = ip_re.search(line)
        if m and not m.group(1).startswith(("10.", "192.168.", "127.")):
            ips[m.group(1)] = ips.get(m.group(1), 0) + 1

    findings = []
    title_map = {
        "auth_failure": ("Authentication failures", "high",
                         "Enable fail2ban/MFA and restrict SSH exposure."),
        "web_scan": ("Web vulnerability scanning observed", "medium",
                     "Review WAF rules; scan activity suggests automated enumeration."),
        "sql_injection": ("SQL injection attempts", "high", "Use parameterised queries; review WAF logs."),
        "path_traversal": ("Path traversal attempts", "high", "Normalise and validate file paths."),
        "xss_attempt": ("XSS probes", "medium", "Encode output and set CSP."),
        "command_injection": ("Command injection attempts", "critical",
                              "Never pass user input to a shell."),
        "sensitive_path": ("Access attempts to sensitive paths", "high",
                           "Confirm these paths are not served and access is logged."),
        "auth_success_after_fail": ("Successful authentication events", "info",
                                    "Correlate with failures for brute-force success."),
    }
    for name, cnt in sorted(counts.items(), key=lambda kv: -kv[1]):
        title, sev, fix = title_map.get(name, (name, "info", ""))
        findings.append(_finding(title, sev, f"{cnt} matching lines", "",
                                 "\n".join(examples.get(name, [])), fix))
    top_ips = sorted(ips.items(), key=lambda kv: -kv[1])[:8]
    if top_ips:
        findings.append(_finding("Most frequent public source IPs", "info",
            ", ".join(f"{ip} ({n})" for ip, n in top_ips), "", "", "Block or rate-limit as needed."))
    if not findings:
        findings.append(_finding("No suspicious patterns", "info",
            "The supplied log excerpt matched none of the detectors.", "", "", ""))
    return {"summary": f"{sum(counts.values())} suspicious lines across {len(counts)} categories",
            "counts": counts, "top_ips": top_ips[:8], "findings": findings}


# --------------------------------------------------------------------------- #
def hash_text(text: str) -> dict:
    data = text.encode()
    algos = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256,
             "sha512": hashlib.sha512}
    out = {name: fn(data).hexdigest() for name, fn in algos.items()}
    findings = [_finding("SHA-256 digest", "info", out["sha256"], "", "", "")]
    return {"summary": f"{len(text.encode())} bytes hashed", "hashes": out, "findings": findings}


def password_strength(password: str) -> dict:
    import math
    import string

    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += 32
    bits = round(len(password) * math.log2(pool), 1) if pool else 0.0
    common = {"password", "123456", "qwerty", "admin", "letmein", "welcome", "iloveyou"}
    findings = []
    if password.lower() in common or len(password) < 8:
        level, sev = "weak", "high"
        findings.append(_finding("Weak password", sev,
            "Too short or in the common-password list.", "", f"{bits} bits",
            "Use 14+ random characters or a passphrase; store as scrypt/argon2."))
    elif bits < 60:
        level, sev = "moderate", "medium"
        findings.append(_finding("Moderate password", sev, f"Estimated {bits} bits.",
                                 "", "", "Aim for 70+ bits of entropy."))
    else:
        level, sev = "strong", "info"
        findings.append(_finding("Strong password", sev, f"Estimated {bits} bits.", "", "", ""))
    return {"summary": f"{level} (~{bits} bits)", "bits": bits, "level": level,
            "findings": findings}


def diff_scan(before: str, after: str) -> dict:
    """Summarise what changed between two configuration dumps."""
    import difflib

    a, b = before.splitlines(), after.splitlines()
    added = [l for l in difflib.unified_diff(a, b, lineterm="", n=0) if l.startswith("+") and not l.startswith("+++")]
    removed = [l for l in difflib.unified_diff(a, b, lineterm="", n=0) if l.startswith("-") and not l.startswith("---")]
    findings = []
    risky = [l for l in added if re.search(r"(permit|allow|chmod 777|0\.0\.0\.0|debug|password)", l, re.I)]
    for l in risky[:6]:
        findings.append(_finding("Risky configuration addition", "medium",
            l[1:].strip()[:160], "", "", "Review before deploying."))
    findings.append(_finding("Configuration diff", "info",
        f"{len(added)} lines added, {len(removed)} removed.", "", "", ""))
    return {"summary": f"+{len(added)} / -{len(removed)} lines", "added": added[:100],
            "removed": removed[:100], "findings": findings}
