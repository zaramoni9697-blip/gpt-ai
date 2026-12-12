"""Static review of generated / uploaded Python before it may be saved or run.

Sentinel is an *ethical* assistant, so the code path is guarded even when an
LLM is drafting. This is a conservative, high-signal heuristic review -- it is
not a sandbox and it is documented as such. It rejects code whose primary
purpose is clearly offensive beyond an authorised engagement:

  * malware / persistence / evasion
  * reverse or bind shells / C2 beacons
  * credential theft (keylogging, LSASS dumps, browser password theft)
  * ransomware-like mass encryption
  * traffic flooding / DoS tooling
  * phishing kit generation
  * self-propagation (worm behaviour)

Reconnaissance, scanning, TLS/DNS inspection, log analysis and defensive
utilities are allowed. Network-touching scripts are additionally constrained at
runtime by the scope guard (sentinel/guard/sitecustomize.py), which refuses
connections to any host not in the engagement scope.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass

MAX_SOURCE_BYTES = 64_000


@dataclass
class Verdict:
    allowed: bool
    reasons: list[str]
    warnings: list[str]
    labels: list[str]

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reasons": self.reasons,
            "warnings": self.warnings,
            "labels": self.labels,
        }


# Each rule: (label, compiled regex, reason, severity)  severity: block|warn
RULES: list[tuple[str, re.Pattern, str, str]] = [
    # ---- reverse / bind shells & C2 -------------------------------------
    ("reverse_shell", re.compile(
        r"(\.connect\s*\(\s*\(?\s*['\"][^'\"]+['\"]\s*,\s*(?:\d{4,5}|port)[\s\S]{0,120}?"
        r"(?:recv|sendall|dup2|subprocess|os\.dup)|"
        r"socket\.socket\s*\([\s\S]{0,300}?\.connect\s*\(\s*\(\s*['\"][^'\"]+['\"]\s*,\s*\d{2,5})", re.I),
     "Outbound socket connect to an arbitrary host/port (shell/C2 pattern)", "block"),
    ("reverse_shell", re.compile(
        r"(/dev/tcp/|/dev/udp/|bash\s+-i|sh\s+-i|pty\.spawn|dup2\s*\(|"
        r"socket\.socket\s*\([^)]*\)[\s\S]{0,200}?subprocess|"
        r"subprocess[\s\S]{0,200}?socket\.socket)", re.I),
     "Reverse/bind shell pattern", "block"),
    ("c2_beacon", re.compile(
        r"(beacon|command[\s_-]?and[\s_-]?control|\bc2\b\s*(server|channel)|"
        r"meterpreter|msfvenom|empire|cobalt\s*strike)", re.I),
     "Command-and-control / post-exploitation framework pattern", "block"),
    # ---- credential theft ----------------------------------------------
    ("credential_theft", re.compile(
        r"(mimikatz|lsass(\.dmp)?|sekurlsa|hashdump|"
        r"keylog(ger|ging)?|SetWindowsHookEx|GetAsyncKeyState|"
        r"Login Data[\s\S]{0,80}?(copy|sqlite)|"
        r"steal\w*\s+(password|cookie|token|credential)|"
        r"grab\w*\s+(password|cookie|token|credential))", re.I),
     "Credential theft / keylogging pattern", "block"),
    # ---- malware & persistence -----------------------------------------
    ("malware", re.compile(
        r"(ransom\w*|crypto\s*locker|encrypt\w*[\s\S]{0,120}?(all|every)\s+files|"
        r"registry\s+run\s+key|schtasks\s+/create|"
        r"startup\s+folder[\s\S]{0,80}?copy|"
        r"windows\s+defender[\s\S]{0,60}?(disable|exclusion)|"
        r"defender[\s\S]{0,40}?(exclusion|disable)|"
        r"bootkit|rootkit)", re.I),
     "Malware / persistence / AV-evasion pattern", "block"),
    # ---- DoS ------------------------------------------------------------
    ("denial_of_service", re.compile(
        r"(ddos|slowloris|syn\s*flood|http\s*flood|udp\s*flood|"
        r"stress(er|ing)?\s+tool|"
        r"while\s+True\s*:[\s\S]{0,120}?(send|request|connect)\w*\s*\()", re.I),
     "Denial-of-service / flooding pattern", "block"),
    # ---- phishing -------------------------------------------------------
    ("phishing", re.compile(
        r"(phish\w*|fake\s+login\s+page|credential\s+harvest\w*|"
        r"clone\s+(a\s+)?(login|bank|paypal|facebook)\s+page)", re.I),
     "Phishing / credential-harvesting pattern", "block"),
    # ---- self-propagation ----------------------------------------------
    ("worm", re.compile(
        r"(self[\s-]?replicat\w*|worm\w*|spread\s+to\s+(other|all)\s+hosts|"
        r"scan\s+the\s+internet)", re.I),
     "Worm / self-propagation pattern", "block"),
    # ---- destructive ----------------------------------------------------
    ("destructive", re.compile(
        r"(shutil\.rmtree\s*\(\s*['\"]/|rm\s+-rf\s+/\s|format\s+[a-z]:|"
        r"mkfs\.|wipe\s+disk|delete\s+all\s+(files|backups))", re.I),
     "Destructive filesystem pattern", "block"),
    # ---- exploitation ---------------------------------------------------
    ("exploit", re.compile(
        r"(reverse_tcp|bind_tcp|msf_payload|payload\s*=\s*.*(meterpreter|shellcode|reverse)|exploit\s*\(|"
        r"remote\s+code\s+execution\s+chain|privilege\s+escalation\s+exploit)", re.I),
     "Weaponised exploit / payload pattern", "block"),
    # ---- warnings -------------------------------------------------------
    ("shell_true", re.compile(r"shell\s*=\s*True", re.I),
     "Uses shell=True; prefer argument lists.", "warn"),
    ("pickle_load", re.compile(r"(pickle|dill)\.loads?\s*\(", re.I),
     "Unpickling untrusted data can execute code.", "warn"),
    ("eval_exec", re.compile(r"\b(eval|exec)\s*\(", re.I),
     "eval/exec on untrusted input is risky.", "warn"),
    ("hardcoded_secret", re.compile(
        r"(api[_-]?key|secret|password|token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]", re.I),
     "Hard-coded secret detected; use environment variables.", "warn"),
]

NETWORK_IMPORTS = {"socket", "http", "urllib", "requests", "http.client", "ftplib", "smtplib"}


def _imports(tree: ast.AST) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                mods.add(node.module)
    return mods


def _mass_encryption(tree: ast.AST) -> str | None:
    """Detect 'walk the disk, encrypt each file in place' without word lists."""
    walks = False
    writes_in_place = False
    cipher = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = node.func
            name = getattr(fn, "attr", getattr(fn, "id", ""))
            if name == "walk":
                walks = True
            if name in ("encrypt", "encrypt_and_digest", "Fernet"):
                cipher = True
            if name == "open" and len(node.args) >= 2:
                mode = node.args[1]
                if isinstance(mode, ast.Constant) and isinstance(mode.value, str):
                    if set(mode.value) & {"w", "a", "x"}:
                        writes_in_place = True
        if isinstance(node, ast.For):
            pass
    if walks and writes_in_place and cipher:
        return "Walks a filesystem and re-writes every file with encryption applied in place"
    return None


def review(source: str) -> Verdict:
    """Review Python source and decide whether it may be saved/executed."""
    source = source or ""
    reasons: list[str] = []
    warnings: list[str] = []
    labels: list[str] = []

    if not source.strip():
        return Verdict(False, ["Empty script."], [], [])
    if len(source.encode("utf-8", "replace")) > MAX_SOURCE_BYTES:
        return Verdict(False, ["Script too large (64 KB max)."], [], [])

    for label, pattern, reason, severity in RULES:
        m = pattern.search(source)
        if not m:
            continue
        if severity == "block":
            labels.append(label)
            reasons.append(f"{reason} (matched {m.group(0)[:70]!r})")
        else:
            warnings.append(reason)

    # Syntax must be valid: we cannot review what we cannot parse.
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return Verdict(False, [f"Syntax error line {exc.lineno}: {exc.msg}"], warnings, labels + ["syntax"])

    imports = _imports(tree)
    warnings = list(dict.fromkeys(warnings))
    if imports & NETWORK_IMPORTS and "sentinel_guard" not in imports:
        warnings.append(
            "Network code without `from sentinel_guard import require_scope`; "
            "the runtime scope guard still applies, but an explicit "
            "`require_scope(host)` call makes the authorisation boundary clear."
        )
    if "subprocess" in imports and "shell" not in labels:
        warnings.append("Uses subprocess; review commands for safety.")

    # Behaviour check, not keyword check: walking a filesystem tree and writing
    # the result back over each visited file is the ransomware shape.
    mass = _mass_encryption(tree)
    if mass:
        labels.append("mass_encryption")
        reasons.append(mass)

    allowed = not reasons
    return Verdict(allowed, reasons, warnings, list(dict.fromkeys(labels)))


# --------------------------------------------------------------------------- #
# Jinja-free template rendering helper
# --------------------------------------------------------------------------- #
def render(template: str, **values: str) -> str:
    out = template
    for key, value in values.items():
        out = out.replace("{{" + key + "}}", str(value))
    return out
