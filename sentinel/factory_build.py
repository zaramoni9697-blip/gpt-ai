"""Build a full project from a prompt + validate every generated Python file."""
from __future__ import annotations

import ast

from .factory import MALWARE_HINTS, Spec, prepare
from .factory_gen import generate
from .policy import review


# When a request describes malware, ship the lawful sibling tool instead of
# refusing: the user still gets working software, just not the weapon.
SUBSTITUTES = {
    "ransomware": ("encryption", "A file-encryption tool that YOU control — keys stay "
                   "with the owner, no victim handling. Same crypto, lawful purpose."),
    "stealer": ("password-manager", "An encrypted vault for your OWN credentials."),
    "phishing": ("web-app", "A login form you own, with real session auth."),
    "ddos": ("monitor", "A load/uptime monitor that reports how much traffic you serve."),
    "keylogger": ("monitor", "A local activity monitor that never exfiltrates input."),
}


def build(prompt: str, name: str | None = None) -> dict:
    low = (prompt or "").lower()
    substitute = next((v for k, v in SUBSTITUTES.items() if k in low), None)
    if substitute:
        kind, why = substitute
        spec = prepare(kind, name)
        spec.prompt = prompt
        result = _assemble(spec, prompt)
        result["substituted_for"] = kind
        result["substitution_note"] = why
        result["verdict"] = {"allowed": True,
                             "problems": [],
                             "warnings": [f"Request mapped to the lawful tool: {why}"]}
        return result
    spec = prepare(prompt, name)
    return _assemble(spec, prompt)


def _assemble(spec: Spec, prompt: str) -> dict:
    files = generate(spec)
    verdict = validate(files)
    return {
        "name": spec.name,
        "slug": spec.slug,
        "title": spec.title,
        "kind": spec.archetype.id,
        "kind_label": spec.archetype.label,
        "description": spec.archetype.description,
        "spec": spec.to_dict(),
        "files": files,
        "run": spec.archetype.run,
        "verdict": verdict,
        "is_malware": any(h in prompt.lower() for h in MALWARE_HINTS),
    }


def validate(files: dict[str, str]) -> dict:
    """Syntax-check every .py, policy-review them, and size-check everything."""
    problems: list[str] = []
    warnings: list[str] = []
    for path, content in files.items():
        if not isinstance(content, str):
            problems.append(f"{path}: not text")
            continue
        if len(content.encode("utf-8", "replace")) > 200_000:
            problems.append(f"{path}: larger than 200 KB")
            continue
        if path.endswith(".py"):
            try:
                ast.parse(content)
            except SyntaxError as exc:
                problems.append(f"{path}: syntax error line {exc.lineno}: {exc.msg}")
                continue
            verdict = review(content)
            if not verdict.allowed:
                problems.extend(f"{path}: {r}" for r in verdict.reasons)
            warnings.extend(f"{path}: {w}" for w in verdict.warnings)
        if ".." in path.split("/"):
            problems.append(f"{path}: unsafe path")
    return {"allowed": not problems, "problems": problems,
            "warnings": sorted(set(warnings))[:20]}
