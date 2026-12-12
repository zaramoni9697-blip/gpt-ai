"""Sentinel configuration and workspace layout.

Everything the app needs lives under the repo root so the workspace is
self-contained and easy to inspect / version-control.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKSPACE = Path(os.environ.get("SENTINEL_WORKSPACE", ROOT / "workspace"))
SCRIPTS_DIR = WORKSPACE / "scripts"
REPORTS_DIR = WORKSPACE / "reports"
PROJECTS_DIR = WORKSPACE / "projects"
SCOPE_FILE = WORKSPACE / "scope.json"
RUNS_LOG = WORKSPACE / "runs.jsonl"

STATIC_DIR = ROOT / "sentinel" / "static"

# Generation provider (optional). Sentinel works fully offline without it.
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "").strip()
GROQ_MODEL = os.environ.get("SENTINEL_LLM_MODEL", "openai/gpt-oss-20b").strip()
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"

# Per-account audit token. Generated once and stored outside of git
# (.gitignore covers workspace/). Without it the UI cannot approve engagements
# or run tools -- this is the machine-level authorisation guard.
# Override with SENTINEL_TOKEN for a managed deployment.
_TOKEN_FILE = WORKSPACE / ".audit_token"

# Dev-convenience: allow the console to unlock without pasting the token.
# Off by default; only enable on a trusted/preview deployment.
AUTO_LOGIN = os.environ.get("SENTINEL_AUTO_LOGIN", "0").strip() == "1"


def ensure_dirs() -> None:
    for d in (WORKSPACE, SCRIPTS_DIR, REPORTS_DIR, PROJECTS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def audit_token() -> str:
    """Return (creating if needed) the local audit token for this workspace."""
    override = os.environ.get("SENTINEL_TOKEN", "").strip()
    if override:
        return override
    ensure_dirs()
    if _TOKEN_FILE.exists():
        tok = _TOKEN_FILE.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = "sn-" + secrets.token_urlsafe(24)
    _TOKEN_FILE.write_text(tok, encoding="utf-8")
    try:
        os.chmod(_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return tok


def reset_token() -> str:
    ensure_dirs()
    tok = "sn-" + secrets.token_urlsafe(24)
    _TOKEN_FILE.write_text(tok, encoding="utf-8")
    return tok


def llm_configured() -> bool:
    return bool(GROQ_API_KEY)
