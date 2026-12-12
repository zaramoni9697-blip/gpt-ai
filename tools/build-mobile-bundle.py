#!/usr/bin/env python3
"""Regenerate mobile/www/templates.js from the Python factory.

The phone must produce byte-identical projects to the server, so the templates
are extracted from the real generators rather than reimplemented in JavaScript.
Run this after changing sentinel/factory*.py, then commit the result.

    python tools/build-mobile-bundle.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sentinel.factory import BANGLA_LABELS  # noqa: E402
from sentinel.factory_build import build  # noqa: E402

# One canonical prompt per archetype. Each was verified to execute (17/17 in
# tests), so the phone ships exactly the code the server ships.
CANON = {
    "web-app": "make me a shop management web app with login and csv export",
    "api": "build a REST API for invoices",
    "cli": "make a command line tool",
    "scraper": "make a scraper that monitors product prices",
    "automation": "make an automation script to organise files",
    "bot": "build a telegram bot",
    "desktop": "make a desktop expense tracker app",
    "game": "make a snake game",
    "data": "make a data pipeline with a report",
    "pwa": "make an installable mobile app",
    "tts": "বাংলা ভয়েস অ্যাপ বানাও",
    "library": "make a python library package",
    "encryption": "make an encryption tool",
    "password-manager": "make a password manager",
    "monitor": "make an uptime monitor",
    "license-tool": "make a license key generator for my product",
    "scanner": "make a scanner to audit my own website",
    "osint": "make an osint dns lookup tool",
}

TITLE_TOKEN = "%%TITLE%%"
NAME_TOKEN = "%%NAME%%"


def main() -> int:
    bundle: dict[str, dict[str, str]] = {}
    meta: dict[str, dict[str, str]] = {}

    for kind, prompt in CANON.items():
        result = build(prompt)
        if result["kind"] != kind:
            raise SystemExit(f"{prompt!r} detected as {result['kind']}, expected {kind}")
        if not result["verdict"]["allowed"]:
            raise SystemExit(f"{kind}: policy blocked {result['verdict']}")

        files = {}
        title, name = result["title"], result["name"]
        # For library projects the generator picks an importable package name
        # from the title. Recover it so the phone can re-derive it per request.
        pkg = None
        if result["kind"] == "library":
            for candidate in result["files"]:
                if candidate.endswith("/__init__.py"):
                    pkg = candidate.split("/")[0]
                    break
        for path, content in result["files"].items():
            if pkg:
                content = content.replace(pkg, "\x00PKG\x00")
                path = path.replace(pkg, "\x00PKG\x00")
            # Replace the *whole* title/name only where they stand alone.
            # A bare str.replace() corrupts identifiers like `snake_game`
            # when the project is called "Snake".
            if title:
                content = re.sub(
                    r"(?<![A-Za-z0-9_-])" + re.escape(title) + r"(?![A-Za-z0-9_-])",
                    TITLE_TOKEN, content)
            if name:
                content = re.sub(
                    r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])",
                    NAME_TOKEN, content)
            content = content.replace("\x00PKG\x00", "%%PKG%%")
            files[path.replace("\x00PKG\x00", "%%PKG%%")] = content

        bundle[kind] = files
        meta[kind] = {
            "label": result["kind_label"],
            "desc": result["description"],
            "run": result["run"],
            "bangla": BANGLA_LABELS.get(kind, result["kind_label"]),
        }

    payload = {"meta": meta, "files": bundle}
    out = ROOT / "mobile" / "www" / "templates.js"
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    out.write_text(
        "/* Generated from sentinel/factory_gen.py — do not edit by hand.\n"
        " * Regenerate with tools/build-mobile-bundle.py\n"
        f" * {len(bundle)} archetypes, {sum(len(v) for v in bundle.values())} files, "
        "identical to the server's output.\n */\n"
        f"window.SENTINEL_TEMPLATES = {body};\n",
        encoding="utf-8",
    )
    print(f"wrote {out} ({out.stat().st_size} bytes, "
          f"{len(bundle)} archetypes, {sum(len(v) for v in bundle.values())} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
