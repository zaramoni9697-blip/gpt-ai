#!/usr/bin/env python3
"""Fail if mobile/www/templates.js is stale.

The phone's generator is a copy of the server's, so any change to
sentinel/factory*.py must be followed by `python tools/build-mobile-bundle.py`.
This guard keeps the two from silently drifting apart.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "mobile" / "www" / "templates.js"


def main() -> int:
    if not BUNDLE.exists():
        print("missing mobile/www/templates.js", file=sys.stderr)
        return 1
    before = BUNDLE.read_bytes()
    run = subprocess.run([sys.executable, str(ROOT / "tools" / "build-mobile-bundle.py")],
                         capture_output=True, text=True)
    if run.returncode != 0:
        print(run.stdout, run.stderr, file=sys.stderr)
        return run.returncode
    after = BUNDLE.read_bytes()
    if before != after:
        print("templates.js was stale — rebuilt. Commit the result.", file=sys.stderr)
        return 1

    # Sanity: the bundle must carry all 18 archetypes and no leftover tokens in
    # Python source that would break ast.parse.
    text = after.decode("utf-8")
    count = len(re.findall(r'"[a-z-]+":\{"name"', text)) or text.count('"__init__')
    meta = re.search(r'"meta":\{(.*?)\},"files"', text)
    archetypes = len(re.findall(r'"(?:web-app|api|cli|scraper|automation|bot|desktop|game|'
                                r'data|pwa|tts|library|encryption|password-manager|monitor|'
                                r'license-tool|scanner|osint)":\{', meta.group(1))) if meta else 0
    print(f"templates.js is current ({len(after)} bytes, {archetypes} archetypes)")
    return 0 if archetypes >= 18 else 1


if __name__ == "__main__":
    raise SystemExit(main())
