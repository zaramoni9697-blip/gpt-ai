"""Safely execute a Python script with the scope guard injected.

Scripts run in a subprocess with:
  * a hard wall-clock timeout
  * a stripped/allow-listed environment
  * the `sitecustomize.py` scope guard on PYTHONPATH (network allow-list)
  * output capture capped to keep the UI responsive
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import SCOPE_FILE, WORKSPACE

GUARD_DIR = Path(__file__).resolve().parent / "guard"
DEFAULT_TIMEOUT = 45
MAX_OUTPUT = 60_000


@dataclass
class RunResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
        }


def run_script(source: str, *, timeout: int = DEFAULT_TIMEOUT, argv: list[str] | None = None) -> RunResult:
    import time

    WORKSPACE.mkdir(parents=True, exist_ok=True)
    tmpdir = Path(tempfile.mkdtemp(prefix="sentinel-run-", dir=str(WORKSPACE)))
    script = tmpdir / "script.py"
    script.write_text(source, encoding="utf-8")

    guard_log = tmpdir / "guard.log"
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(tmpdir),
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(GUARD_DIR),
        "SENTINEL_SCOPE_FILE": str(SCOPE_FILE),
        "SENTINEL_GUARD_LOG": str(guard_log),
    }
    # Bootstrap loads the guard inside the sandbox process, then runs the script
    # via runpy so the guard cannot be bypassed by `-S`/`-I`.
    bootstrap = tmpdir / "bootstrap.py"
    bootstrap.write_text(
        "import importlib.util, runpy, sys\n"
        "def _load_guard(path):\n"
        "    spec = importlib.util.spec_from_file_location('sentinel_scope_guard', path)\n"
        "    mod = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(mod)\n"
        "    return mod\n"
        f"_load_guard({str(GUARD_DIR / 'sitecustomize.py')!r})\n"
        f"sys.path.insert(0, {str(GUARD_DIR)!r})\n"
        f"sys.argv = [{str(script)!r}] + {argv!r}\n"
        f"runpy.run_path({str(script)!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    started = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(bootstrap), *argv],
            cwd=str(tmpdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=max(1, min(int(timeout), 120)),
        )
        code, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        code = 124
        out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        err += f"\n[sentinel] execution timed out after {timeout}s"
    finally:
        duration_ms = int((time.monotonic() - started) * 1000)

    # `-S` disables site, so inject the guard explicitly via a bootstrap if needed.
    guard_lines = ""
    if guard_log.exists():
        guard_lines = guard_log.read_text(encoding="utf-8", errors="replace")[-4000:]
        if guard_lines:
            err += "\n[sentinel guard]\n" + guard_lines

    try:
        shutil.rmtree(tmpdir, ignore_errors=True)
    except OSError:
        pass
    # reap stale run dirs from crashes (best effort, older than 1h)
    try:
        cutoff = time.time() - 3600
        for d in WORKSPACE.glob("sentinel-run-*"):
            if d.is_dir() and d.stat().st_mtime < cutoff:
                shutil.rmtree(d, ignore_errors=True)
    except OSError:
        pass

    return RunResult(
        ok=(code == 0 and not timed_out),
        exit_code=code,
        stdout=(out or "")[-MAX_OUTPUT:],
        stderr=(err or "")[-MAX_OUTPUT:],
        duration_ms=duration_ms,
        timed_out=timed_out,
    )
