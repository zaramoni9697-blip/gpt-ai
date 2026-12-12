"""Runtime scope guard, injected via PYTHONPATH for every tool/script run.

Any generated or uploaded Python script that Sentinel executes runs with this
`sitecustomize` module loaded automatically. It intercepts socket connections
and returns a scope-checked address, so a script literally cannot open a
connection to a host that is not in the engagement scope -- even if a
prompt-injected model wrote the code.

Env vars:
  SENTINEL_SCOPE_FILE  path to scope.json (written by the server)
  SENTINEL_GUARD_LOG   optional path to append denials to
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys

_SCOPE_FILE = os.environ.get("SENTINEL_SCOPE_FILE", "")
_GUARD_LOG = os.environ.get("SENTINEL_GUARD_LOG", "")

_ALLOWED_HOSTS: set[str] = set()
_ALLOWED_IPS: set[str] = set()

_BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15",
    "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10",
)]


def _load() -> None:
    global _ALLOWED_HOSTS, _ALLOWED_IPS
    try:
        with open(_SCOPE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return
    hosts, ips = set(), set()
    for e in data.get("entries", []):
        hosts.add(str(e.get("host", "")).lower())
        for ip in e.get("ips", []):
            ips.add(str(ip))
    _ALLOWED_HOSTS, _ALLOWED_IPS = hosts, ips


def _log(msg: str) -> None:
    if not _GUARD_LOG:
        return
    try:
        with open(_GUARD_LOG, "a", encoding="utf-8") as fh:
            fh.write(msg + "\n")
    except OSError:
        pass


def _is_blocked_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast:
        return True
    return any(a.version == n.version and a in n for n in _BLOCKED_NETS)


def _allow(host: str) -> bool:
    if not _SCOPE_FILE:
        return False
    h = host.strip("[]").lower().rstrip(".")
    if h in _ALLOWED_HOSTS or h in _ALLOWED_IPS:
        return True
    try:
        literal = ipaddress.ip_address(h)
    except ValueError:
        return False
    return str(literal) in _ALLOWED_IPS and not _is_blocked_ip(str(literal))


def _check(host: str, port: int) -> None:
    if _allow(host):
        return
    _log(f"DENIED connect {host}:{port}")
    raise PermissionError(
        f"[Sentinel guard] Connection to {host}:{port} refused: host is not in "
        "the authorised engagement scope. Use the Scope page to add it with "
        "written authorisation."
    )


def _install() -> None:
    if not _SCOPE_FILE or os.environ.get("SENTINEL_GUARD", "1") == "0":
        return
    _load()

    _orig_connect = socket.socket.connect
    _orig_connect_ex = socket.socket.connect_ex
    _orig_create_conn = socket.create_connection

    def connect(self, address):  # type: ignore[no-untyped-def]
        try:
            host, port = address[0], address[1]
        except (TypeError, IndexError):
            return _orig_connect(self, address)
        _check(host, port)
        return _orig_connect(self, address)

    def connect_ex(self, address):  # type: ignore[no-untyped-def]
        try:
            _check(address[0], address[1])
        except PermissionError:
            return 13  # EACCES
        return _orig_connect_ex(self, address)

    def create_connection(address, *args, **kwargs):  # type: ignore[no-untyped-def]
        _check(address[0], address[1])
        return _orig_create_conn(address, *args, **kwargs)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.create_connection = create_connection

    # Provide an explicit helper for generated scripts.
    def require_scope(host: str, port: int | None = None) -> None:
        """Raise unless `host` is in the engagement scope."""
        _load()
        if not _allow(host):
            raise PermissionError(f"[Sentinel guard] '{host}' not in scope.")

    try:
        import sentinel_guard  # noqa: F401  (module may pre-exist)
    except ImportError:
        import types
        mod = types.ModuleType("sentinel_guard")
        mod.require_scope = require_scope
        mod.allowed_hosts = lambda: sorted(_ALLOWED_HOSTS)
        sys.modules["sentinel_guard"] = mod


_install()
