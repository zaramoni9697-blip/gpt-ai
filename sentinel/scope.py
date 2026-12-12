"""Engagement scope + policy engine.

This module is the heart of Sentinel's ethics. *Every* active tool either takes
a `target` argument (validated here) or is purely local (bandit, hash, etc.).
No target = no network activity, full stop.

A scope entry is created only after the operator ticks the authorisation box,
which is enforced on the server. Denied hosts (0.0.0.0/8, 127/8, link-local,
RFC1918, metadata endpoints, *.internal, ...) can never be added, so an
engagement can only ever touch publicly routable infrastructure the operator
has explicitly authorised.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

from .config import SCOPE_FILE

DEFAULT_PORTS = [22, 80, 443, 8080, 8443]
MAX_PORTS = 100

# Hostnames that must never be reachable, whatever DNS says.
BLOCKED_HOST_SUFFIXES = (
    "localhost", ".localhost", ".local", ".internal", ".lan", ".localdomain",
    "metadata.google.internal", "instance-data", ".arpa",
)
BLOCKED_HOSTS_EXACT = {
    "localhost", "ip6-localhost", "metadata", "metadata.google.internal",
}

# Networks that must never be reachable.
BLOCKED_NETS = [
    ipaddress.ip_network(net) for net in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32",
    )
]


class ScopeError(ValueError):
    """Raised when a target is outside policy or the engagement scope."""


@dataclass
class Entry:
    host: str
    ips: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    note: str = ""
    created: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


def _norm_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[" ) and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ScopeError("Empty host.")
    if len(host) > 253 or not all(c.isalnum() or c in ".-:_" for c in host):
        raise ScopeError(f"Malformed host: {host!r}")
    if "/" in host or "@" in host or " " in host:
        raise ScopeError("Enter a bare hostname or IP, no scheme or path.")
    return host


def _check_ip(ip: str) -> None:
    addr = ipaddress.ip_address(ip)
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved \
            or addr.is_multicast or addr.is_unspecified:
        raise ScopeError(f"Blocked address (private/loopback/reserved): {ip}")
    for net in BLOCKED_NETS:
        if addr.version == net.version and addr in net:
            raise ScopeError(f"Blocked address network: {ip} ({net})")


def resolve(host: str) -> list[str]:
    """Resolve a host, enforcing hostname policy on the literal name first."""
    host = _norm_host(host)
    if host in BLOCKED_HOSTS_EXACT or any(host.endswith(s) for s in BLOCKED_HOST_SUFFIXES):
        raise ScopeError(f"Blocked hostname: {host}")
    try:
        literal = ipaddress.ip_address(host)
        _check_ip(str(literal))
        return [str(literal)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScopeError(f"DNS resolution failed for {host}: {exc}") from exc
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ScopeError(f"No addresses for {host}")
    for ip in ips:
        _check_ip(ip)
    return ips


def parse_ports(ports: Iterable[int] | str | None) -> list[int]:
    if ports is None or ports == "" or ports == []:
        return list(DEFAULT_PORTS)
    if isinstance(ports, str):
        ports = [p for p in ports.replace(",", " ").split() if p]
    out: list[int] = []
    for p in ports:
        try:
            n = int(p)
        except (TypeError, ValueError) as exc:
            raise ScopeError(f"Bad port: {p!r}") from exc
        if not 1 <= n <= 65535:
            raise ScopeError(f"Port out of range: {n}")
        if n not in out:
            out.append(n)
    if not out:
        raise ScopeError("No ports parsed.")
    if len(out) > MAX_PORTS:
        raise ScopeError(f"Too many ports ({len(out)}); maximum is {MAX_PORTS}.")
    return sorted(out)


# --------------------------------------------------------------------------- #
# Scope store
# --------------------------------------------------------------------------- #
class Scope:
    """Persistent engagement allow-list, stored as JSON on disk."""

    def __init__(self, path: Path = SCOPE_FILE):
        self.path = Path(path)
        self._entries: dict[str, Entry] = {}
        self.load()

    # -- io ----------------------------------------------------------------
    def load(self) -> None:
        self._entries = {}
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        for item in raw.get("entries", []):
            try:
                e = Entry(
                    host=item["host"],
                    ips=list(item.get("ips", [])),
                    ports=[int(p) for p in item.get("ports", [])],
                    note=item.get("note", ""),
                    created=float(item.get("created", time.time())),
                )
            except (KeyError, TypeError, ValueError):
                continue
            self._entries[e.host] = e

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated": time.time(),
            "entries": [e.to_dict() for e in self._entries.values()],
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    # -- queries -----------------------------------------------------------
    def entries(self) -> list[dict]:
        return [e.to_dict() for e in sorted(self._entries.values(), key=lambda x: x.host)]

    def hosts(self) -> list[str]:
        return sorted(self._entries)

    def get(self, host: str) -> Entry | None:
        try:
            return self._entries.get(_norm_host(host))
        except ScopeError:
            return None

    def ordered_ips(self, host: str) -> list[str]:
        """Resolved addresses, IPv4 first (more reliable egress)."""
        entry = self.get(host)
        ips = list(entry.ips) if entry and entry.ips else resolve(host)
        v4 = [ip for ip in ips if ":" not in ip]
        v6 = [ip for ip in ips if ":" in ip]
        return v4 + v6

    def has_any(self) -> bool:
        return bool(self._entries)

    # -- mutations ---------------------------------------------------------
    def add(self, host: str, *, authorised: bool, ports: Iterable[int] | str | None = None,
            note: str = "", resolve_now: bool = True) -> Entry:
        if not authorised:
            raise ScopeError(
                "You must confirm you have written authorisation from the target "
                "owner. Sentinel will not add unauthorised targets."
            )
        host = _norm_host(host)
        ports = parse_ports(ports)
        if resolve_now:
            ips = resolve(host)
        else:
            ips = []
        entry = Entry(host=host, ips=ips, ports=ports, note=note.strip()[:280])
        self._entries[host] = entry
        self.save()
        return entry

    def remove(self, host: str) -> bool:
        host = _norm_host(host)
        if host in self._entries:
            del self._entries[host]
            self.save()
            return True
        return False

    def clear(self) -> None:
        self._entries = {}
        self.save()

    # -- enforcement -------------------------------------------------------
    def check(self, target: str, port: int | None = None) -> Entry:
        """Return the matching scoped entry or raise `ScopeError`.

        The target must already be in the allow-list. Its resolved IPs are
        re-validated at call time so a malicious DNS change can't slip an
        internal address in between authorisation and execution.
        """
        entry = self.get(target)
        if entry is None:
            raise ScopeError(
                f"'{target}' is not in the engagement scope. Add it on the Scope "
                "page with your authorisation confirmation first."
            )
        for ip in entry.ips:
            _check_ip(ip)
        if not entry.ips:
            ips = resolve(entry.host)
            entry.ips = ips
            self.save()
        if port is not None and entry.ports and port not in entry.ports:
            raise ScopeError(
                f"Port {port} is not in the authorised port list for {entry.host} "
                f"({', '.join(map(str, entry.ports))})."
            )
        return entry
