"""Environment self-check.

Cloud sandboxes frequently sit behind a transparent egress proxy that *accepts*
every TCP connection. In that case a TCP connect scan reports every port as
"open", which is worse than no result at all. This module detects that behaviour
so the console can warn the operator and the scan results can be marked
unreliable.
"""
from __future__ import annotations

import socket

PROBE_HOST = "example.com"
PROBE_PORTS = (9, 9999, 31337, 54321)
PROBE_TIMEOUT = 2.0


def probe() -> dict:
    """Return {'transparent_proxy': bool, 'details': [...]}"""
    accepted = []
    for port in PROBE_PORTS:
        sock = socket.socket()
        sock.settimeout(PROBE_TIMEOUT)
        try:
            if sock.connect_ex((PROBE_HOST, port)) == 0:
                accepted.append(port)
        except OSError:
            pass
        finally:
            sock.close()
    transparent = len(accepted) >= 3
    return {
        "transparent_proxy": transparent,
        "accepted_ports": accepted,
        "probe_host": PROBE_HOST,
        "message": (
            "Every probed port accepted a connection on a public host that should "
            "refuse them. This environment is behind a transparent egress proxy: "
            "TCP connect scans will report false positives. Run Sentinel on a host "
            "with direct egress for trustworthy port results."
            if transparent else
            "Direct egress looks normal; active scan results are trustworthy."
        ),
    }
