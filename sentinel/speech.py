"""Bengali neural text-to-speech — dependency-free implementation.

Speaks to Microsoft Edge's "Read Aloud" neural TTS service over a plain
WebSocket built from the standard library only. No API key, no paid service,
no pip package required.

Important: the primary voice experience in the mobile app is the *phone's own*
Bengali voice (Android/iOS ship one). This endpoint is the higher-quality
server-side option when the deployment has outbound access to the service.

If synthesis fails for any reason the API returns `available: false` with a
reason, and the client falls back to device speech. It never breaks the app.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import socket
import ssl
import struct
import time
from pathlib import Path

from .config import WORKSPACE

CACHE_DIR = WORKSPACE / "audio"

HOST = "speech.platform.bing.com"
PATH_TMPL = ("/consumer/speech/synthesize/readaloud/edge/v1"
             "?TrustedClientToken=6A5AA1D4EAFF4E9FB37E23D68491D6F4"
             "&ConnectionId={cid}")
ORIGIN = "chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0")

VOICES = ("bn-BD-NabanitaNeural", "bn-IN-TanishaaNeural", "bn-IN-BashkarNeural")
MAX_CHARS = 1200
OUTPUT_FORMAT = "audio-24khz-48kbitrate-mono-mp3"


def _clean(text: str) -> str:
    text = re.sub(r"```[\s\S]*?```", " ", text or "")
    text = re.sub(r"[#*_>`|]", " ", text)
    text = re.sub(r"\[(.*?)\]\(.*?\)", r"\1", text)
    return re.sub(r"\s+", " ", text).strip()[:MAX_CHARS]


# --------------------------------------------------------------------------- #
# Minimal RFC 6455 client
# --------------------------------------------------------------------------- #
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed while reading frame")
        buf.extend(chunk)
    return bytes(buf)


def _read_frame(sock: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _recv_exact(sock, 2)
    opcode = b1 & 0x0F
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    mask = _recv_exact(sock, 4) if b2 & 0x80 else b"\x00\x00\x00\x00"
    payload = _recv_exact(sock, length) if length else b""
    if b2 & 0x80:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    return opcode, payload


def _send_frame(sock: socket.socket, payload: bytes, opcode: int = 0x1) -> None:
    mask = secrets.token_bytes(4)
    masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += struct.pack("!H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", n)
    sock.sendall(bytes(header) + mask + masked)


def _connect(cid: str, timeout: float = 12.0) -> ssl.SSLSocket:
    raw = socket.create_connection((HOST, 443), timeout=timeout)
    ctx = ssl.create_default_context()
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    sock.settimeout(timeout)
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    request = (
        f"GET {PATH_TMPL.format(cid=cid)} HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Origin: {ORIGIN}\r\n"
        f"User-Agent: {UA}\r\n\r\n"
    )
    sock.sendall(request.encode())
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    head = response.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    if "101" not in head.split("\r\n")[0]:
        sock.close()
        raise ConnectionError(f"websocket upgrade refused: {head.splitlines()[0] if head else 'no response'}")
    return sock


def _ssml(text: str, voice: str) -> str:
    escaped = (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    return (
        f"<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='bn-BD'>"
        f"<voice name='{voice}'><prosody rate='+0%' pitch='+0Hz'>{escaped}</prosody></voice>"
        "</speak>"
    )


def _synthesize_blocking(text: str, voice: str, timeout: float = 20.0) -> bytes:
    cid = secrets.token_hex(16)
    sock = _connect(cid, timeout)
    try:
        config = {
            "context": {
                "synthesis": {
                    "audio": {
                        "metadataoptions": {"sentenceBoundaryEnabled": "false",
                                            "wordBoundaryEnabled": "false"},
                        "outputFormat": OUTPUT_FORMAT,
                    }
                }
            }
        }
        ts = time.strftime("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)",
                           time.gmtime())
        header = f"X-Timestamp:{ts}\r\nContent-Type:application/json; charset=utf-8\r\nPath:speech.config\r\n\r\n"
        _send_frame(sock, (header + json.dumps(config)).encode())

        ssml = _ssml(text, voice)
        header = f"X-RequestId:{cid}\r\nContent-Type:application/ssml+xml\r\nPath:ssml\r\n\r\n"
        _send_frame(sock, (header + ssml).encode())

        audio = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                opcode, payload = _read_frame(sock)
            except (socket.timeout, ConnectionError):
                break
            if opcode == 0x8:  # close
                break
            if opcode == 0x2:  # binary: 2-byte header len + text header + audio
                if len(payload) < 2:
                    continue
                hlen = struct.unpack("!H", payload[:2])[0]
                audio.extend(payload[2 + hlen:])
            elif opcode == 0x1:  # text: look for turn.end
                if b"turn.end" in payload:
                    break
        return bytes(audio)
    finally:
        try:
            _send_frame(sock, b"", opcode=0x8)
        except OSError:
            pass
        sock.close()


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def available() -> bool:
    """Report whether a server-side synthesis attempt is worth making."""
    return True  # works whenever outbound 443 to the TTS host is allowed


def speak(text: str) -> tuple[bytes | None, str]:
    """Return (mp3 bytes, cache key) or (None, reason)."""
    clean = _clean(text)
    if not clean:
        return None, "empty text"

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(("bn" + clean).encode()).hexdigest()[:24]
    path = CACHE_DIR / f"{digest}.mp3"
    if path.exists() and path.stat().st_size > 1000:
        return path.read_bytes(), digest

    last = ""
    for voice in VOICES:
        try:
            audio = _synthesize_blocking(clean, voice)
            if audio and len(audio) > 1000:
                path.write_bytes(audio)
                return audio, digest
            last = "service returned no audio"
        except Exception as exc:
            last = f"{type(exc).__name__}: {exc}"
            continue
    return None, last or "synthesis failed"


def voices() -> list[dict]:
    return [{"id": v, "language": v.split("-")[0] + "-" + v.split("-")[1]} for v in VOICES]
