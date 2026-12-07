"""Sandboxed payload capture for wget/curl.

Real malware samples are the highest-value intel a shell honeypot can
collect, but this module reaches outbound to an attacker-chosen URL, which
is a different risk category to the rest of the honeypot: it is a
deliberate, scoped exception, not something smuggled into the
attacker-facing ``COMMAND_PATH`` (see ``test_startup.py``).

Safety rules, all enforced unconditionally (not configurable):

* Only ``http``/``https`` URLs are fetched. Nothing else (``file://``,
  ``ftp://``, ``gopher://``, ...) is attempted.
* The hostname is resolved and every resulting address is checked against
  a block-list of loopback/private/link-local/reserved/multicast ranges
  before connecting, so the honeypot cannot be used as an SSRF pivot
  against its own host or internal network (e.g. cloud metadata
  endpoints, 127.0.0.1, 192.168.0.0/16). This is a best-effort,
  resolve-then-connect check -- a DNS-rebinding attacker could still race
  it -- which is an accepted limitation given the feature is off by
  default and only reachable by an authenticated-as-attacker session.
* Downloads are capped in size and time (``capture.max_bytes``,
  ``capture.timeout_seconds``); anything over the cap is discarded, not
  truncated-and-kept.
* The fetched bytes are only ever written to disk under ``logs/captures/``
  and hashed. They are never executed, imported, unpickled, or otherwise
  interpreted by this module or by anything downstream of it.

Disabled by default (``config/honeypot.yaml`` -> ``capture_enabled``).
Every failure mode -- feature off, bad scheme, blocked host, DNS failure,
timeout, oversized body, disk error -- returns a failed ``CaptureResult``;
this module never raises.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from shared.config import get

_ALLOWED_SCHEMES = ("http", "https")


@dataclass
class CaptureResult:
    ok: bool
    url: str
    status_code: int | None = None
    size: int = 0
    sha256: str = ""
    content_type: str = ""
    saved_path: str = ""
    error: str = ""


def capture_enabled() -> bool:
    return bool(get("capture_enabled", False))


def _capture_dir() -> Path:
    base = Path(get("honeypot.log_dir", "logs"))
    d = base / "captures"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _is_blocked_host(hostname: str) -> bool:
    """SSRF guard: refuse loopback/private/link-local/reserved/multicast."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return True  # can't resolve -> don't proceed
    if not infos:
        return True
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return True
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return True
    return False


def fetch_payload(url: str) -> CaptureResult:
    """Fetch `url` into the sandboxed capture directory.

    Never raises. Returns CaptureResult(ok=False, error=...) for every
    failure mode, including the feature being disabled.
    """
    if not capture_enabled():
        return CaptureResult(ok=False, url=url, error="capture disabled")

    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return CaptureResult(ok=False, url=url, error="unparsable URL")

    if parsed.scheme not in _ALLOWED_SCHEMES or not parsed.hostname:
        return CaptureResult(ok=False, url=url, error=f"unsupported scheme: {url}")

    if _is_blocked_host(parsed.hostname):
        return CaptureResult(ok=False, url=url, error="blocked host (private/internal/unresolvable)")

    max_bytes = int(get("capture_max_bytes", 10 * 1024 * 1024))
    timeout = get("capture_timeout_seconds", 5)

    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Wget/1.21.2"})
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
            status_code = resp.status
            content_type = resp.headers.get("Content-Type", "application/octet-stream")
            data = resp.read(max_bytes + 1)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return CaptureResult(ok=False, url=url, error=str(exc))

    if len(data) > max_bytes:
        return CaptureResult(ok=False, url=url, error=f"exceeds max_bytes ({max_bytes})")

    digest = hashlib.sha256(data).hexdigest()
    dest = _capture_dir() / digest
    try:
        if not dest.exists():
            dest.write_bytes(data)
    except OSError as exc:
        return CaptureResult(ok=False, url=url, error=f"failed to store capture: {exc}")

    return CaptureResult(
        ok=True,
        url=url,
        status_code=status_code,
        size=len(data),
        sha256=digest,
        content_type=content_type,
        saved_path=str(dest),
    )
