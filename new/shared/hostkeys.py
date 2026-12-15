"""Key material for the fake filesystem.

A key file that says "FakeHoneypotKeyOnly" in its base64 body is an instant
tell, so every key shown to an attacker is deterministic, correctly shaped
base64 of the right length (same prefixes and sizes as real OpenSSH keys).
Public host keys are the honeypot's real ones when they can be read, so
`ssh-keygen -lf` agrees with what the SSH client saw on connect.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from functools import lru_cache
from pathlib import Path

_ADAPTER = Path(__file__).resolve().parent.parent / "asyncssh_adapter"


def _stream(seed: str, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1
    return out[:length]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _wrap(text: str, width: int) -> str:
    return "\n".join(text[i:i + width] for i in range(0, len(text), width))


def _string(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + raw


def fake_rsa_public(seed: str) -> str:
    """`ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ...`: e=65537, 2048-bit modulus."""
    modulus = bytes([0x80 | _stream(seed, 1)[0]]) + _stream(seed + ":n", 255)
    blob = _string(b"ssh-rsa") + _string(b"\x01\x00\x01") + _string(b"\x00" + modulus)
    return "ssh-rsa " + _b64(blob)


def fake_ed25519_public(seed: str) -> str:
    return "ssh-ed25519 " + _b64(_string(b"ssh-ed25519") + _string(_stream(seed, 32)))


def fake_ecdsa_public(seed: str) -> str:
    point = b"\x04" + _stream(seed, 64)
    blob = _string(b"ecdsa-sha2-nistp256") + _string(b"nistp256") + _string(point)
    return "ecdsa-sha2-nistp256 " + _b64(blob)


def fake_rsa_private_pem(seed: str) -> str:
    """A 2048-bit PKCS#1 PEM: 1192 DER bytes, so the base64 starts MIIEpAIBAAKCAQEA."""
    der = bytes.fromhex("308204a4020100028201010 0".replace(" ", "")) + _stream(seed, 1180)
    return f"-----BEGIN RSA PRIVATE KEY-----\n{_wrap(_b64(der), 64)}\n-----END RSA PRIVATE KEY-----\n"


def fake_openssh_private(seed: str, file_size: int) -> str:
    """An OpenSSH-format private key file whose text is ``file_size`` bytes
    (real sizes: 399 for ed25519, 505 for ecdsa-p256, 2602 for rsa-2048)."""
    head = b"openssh-key-v1\x00" + _string(b"none") + _string(b"none") + _string(b"")
    wrapper = len("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n")

    def text_size(raw_len: int) -> int:
        chars = -(-raw_len // 3) * 4
        return wrapper + chars + -(-chars // 70)

    raw_len = min(range(len(head), file_size), key=lambda n: abs(text_size(n) - file_size))
    raw = head + _stream(seed, raw_len - len(head))
    return f"-----BEGIN OPENSSH PRIVATE KEY-----\n{_wrap(_b64(raw), 70)}\n-----END OPENSSH PRIVATE KEY-----\n"


@lru_cache(maxsize=1)
def real_public_keys() -> dict[str, str]:
    """The SSH server's actual host public keys by type (`ed25519`, `rsa`).

    Empty when asyncssh or the key files are unavailable; callers then fall
    back to the fake_* generators.
    """
    keys: dict[str, str] = {}
    try:
        import asyncssh
    except ImportError:
        return keys
    for kind, name in (("ed25519", "host_key_asyncssh"), ("rsa", "host_key_rsa")):
        try:
            line = asyncssh.import_private_key((_ADAPTER / name).read_bytes()).export_public_key("openssh")
        except Exception:
            continue
        keys[kind] = " ".join(line.decode().split()[:2])
    return keys
