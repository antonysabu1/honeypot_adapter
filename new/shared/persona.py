"""The host's identity, defined once.

Everything an attacker can cross-check (the hostname in the prompt versus
`uname` versus /etc/hostname versus the log files, the OS release versus the
kernel build date) is read from here, so the fake box cannot contradict itself.
"""

from __future__ import annotations

from shared.config import get

OS_VERSION = "22.04.4 LTS"
OS_PRETTY = f"Ubuntu {OS_VERSION}"
KERNEL_RELEASE = "5.15.0-105-generic"
KERNEL_BUILD = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"
MACHINE = "x86_64"


def hostname() -> str:
    return str(get("persona.hostname", "web01"))


def domain() -> str:
    return str(get("persona.domain", "corp.internal"))


def uname(flags: str) -> str | None:
    """`uname` output for a string of short flags (`a`, `srm`, ...).

    Returns None when a flag is not one `uname` accepts.
    """
    fields = {
        "s": "Linux",
        "n": hostname(),
        "r": KERNEL_RELEASE,
        "v": KERNEL_BUILD,
        "m": MACHINE,
        "p": MACHINE,
        "i": MACHINE,
        "o": "GNU/Linux",
    }
    if not flags:
        flags = "s"
    if "a" in flags:
        flags = "snrvmpio"
    if any(f not in fields for f in flags):
        return None
    # uname prints in a fixed order whatever order the flags were given in.
    return " ".join(fields[f] for f in "snrvmpio" if f in flags)
