"""Tiny AsyncSSH client for the probe scripts and tests that drive the honeypot.

    async with probe_shell(host, port, user, password) as sh:
        banner = await sh.read_until(b"# ")
        out = await sh.run("whoami")
"""

import asyncio
import time
from contextlib import asynccontextmanager

import asyncssh


class ProbeShell:
    def __init__(self, proc):
        self._proc = proc

    async def read_until(self, marker: bytes, timeout: float = 5.0) -> bytes:
        """Read until `marker` appears, the channel closes, or `timeout` passes."""
        buf = b""
        deadline = time.monotonic() + timeout
        while marker not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(self._proc.stdout.read(4096), remaining)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf += chunk
        return buf

    async def drain(self, wait: float = 0.6) -> bytes:
        """Whatever arrives within `wait` seconds."""
        buf = b""
        try:
            while True:
                chunk = await asyncio.wait_for(self._proc.stdout.read(8192), wait)
                if not chunk:
                    break
                buf += chunk
        except asyncio.TimeoutError:
            pass
        return buf

    def send(self, data: bytes) -> None:
        self._proc.stdin.write(data)

    async def run(self, cmd: str, marker: bytes = b"# ", timeout: float = 5.0) -> bytes:
        """Type one command line and return the output up to the next prompt."""
        self.send(cmd.encode() + b"\r")
        return await self.read_until(marker, timeout)


@asynccontextmanager
async def probe_shell(host, port, username="root", password="pass"):
    async with asyncssh.connect(
        host, port=port, username=username, password=password,
        known_hosts=None, client_keys=None,
    ) as conn:
        proc = await conn.create_process(
            term_type="xterm", term_size=(24, 80, 0, 0), encoding=None
        )
        try:
            yield ProbeShell(proc)
        finally:
            proc.stdin.write(b"exit\r")
