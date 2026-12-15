"""AsyncSSH-based SSH server: the honeypot's only SSH transport.

    SSH  ->  AsyncSSH  ->  AsyncSSHShell  ->  Response Engine

It runs on the same asyncio loop as the Telnet listener (see main.py) and
leaves the honeypot core untouched.
"""

import asyncio
from pathlib import Path

import asyncssh

from asyncssh_adapter.shell import AsyncSSHShell
from shared.config import get
from shared.connection_manager import (
    can_create_session,
    register_session,
    unregister_session,
)
from shared.events import build_event
from shared.logger import log_event
from shared.session import create_session_id, tracker as session_tracker

_HERE = Path(__file__).resolve().parent
HOST_KEY_FILE = _HERE / "host_key_asyncssh"      # ed25519
HOST_KEY_RSA_FILE = _HERE / "host_key_rsa"       # rsa, like a stock Ubuntu sshd
# The RSA host key the old Paramiko transport used. Reusing it keeps the
# honeypot's fingerprint stable for anyone who already connected to it.
LEGACY_RSA_KEY_FILE = _HERE.parent / "ssh_adapter" / "host_key"

# Sessions one connection may have open at once: sshd's MaxSessions (default 10).
MAX_SESSIONS = 10
# Failed password tries allowed per connection before the server hangs up.
MAX_AUTH_TRIES = 3
SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"


def _text(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _load_or_create_key(path: Path, generate, seed: Path | None = None):
    """Load a persisted host key, else import `seed`, else generate and save one."""
    for candidate in (path, seed):
        if candidate is not None and candidate.exists():
            try:
                key = asyncssh.import_private_key(candidate.read_bytes())
            except Exception:
                continue
            if candidate is not path:
                try:
                    path.write_bytes(key.export_private_key())
                except Exception:
                    pass
            return key
    key = generate()
    try:
        path.write_bytes(key.export_private_key())
        path.chmod(0o600)
    except Exception:
        pass
    return key


def _load_host_keys() -> list:
    """ed25519 plus RSA: what a stock Ubuntu sshd offers clients."""
    return [
        _load_or_create_key(
            HOST_KEY_FILE, lambda: asyncssh.generate_private_key("ssh-ed25519")
        ),
        _load_or_create_key(
            HOST_KEY_RSA_FILE,
            lambda: asyncssh.generate_private_key("ssh-rsa", key_size=2048),
            seed=LEGACY_RSA_KEY_FILE,
        ),
    ]


def _max_lifetime() -> float:
    """Honeypot safeguard: sshd has no cap, but a connection must not live forever."""
    return float(get("limits.session_timeout", 3600))


class HoneypotSSHServer(asyncssh.SSHServer):
    """AsyncSSH server: permissive auth + fake shell."""

    def __init__(self):
        self._conn = None
        self._ip = "0.0.0.0"
        self._session_id = None
        self._username = None
        self._client_version = None
        self._rejected = False
        self._registered = False
        self._open_sessions = 0
        self._lifetime_timer = None
        self._auth_failures = 0

    def _client_metadata(self) -> dict:
        metadata = {}
        if self._client_version:
            metadata["client_version"] = self._client_version
        return metadata

    # ------------------------------------------------------------------
    # Connection lifecycle / telemetry
    # ------------------------------------------------------------------
    def connection_made(self, conn) -> None:
        self._conn = conn
        peer = conn.get_extra_info("peername") or ("0.0.0.0", 0)
        self._ip = peer[0]
        self._session_id = create_session_id()

        # ENTRY GATE: Check session limits before creating a session.
        if not can_create_session("ssh", self._ip):
            self._rejected = True
            log_event(build_event(
                session_id=self._session_id,
                source_ip=self._ip,
                protocol="ssh",
                action="session_limit_reached",
                parameters={"reason": "max_sessions_reached"},
                response_status="0",
                response_type="session_rejected",
                raw_metadata=self._client_metadata(),
            ))
            conn.close()
            return

        session_tracker.start_session(self._ip, "ssh", self._session_id)
        register_session("ssh", self._ip)
        self._registered = True
        self._lifetime_timer = asyncio.get_running_loop().call_later(
            _max_lifetime(), conn.close
        )

        log_event(build_event(
            session_id=self._session_id,
            source_ip=self._ip,
            protocol="ssh",
            action="connection_established",
            parameters={},
            response_status="0",
            response_type="banner_sent",
            raw_metadata=self._client_metadata(),
        ))

    def connection_lost(self, exc) -> None:
        if self._lifetime_timer is not None:
            self._lifetime_timer.cancel()
            self._lifetime_timer = None
        if self._session_id is None or self._rejected:
            return
        log_event(build_event(
            session_id=self._session_id,
            source_ip=self._ip,
            protocol="ssh",
            action="connection_closed",
            parameters={},
            response_status="0",
            response_type="session_end",
            raw_metadata=self._client_metadata(),
        ))
        if self._registered:
            unregister_session("ssh", self._ip)
            self._registered = False
        session_tracker.end_session(self._session_id)

    # ------------------------------------------------------------------
    # Authentication (permissive: every login is accepted and logged)
    # ------------------------------------------------------------------
    def begin_auth(self, username: str) -> bool:
        """Return True so authentication proceeds for every user.

        AsyncSSH's contract here is a bool: `True` means "credentials are
        required, continue", `False` means "no authentication needed, let the
        client straight in". The methods actually offered are declared by
        password_auth_supported() / public_key_auth_supported() below.
        """
        # The client banner is only known once the version exchange is done,
        # which is after connection_made() but before begin_auth().
        if self._conn is not None:
            self._client_version = _text(self._conn.get_extra_info("client_version"))
        return True

    def password_auth_supported(self) -> bool:
        return True

    def kbdint_auth_supported(self) -> bool:
        # AsyncSSH otherwise ties keyboard-interactive to the password
        # callback, which makes OpenSSH clients show an extra, unusual
        # "(user@host) Password:" prompt round before the normal one.
        return False

    def public_key_auth_supported(self) -> bool:
        # Advertise pubkey so clients attempt it and expose their key fingerprint
        # as intel, but validate_public_key always rejects — password-only server.
        return True

    async def validate_password(self, username: str, password: str) -> bool:
        self._username = username
        success = (password == "password")
        if not success:
            # Real sshd delays auth failures via pam_faildelay (~2 s).
            # An instant rejection is a well-known honeypot fingerprint that
            # automated scanners (hydra, medusa) detect by response timing.
            await asyncio.sleep(2.0)
        log_event(build_event(
            session_id=self._session_id,
            source_ip=self._ip,
            protocol="ssh",
            action="login_attempt",
            parameters={"username": username, "password": password},
            response_status="authenticated" if success else "failed",
            response_type="fake_auth_success" if success else "auth_failure",
            raw_metadata=self._client_metadata(),
        ))
        if not success:
            self._auth_failures += 1
            if self._auth_failures >= MAX_AUTH_TRIES and self._conn is not None:
                # Let the failure reply go out first, then hang up the way
                # sshd does once MaxAuthTries is exhausted.
                asyncio.get_running_loop().call_soon(
                    self._conn.disconnect,
                    asyncssh.DISC_PROTOCOL_ERROR,
                    "Too many authentication failures",
                )
        return success

    def validate_public_key(self, username: str, key) -> bool:
        self._username = username
        try:
            fingerprint = key.get_fingerprint()
        except Exception:
            fingerprint = str(key)
        log_event(build_event(
            session_id=self._session_id,
            source_ip=self._ip,
            protocol="ssh",
            action="pubkey_attempt",
            parameters={"username": username, "fingerprint": fingerprint},
            response_status="failed",
            response_type="auth_failure",
            raw_metadata=self._client_metadata(),
        ))
        return False

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------
    def session_requested(self) -> tuple:
        """Open a raw-bytes session channel + AsyncSSHShell for each channel."""
        if self._open_sessions >= MAX_SESSIONS:
            return False  # sshd: "administratively prohibited"
        self._open_sessions += 1
        chan = self._conn.create_server_channel(encoding=None)
        shell = AsyncSSHShell(
            session_id=self._session_id,
            source_ip=self._ip,
            username=self._username or "root",
            client_version=self._client_version,
            on_close=self._session_closed,
        )
        return chan, shell

    def _session_closed(self) -> None:
        self._open_sessions = max(0, self._open_sessions - 1)


async def create_server(host="0.0.0.0", port=2222, **kwargs):
    """Create (but do not run) the AsyncSSH SSH server listener."""
    server = await asyncssh.create_server(
        lambda: HoneypotSSHServer(),
        host,
        port,
        server_host_keys=_load_host_keys(),
        server_version=SERVER_VERSION,
        **kwargs,
    )
    return server


async def start_server(host="0.0.0.0", port=2222):
    """Run the AsyncSSH SSH server forever (used by main.py)."""
    server = await create_server(host, port)
    print(f"SSH honeypot listening on port {server.get_port()}")
    await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(start_server())