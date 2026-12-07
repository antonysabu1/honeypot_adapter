import asyncio
import os
import sys
import threading
from pathlib import Path

from shared.config import get

import telnet_adapter.server as telnet_server

SSH_ADAPTER = os.environ.get("HONEYPOT_SSH_ADAPTER", get("ssh.adapter", "paramiko")).strip().lower()

VALID_SSH_ADAPTERS = ("paramiko", "asyncssh")

_SSH_PORT = get("ssh.port", 2222)
_TELNET_PORT = get("telnet.port", 2323)
_HTTP_PORT = get("http.port", 8080)

_HTTP_APP_DIR = Path(__file__).resolve().parent.parent / "Dynamic-HTTP-Honeypot" / "mock-cms"


def run_http():
    """Start the HTTP honeypot (mock-CMS) using waitress in a daemon thread."""
    try:
        if str(_HTTP_APP_DIR) not in sys.path:
            sys.path.insert(0, str(_HTTP_APP_DIR))
        from waitress import serve
        import app as http_app
        serve(http_app.app, host="0.0.0.0", port=_HTTP_PORT, ident="Apache/2.4.29 (Ubuntu)")
    except Exception as exc:  # noqa: BLE001 - HTTP failure must not kill SSH/Telnet
        print(f"  HTTP listener failed: {exc!r}")


async def _listen(name: str, start) -> bool:
    """Run one listener; its failure must never take down the others."""
    try:
        await start()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - a dead listener must not kill the rest
        print(f"  {name} listener failed: {exc!r}")
        return False
    return True


def run_paramiko_ssh():
    """Start the Paramiko listener; a bind failure must not print a traceback."""
    try:
        import ssh_adapter.server as ssh_server
        ssh_server.start_server(_SSH_PORT)
    except Exception as exc:  # noqa: BLE001 - telnet must survive this thread dying
        print(f"  SSH/paramiko listener failed: {exc!r}")


async def run_telnet_and_asyncssh():
    """Telnet always runs; the experimental SSH transport is best-effort."""
    tasks = [asyncio.create_task(
        _listen("Telnet", lambda: telnet_server.start_server(port=_TELNET_PORT))
    )]

    try:
        import asyncssh_adapter.server as asyncssh_server
    except ImportError:
        print("  SSH    -> disabled (asyncssh not installed)")
        print("            install with: pip install -r requirements-asyncssh.txt")
    else:
        tasks.append(asyncio.create_task(
            _listen("SSH/asyncssh",
                    lambda: asyncssh_server.start_server(port=_SSH_PORT))
        ))

    started = await asyncio.gather(*tasks)
    if not any(started):
        print("  no listeners started - exiting")
        raise SystemExit(1)


if __name__ == "__main__":
    print("=" * 50)
    print("Starting honeypot")
    print(f"  Telnet -> port {_TELNET_PORT}")
    print("  Logs   -> logs/honeypot.jsonl")

    if SSH_ADAPTER not in VALID_SSH_ADAPTERS:
        print(
            f"  HONEYPOT_SSH_ADAPTER={SSH_ADAPTER!r} is not one of "
            f"{VALID_SSH_ADAPTERS} - using the default (paramiko)"
        )

    if _HTTP_APP_DIR.exists():
        print(f"  HTTP   -> port {_HTTP_PORT} (mock-CMS honeypot)")
        http_thread = threading.Thread(target=run_http, daemon=True, name="http-honeypot")
        http_thread.start()
    else:
        print(f"  HTTP   -> disabled (mock-CMS not found at {_HTTP_APP_DIR})")

    if SSH_ADAPTER == "asyncssh":
        print("=" * 50)
        asyncio.run(run_telnet_and_asyncssh())
    else:
        print(f"  SSH    -> port {_SSH_PORT} (adapter: PARAMIKO)")
        print("=" * 50)
        ssh_thread = threading.Thread(target=run_paramiko_ssh, daemon=True)
        ssh_thread.start()
        telnet_ok = asyncio.run(
            _listen("Telnet", lambda: telnet_server.start_server(port=_TELNET_PORT))
        )
        if not telnet_ok:
            # Telnet's own bind failure must not take the SSH/HTTP listeners
            # that already started down with it. SSH runs in a daemon
            # thread, which otherwise dies the instant this function
            # returns, so keep the process alive for as long as SSH is
            # still serving instead of just falling through and exiting.
            ssh_thread.join()