import asyncio
import sys
import threading
from pathlib import Path

from shared.config import get

import telnet_adapter.server as telnet_server

_SSH_PORT = get("ssh.port", 2222)
_TELNET_PORT = get("telnet.port", 2323)
_HTTP_PORT = get("http.port", 8080)

_HTTP_APP_DIR = Path(__file__).resolve().parent.parent / "Dynamic-HTTP-Honeypot" / "mock-cms"


def run_http():
    """Start the HTTP honeypot (mock-CMS) using waitress in a daemon thread."""
    try:
        import importlib.util
        from waitress import serve
        spec = importlib.util.spec_from_file_location("http_honeypot_app", _HTTP_APP_DIR / "app.py")
        http_mod = importlib.util.module_from_spec(spec)
        # Ensure mock-cms/ is on sys.path so app.py's own relative imports work
        if str(_HTTP_APP_DIR) not in sys.path:
            sys.path.insert(0, str(_HTTP_APP_DIR))
        spec.loader.exec_module(http_mod)
        serve(http_mod.app, host="0.0.0.0", port=_HTTP_PORT, ident="Apache/2.4.29 (Ubuntu)")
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


async def run_listeners():
    """Telnet and SSH share one asyncio loop; either may fail without the other."""
    from asyncssh_adapter.server import start_server as start_ssh

    started = await asyncio.gather(
        _listen("Telnet", lambda: telnet_server.start_server(port=_TELNET_PORT)),
        _listen("SSH", lambda: start_ssh(port=_SSH_PORT)),
    )
    if not any(started):
        print("  no listeners started - exiting")
        raise SystemExit(1)


if __name__ == "__main__":
    # Build one filesystem now so the first attacker does not pay for loading
    # the host keys the fake /etc/ssh is made from.
    from shared.filesystem import FakeFilesystem
    FakeFilesystem()
    print("=" * 50)
    print("Starting honeypot")
    print(f"  SSH    -> port {_SSH_PORT} (asyncssh)")
    print(f"  Telnet -> port {_TELNET_PORT}")
    print("  Logs   -> logs/honeypot.jsonl")

    if _HTTP_APP_DIR.exists():
        print(f"  HTTP   -> port {_HTTP_PORT} (mock-CMS honeypot)")
        http_thread = threading.Thread(target=run_http, daemon=True, name="http-honeypot")
        http_thread.start()
    else:
        print(f"  HTTP   -> disabled (mock-CMS not found at {_HTTP_APP_DIR})")

    print("=" * 50)
    asyncio.run(run_listeners())
