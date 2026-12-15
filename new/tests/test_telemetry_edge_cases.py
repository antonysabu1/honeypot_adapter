import asyncio
import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import asyncssh

import shared.logger as logger_mod
from asyncssh_adapter.server import create_server
from tools.ssh_probe import ProbeShell

CONTRACT = {"event_id", "timestamp", "protocol", "source_ip", "session_id", "action", "parameters", "raw_metadata", "session_source", "response_status", "response_type"}


def _read_events(log_file):
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _assert_contract(events, context):
    for e in events:
        assert set(e) == CONTRACT, f"[{context}] mismatch: {sorted(e.keys())}"


async def _wait_for_action(log_file, action, timeout=5.0):
    """Wait until the server has logged `action` (it logs after the client hangs up)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if any(e["action"] == action for e in _read_events(log_file)):
            return
        await asyncio.sleep(0.05)


def _run(scenario, prefix):
    """Run `scenario(port)` against a fresh server logging to a temp dir."""
    tmp_dir = Path(tempfile.mkdtemp(prefix=prefix))
    logger_mod.LOG_DIR = tmp_dir
    logger_mod.LOG_FILE = tmp_dir / "honeypot.jsonl"

    async def go():
        server = await create_server("127.0.0.1", 0)
        try:
            await scenario(server.get_port())
            await _wait_for_action(logger_mod.LOG_FILE, "connection_closed")
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(go())
    return _read_events(logger_mod.LOG_FILE)


async def _shell(port, username, password):
    conn = await asyncssh.connect(
        "127.0.0.1", port=port, username=username, password=password,
        known_hosts=None, client_keys=None,
    )
    proc = await conn.create_process(term_type="xterm", term_size=(24, 80, 0, 0), encoding=None)
    return conn, proc, ProbeShell(proc)


def test_failed_auth():
    async def scenario(port):
        try:
            conn, proc, sh = await _shell(port, "root", "wrongpassword")
            conn.close()
            await conn.wait_closed()
        except asyncssh.misc.PermissionDenied:
            pass
        await _wait_for_action(logger_mod.LOG_FILE, "login_attempt")

    events = _run(scenario, "honeypot-edge-auth-")
    assert events
    actions = [e["action"] for e in events]
    assert "login_attempt" in actions
    failed = [e for e in events if e["action"] == "login_attempt"]
    assert failed[0]["response_status"] == "failed"
    _assert_contract(events, "failed_auth")


def test_malformed_input():
    async def scenario(port):
        conn, proc, sh = await _shell(port, "root", "password")
        await sh.read_until(b"# ")
        sh.send(b"\x00\xff\xfe\x80\x81malformed\r")
        await sh.read_until(b"# ", timeout=3.0)
        sh.send(b"exit\r")
        await sh.read_until(b"logout")
        conn.close()
        await conn.wait_closed()

    events = _run(scenario, "honeypot-edge-malformed-")
    assert events
    _assert_contract(events, "malformed_input")


def test_chained_command_partial_failure():
    async def scenario(port):
        conn, proc, sh = await _shell(port, "alice", "password")
        await sh.read_until(b"# ")
        sh.send(b"whoami && nonexistentcmd\r")
        await sh.read_until(b"# ", timeout=5.0)
        sh.send(b"exit\r")
        await sh.read_until(b"logout")
        conn.close()
        await conn.wait_closed()

    events = _run(scenario, "honeypot-edge-chain-")
    assert events
    _assert_contract(events, "chained_partial_failure")
    resp_types = {e["response_type"] for e in events}
    assert "command_not_found" in resp_types


def test_disconnect_without_exit():
    async def scenario(port):
        conn, proc, sh = await _shell(port, "root", "password")
        await sh.read_until(b"# ")
        sh.send(b"whoami\r")
        await sh.read_until(b"# ", timeout=5.0)
        conn.close()  # hang up with no `exit`
        await conn.wait_closed()

    events = _run(scenario, "honeypot-edge-disconnect-")
    assert events
    _assert_contract(events, "disconnect_without_exit")
    actions = [e["action"] for e in events]
    assert "connection_closed" in actions
    session_ids = {e["session_id"] for e in events}
    assert len(session_ids) == 1


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS: {name}")
