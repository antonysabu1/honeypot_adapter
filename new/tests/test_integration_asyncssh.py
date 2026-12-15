"""Integration test: drive the AsyncSSH SSH transport with asyncssh client.

Proves the AsyncSSH adapter end to end: real SSH handshake, PTY request,
interactive shell, per-command responses from the honeypot core, exec
channel, exit codes, channels sharing one session, and the 11-key event
telemetry schema.
"""

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import asyncssh

import shared.logger as logger_mod
from asyncssh_adapter.server import create_server


async def read_until(reader, marker: bytes, timeout: float = 8.0) -> bytes:
    """Read from an asyncssh SSHReader until `marker` is seen."""
    buf = b""
    deadline = time.monotonic() + timeout
    try:
        while marker not in buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(
                    f"timeout waiting for {marker!r}; got {buf!r}"
                )
            chunk = await asyncio.wait_for(reader.read(4096), remaining)
            if not chunk:
                raise AssertionError(
                    f"EOF before marker {marker!r}; got {buf!r}"
                )
            buf += chunk
    except asyncio.TimeoutError:
        raise AssertionError(f"timeout waiting for {marker!r}; got {buf!r}")
    return buf


async def run_asyncssh_tests():
    tmp_dir = Path(tempfile.mkdtemp(prefix="honeypot-asyncssh-test-"))
    logger_mod.LOG_DIR = tmp_dir
    logger_mod.LOG_FILE = tmp_dir / "honeypot.jsonl"

    server = await create_server("127.0.0.1", 0)
    port = server.get_port()

    try:
        # --- 1) interactive shell with a PTY request ---
        conn = await asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="alice",
            password="password",
            known_hosts=None,
            client_keys=None,
        )
        proc = await conn.create_process(
            term_type="xterm", term_size=(24, 80, 0, 0), encoding=None
        )

        out = await read_until(proc.stdout, b"root@web01:~# ")
        assert b"Welcome to Ubuntu 22.04.4 LTS" in out, f"bad banner: {out!r}"
        assert b"Documentation:  https://help.ubuntu.com" in out, "missing MOTD"

        # whoami reflects the login user
        proc.stdin.write(b"whoami\r")
        out = await read_until(proc.stdout, b"root@web01:~# ")
        assert b"alice" in out, f"whoami did not return login user: {out!r}"

        # cd success -> prompt updates
        proc.stdin.write(b"cd /tmp\r")
        await read_until(proc.stdout, b"root@web01:/tmp# ")

        # cd failure -> error + prompt unchanged
        proc.stdin.write(b"cd /nonexistent\r")
        out = await read_until(proc.stdout, b"root@web01:/tmp# ")
        assert b"No such file or directory" in out, f"missing cd error: {out!r}"

        # unknown command
        proc.stdin.write(b"hacked\r")
        out = await read_until(proc.stdout, b"command not found")
        assert b"bash: hacked: command not found" in out, f"bad output: {out!r}"

        # known command after cd
        proc.stdin.write(b"ls /etc\r")
        out = await read_until(proc.stdout, b"root@web01:/tmp# ")
        assert b"passwd" in out and b"shadow" in out, f"bad ls output: {out!r}"

        # exit -> logout + process ends
        proc.stdin.write(b"exit\r")
        out = await read_until(proc.stdout, b"logout")
        assert b"logout" in out

        # A clean finish reports exit status 0, as sshd does.
        await asyncio.wait_for(proc.wait_closed(), 5)
        assert proc.exit_status == 0, f"exit reported status {proc.exit_status}"
        conn.close()
        await asyncio.wait_for(conn.wait_closed(), 5)

        # --- 2) exec channel: ssh host "command" ---
        conn2 = await asyncssh.connect(
            "127.0.0.1",
            port=port,
            username="alice",
            password="password",
            known_hosts=None,
            client_keys=None,
        )

        result = await conn2.run("whoami")
        assert "alice" in result.stdout, f"exec whoami: {result.stdout!r}"

        assert result.stdout.endswith("\n"), f"exec output lacks a newline: {result.stdout!r}"

        result2 = await conn2.run("uname -a")
        assert "Linux web01 5.15.0" in result2.stdout, f"exec uname: {result2.stdout!r}"

        result3 = await conn2.run("hacked")
        assert "command not found" in result3.stdout, f"exec unknown: {result3.stdout!r}"
        assert result3.exit_status == 127, f"exec status: {result3.exit_status}"

        result4 = await conn2.run("cat /nonexistent")
        assert "No such file or directory" in result4.stdout, result4.stdout
        assert result4.stdout.endswith("\n"), result4.stdout
        assert result4.exit_status == 1, f"exec status: {result4.exit_status}"

        conn2.close()
        await asyncio.wait_for(conn2.wait_closed(), 5)

        # --- 2a) several channels on ONE connection share the session ---
        mux = await asyncssh.connect(
            "127.0.0.1", port=port, username="mux", password="password",
            known_hosts=None, client_keys=None,
        )
        assert (await mux.run("cd /etc")).exit_status == 0
        assert (await mux.run("pwd")).stdout.strip() == "/etc"  # sees the earlier cd
        await mux.run("export MUX_VAR=7")
        assert (await mux.run("printenv MUX_VAR")).stdout.strip() == "7"
        shell = await mux.create_process(term_type="xterm", encoding=None)
        out = await read_until(shell.stdout, b"# ")
        assert b"root@web01:/etc# " in out, f"new channel prompt: {out!r}"
        shell.stdin.write(b"exit\r")
        await read_until(shell.stdout, b"logout")
        # A different connection is a different session.
        other = await asyncssh.connect(
            "127.0.0.1", port=port, username="other", password="password",
            known_hosts=None, client_keys=None,
        )
        assert (await other.run("pwd")).stdout.strip() == "/root", "state leaked"
        other.close()
        mux.close()
        await asyncio.wait_for(other.wait_closed(), 5)
        await asyncio.wait_for(mux.wait_closed(), 5)

        # --- 2b) like sshd: sessions come and go on one connection, and the
        # 11th simultaneous one is refused ---
        conn4 = await asyncssh.connect(
            "127.0.0.1", port=port, username="idle", password="password",
            known_hosts=None, client_keys=None,
        )
        await asyncio.sleep(2.5)  # authenticated, no session: still up
        assert (await conn4.run("pwd")).stdout.strip() == "/root"
        await asyncio.sleep(2.5)  # the session ended: still up, and reusable
        assert (await conn4.run("pwd")).stdout.strip() == "/root"
        held = [
            await conn4.create_process(term_type="xterm", encoding=None)
            for _ in range(10)
        ]
        try:
            await conn4.create_process(term_type="xterm", encoding=None)
        except asyncssh.ChannelOpenError:
            pass
        else:
            raise AssertionError("11th simultaneous session was accepted")
        for held_proc in held:
            held_proc.stdin.write_eof()
        conn4.close()
        await asyncio.wait_for(conn4.wait_closed(), 5)

        # --- 3) public-key auth is offered, so the key is captured, but never accepted ---
        client_key = asyncssh.generate_private_key("ssh-ed25519")
        try:
            await asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="bob",
                client_keys=[client_key],
                known_hosts=None,
                preferred_auth=["publickey"],
            )
        except asyncssh.PermissionDenied:
            pass
        else:
            raise AssertionError("public-key login was accepted")

        # --- 4) events flowed through the shared logging pipeline ---
        events = [
            json.loads(line)
            for line in logger_mod.LOG_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        actions = [e["action"] for e in events]
        for expected in ("connection_established", "login_attempt",
                         "whoami", "cd /tmp", "cd /nonexistent", "hacked", "exit"):
            assert expected in actions, f"missing logged event for {expected!r}"

        resp_types = {e["response_type"] for e in events}
        for expected in ("banner_sent", "fake_auth_success", "command_output",
                         "command_not_found", "cd_failed", "session_end"):
            assert expected in resp_types, f"missing response_type {expected!r}"

        assert all(e["protocol"] == "ssh" for e in events), "non-ssh event found"
        cd_event = next(e for e in events if e["action"] == "cd /tmp")
        assert cd_event["parameters"]["name"] == "cd", cd_event["parameters"]
        assert cd_event["parameters"]["args"] == ["/tmp"], cd_event["parameters"]

        # Adapter contract: exactly eleven top-level keys, each interaction once.
        contract = {
            "event_id", "timestamp", "protocol", "source_ip", "session_id",
            "action", "parameters", "raw_metadata", "session_source",
            "response_status", "response_type",
        }
        assert all(set(e) == contract for e in events), (
            f"event schema is not the 11-key contract: {sorted(events[0])}"
        )
        assert "pending" not in resp_types, "duplicate 'pending' event logged"
        # conn1, conn2, mux, other and conn4 authenticate with a password; bob's public key is only logged.
        # A client may offer its key more than once, so pubkey_attempt is not
        # pinned to an exact count - only that no "pending" duplicate appears.
        assert actions.count("login_attempt") == 5, actions
        assert "pubkey_attempt" in actions, actions

        print("ALL ASYNCSSH INTEGRATION TESTS PASSED")
        return True
    finally:
        server.close()
        try:
            await asyncio.wait_for(server.wait_closed(), 5)
        except asyncio.TimeoutError:
            pass


def main() -> None:
    asyncio.run(run_asyncssh_tests())


if __name__ == "__main__":
    main()