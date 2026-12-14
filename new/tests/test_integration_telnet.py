"""Integration test: drive the real Telnet honeypot adapter over a TCP socket.

Starts the actual asyncio TelnetServer on an ephemeral loopback port, connects
with a plain socket, and exercises: login, cd (success + failure), unknown
command, file read, and exit. Also verifies the events the adapter writes
through shared.logger.
"""

import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import shared.logger as logger_mod
from telnet_adapter.server import TelnetServer


def recv_until(sock: socket.socket, marker: bytes, timeout: float = 8.0) -> bytes:
    """Read from a socket until `marker` is seen. Returns everything received."""
    sock.settimeout(timeout)
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise AssertionError(
                f"socket closed before marker {marker!r}; got {buf!r}"
            )
        buf += chunk
    return buf


def connect_with_retry(port: int, timeout: float = 10.0) -> socket.socket:
    """Connect, retrying until the server is accepting (first connect = login test)."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def main() -> None:
    # Redirect honeypot logging to a temp file so the test never touches the
    # real logs/honeypot.jsonl. log_event() resolves these globals at call time.
    tmp_dir = Path(tempfile.mkdtemp(prefix="honeypot-telnet-test-"))
    logger_mod.LOG_DIR = tmp_dir
    logger_mod.LOG_FILE = tmp_dir / "honeypot.jsonl"

    # Start the real TelnetServer on an ephemeral port (no fixed-port conflicts).
    loop = asyncio.new_event_loop()
    server = loop.run_until_complete(
        loop.create_server(TelnetServer, "127.0.0.1", 0)
    )
    port = server.sockets[0].getsockname()[1]
    loop_thread = threading.Thread(target=loop.run_forever, daemon=True)
    loop_thread.start()

    sock = None
    try:
        sock = connect_with_retry(port)

        # --- 1) Login: banner -> login: -> Password: -> shell prompt ---
        out = recv_until(sock, b"login: ")
        assert b"Welcome to Ubuntu 22.04 LTS" in out, f"bad banner: {out!r}"
        # Like telnetd, the server takes over echo (character mode) up front.
        assert b"\xff\xfb\x01" in out, "server did not announce WILL ECHO"
        assert b"\xff\xfb\x03" in out, "server did not announce WILL SGA"

        # --- 2) IAC negotiation (RFC 854): the client's DO ECHO agrees with what
        # we announced, so it is not answered again (no WONT, no loop), and an
        # SB ... SE subnegotiation must not desync the stream. Sent together
        # with the credential lines so any reply precedes the next prompt. ---
        sock.sendall(b"\xff\xfd\x01" + b"admin\r\n")  # IAC DO ECHO + username
        out = recv_until(sock, b"Password: ")
        assert b"\xff\xfc\x01" not in out, "server refused the echo it offered"
        assert b"admin" in out, f"username was not echoed: {out!r}"
        sock.sendall(b"\xff\xfa\x18\x01\xff\xf0" + b"secret\r\n")  # IAC SB TTYPE SEND
        out = recv_until(sock, b"root@honeypot:~# ")
        assert b"Welcome to Ubuntu 22.04.3 LTS" in out, "missing MOTD after login"
        # The password is typed blind, exactly as on a real login prompt.
        assert b"secret" not in out, f"password was echoed: {out!r}"

        # --- 3) whoami reflects the login user, not hardcoded root ---
        sock.sendall(b"whoami\r\n")
        out = recv_until(sock, b"root@honeypot:~# ")
        assert b"admin" in out, f"whoami did not return login user: {out!r}"

        # --- 4) cd success: prompt must update ---
        sock.sendall(b"cd /tmp\r\n")
        recv_until(sock, b"root@honeypot:/tmp# ")

        # --- 5) cd failure: error + prompt unchanged ---
        sock.sendall(b"cd /nonexistent\r\n")
        out = recv_until(sock, b"root@honeypot:/tmp# ")
        assert b"No such file or directory" in out, f"missing cd error: {out!r}"

        # --- 6) unknown command -> command not found ---
        sock.sendall(b"hacked\r\n")
        out = recv_until(sock, b"command not found")
        assert b"bash: hacked: command not found" in out, f"bad output: {out!r}"

        # --- 7) known command after cd ---
        sock.sendall(b"cat /etc/hosts\r\n")
        out = recv_until(sock, b"root@honeypot:/tmp# ")
        assert b"127.0.0.1 localhost" in out, f"bad cat output: {out!r}"
        assert b"127.0.1.1 honeypot" in out

        # --- 8) exit -> logout + server closes the connection ---
        sock.sendall(b"exit\r\n")
        out = recv_until(sock, b"logout")
        assert b"logout" in out
        sock.settimeout(5)
        assert sock.recv(4096) == b"", "server did not close connection after exit"

        # --- 9) events flowed through the shared logging pipeline ---
        events = [
            json.loads(line)
            for line in logger_mod.LOG_FILE.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        actions = [e["action"] for e in events]
        for expected in ("login_attempt", "cd /tmp", "cd /nonexistent", "hacked", "exit"):
            assert expected in actions, f"missing logged event for {expected!r}"
        resp_types = {e["response_type"] for e in events}
        assert "fake_auth_success" in resp_types, "no fake_auth_success event"
        assert "cd_failed" in resp_types, "no cd_failed event"
        assert "command_not_found" in resp_types, "no command_not_found event"
        assert "session_end" in resp_types, "no session_end event for exit"
        assert all(e["protocol"] == "telnet" for e in events), "non-telnet event found"
        cat_event = next(e for e in events if e["action"] == "cat /etc/hosts")
        assert cat_event["parameters"]["name"] == "cat", cat_event["parameters"]
        assert cat_event["parameters"]["args"] == ["/etc/hosts"], cat_event["parameters"]

        # Adapter contract: exactly eleven top-level keys per event, and each
        # interaction logged once (no "pending" placeholder event).
        contract = {
            "event_id", "timestamp", "protocol", "source_ip", "session_id",
            "action", "parameters", "raw_metadata", "session_source",
            "response_status", "response_type",
        }
        assert all(set(e) == contract for e in events), (
            f"event schema is not the 11-key contract: {sorted(events[0])}"
        )
        assert "pending" not in resp_types, "duplicate 'pending' event logged"
        # Login is logged exactly once, with its MITRE tag nested (not top-level).
        login_events = [e for e in events if e["action"] == "login_attempt"]
        assert len(login_events) == 1, f"expected 1 login_attempt, got {len(login_events)}"
        assert login_events[0]["raw_metadata"]["mitre"]["mitre_attack_id"] == "T1078", (
            "login_attempt missing T1078 tag"
        )
        counts = {a: actions.count(a) for a in set(actions)}
        for action in ("connection_established", "login_attempt", "whoami",
                       "hacked", "exit", "connection_closed"):
            assert counts[action] == 1, f"{action} logged {counts[action]}x: {counts}"

        # --- 10) a client that insists on local echo (DONT ECHO) gets WONT
        # ECHO and is no longer echoed by the server ---
        sock2 = connect_with_retry(port)
        try:
            recv_until(sock2, b"login: ")
            sock2.sendall(b"\xff\xfe\x01" + b"bob\r\n")  # IAC DONT ECHO + username
            out = recv_until(sock2, b"Password: ")
            assert b"\xff\xfc\x01" in out, "DONT ECHO was not acknowledged"
            assert b"bob" not in out, f"server echoed after DONT ECHO: {out!r}"
        finally:
            sock2.close()

        # --- 11) RFC 854 CR NUL line endings, split across TCP segments, must
        # not swallow the password or run it as a shell command ---
        sock3 = connect_with_retry(port)
        try:
            recv_until(sock3, b"login: ")
            sock3.sendall(b"carol\r")
            time.sleep(0.2)  # force the NUL into a separate segment
            sock3.sendall(b"\x00")
            recv_until(sock3, b"Password: ")
            sock3.sendall(b"hunter2\r\x00")
            recv_until(sock3, b"root@honeypot:~# ")
            sock3.sendall(b"whoami\r\x00")
            out = recv_until(sock3, b"root@honeypot:~# ")
            assert b"carol" in out, f"whoami after CR NUL login: {out!r}"
            sock3.sendall(b"id\n")  # a bare LF (netcat-style) ends a line too
            out = recv_until(sock3, b"root@honeypot:~# ")
            assert b"uid=" in out, f"bare LF line not answered: {out!r}"
        finally:
            sock3.close()

        deadline = time.monotonic() + 5
        while True:
            events = [
                json.loads(line)
                for line in logger_mod.LOG_FILE.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            carol = [e for e in events if e["action"] == "login_attempt"
                     and e["parameters"].get("username") == "carol"]
            if carol or time.monotonic() >= deadline:
                break
            time.sleep(0.05)
        assert len(carol) == 1, f"CR NUL login not logged once: {carol}"
        assert carol[0]["parameters"]["password"] == "hunter2", (
            f"password garbled by CR NUL: {carol[0]['parameters']}"
        )
        session = [e for e in events if e["session_id"] == carol[0]["session_id"]]
        assert "hunter2" not in [e["action"] for e in session], (
            "password was run as a shell command"
        )
        assert [e["action"] for e in session].count("whoami") == 1

        print("ALL TELNET INTEGRATION TESTS PASSED")
    finally:
        if sock is not None:
            sock.close()
        loop.call_soon_threadsafe(loop.stop)
        loop_thread.join(timeout=5)
        loop.close()


if __name__ == "__main__":
    main()