"""AsyncSSH session handler: interactive shell + exec channel.

This is the transport-specific half of the honeypot. All command processing
is delegated unchanged to the honeypot core:

    shared.response_engine.decide_response   (the single decision seam)
    shared.mitre.mitre_analyze
    shared.logger.log_event

SAFETY: No subprocess / os.system / eval / pty.spawn anywhere. Every command
is answered by the simulated response engine; nothing is ever executed.

The behaviour (banner, prompt, line handling, event schema, cd handling,
error strings) matches the Telnet shell's, so both transports present the
same machine.
"""

import asyncssh

from shared.events import build_event, command_parameters
from shared.logger import log_event
from shared.mitre import mitre_analyze
from shared.response_engine import decide_response
from shared.session_state import session_cwd
from shared.shell import (
    LineEditor,
    POST_LOGIN_BANNER,
    parse_args,
    prompt_for,
)


class AsyncSSHShell(asyncssh.SSHServerSession):
    """One interactive shell or exec invocation on an SSH transport.

    A fresh instance is created per session channel
    (session_requested() -> AsyncSSHShell). The VirtualOS state behind it is
    the core's, keyed by session_id, so it never leaks between clients.
    """

    def __init__(self, session_id: str, source_ip: str, username: str = "root",
                 client_version: str | None = None, on_close=None):
        self.session_id = session_id
        self.source_ip = source_ip
        self.username = username or "root"
        self.client_version = client_version
        self._on_close = on_close  # called once when this session channel ends
        self.term_type = None
        # A channel opened later in the same session starts where it left off.
        self.current_dir = session_cwd(session_id, self.username)
        self.prompt = prompt_for(self.current_dir)
        self._chan = None
        self._exec_command = None
        self._closed = False
        self._editor = LineEditor(
            write=self._write,
            prompt=lambda: self.prompt,
            on_command=self.handle_command,
            on_closed=lambda: self._closed,
        )

    # ------------------------------------------------------------------
    # AsyncSSH session wiring
    # ------------------------------------------------------------------
    def connection_made(self, chan: "asyncssh.SSHServerChannel") -> None:
        self._chan = chan

    def pty_requested(self, term_type, term_size, term_modes) -> bool:
        self.term_type = term_type
        return True

    def shell_requested(self) -> bool:
        return True

    def exec_requested(self, command: str) -> bool:
        self._exec_command = command
        return True

    def session_started(self) -> None:
        if self._exec_command is not None:
            self._run_exec(self._exec_command)
        else:
            self._send_motd()

    def data_received(self, data: bytes, datatype) -> None:
        if self._closed or not data:
            return
        self._editor.feed(data)

    def eof_received(self) -> bool:
        self._shutdown_silent()
        return False

    def connection_lost(self, exc) -> None:
        self._closed = True
        if self._on_close is not None:
            self._on_close()
            self._on_close = None

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # Command handling (shared with the Telnet shell via shared.shell)
    # ------------------------------------------------------------------
    def handle_command(self, cmd: str) -> None:
        mitre = mitre_analyze(cmd)

        response = self._decide(cmd)

        if response.response_type == "session_end":
            if response.output_before_end:
                self._write(("\r\n" + response.output_before_end.replace("\n", "\r\n")).encode())
            if response.content == "logout":
                self._write(b"\r\nlogout\r\n")
            log_event(build_event(
                self.session_id, self.source_ip, "ssh", cmd,
                command_parameters(cmd), "0", "session_end", mitre=mitre,
                raw_metadata=self._raw_metadata(),
            ))
            self._exit_session(0)
            return

        content = response.content.replace("\n", "\r\n")
        self._write(("\r\n" + content + "\r\n" + self.prompt).encode())

        # A redirected write target is intel: record it, never print it.
        params = command_parameters(cmd, response.redirect, response.capture)
        log_event(build_event(
            self.session_id, self.source_ip, "ssh", cmd,
            params, response.status, response.response_type,
            mitre=mitre, raw_metadata=self._raw_metadata(),
        ))

    def _decide(self, cmd: str, interactive: bool = True):
        """Answer one command line through the shared decision seam.

        ``interactive`` is False for `ssh host 'cmd'`: a non-interactive bash
        prints no `[1] 1234` job lines.
        """
        response = decide_response(
            "ssh",
            self.session_id,
            cmd,
            {"args": parse_args(cmd), "username": self.username, "interactive": interactive},
        )
        self._set_cwd(response.cwd)
        return response

    def _set_cwd(self, cwd: str | None) -> None:
        """Mirror the session's cwd (decided by the engine) into the prompt."""
        if cwd and cwd != self.current_dir:
            self.current_dir = cwd
            self.prompt = prompt_for(self.current_dir)

    def _raw_metadata(self) -> dict:
        metadata = {}
        if self.client_version:
            metadata["client_version"] = self.client_version
        if self.term_type:
            metadata["terminal_type"] = self.term_type
        return metadata

    # ------------------------------------------------------------------
    # Exec channel (ssh host "command")
    # ------------------------------------------------------------------
    def _run_exec(self, command: str) -> None:
        cmd = command.strip()
        mitre = mitre_analyze(cmd)

        response = self._decide(cmd, interactive=False)

        if response.response_type == "session_end":
            # `exit` as an exec ends the session; anything printed before it still shows.
            if response.output_before_end:
                self._write(response.output_before_end.rstrip("\n").encode() + b"\n")
            log_event(build_event(
                self.session_id, self.source_ip, "ssh", cmd,
                command_parameters(cmd), "0", "session_end", mitre=mitre,
                raw_metadata=self._raw_metadata(),
            ))
            self._exit_session(0)
            return

        if response.content:
            # A command's output always ends in a newline.
            self._write(response.content.rstrip("\n").encode() + b"\n")

        # A redirected write target is intel: record it, never print it.
        params = command_parameters(cmd, response.redirect, response.capture)
        log_event(build_event(
            self.session_id, self.source_ip, "ssh", cmd,
            params, response.status, response.response_type,
            mitre=mitre, raw_metadata=self._raw_metadata(),
        ))

        try:
            exit_code = int(response.status)
        except (TypeError, ValueError):
            exit_code = 0
        self._exit_session(exit_code)

    # ------------------------------------------------------------------
    # Output / shutdown
    # ------------------------------------------------------------------
    def _send_motd(self) -> None:
        self._write(POST_LOGIN_BANNER.encode())
        self._write(self.prompt.encode())

    def _write(self, data: bytes) -> None:
        if self._chan is not None and not self._closed:
            self._chan.write(data)

    def _exit_session(self, status: int) -> None:
        self._closed = True
        if self._chan is not None:
            self._chan.exit(status)

    def _shutdown_silent(self) -> None:
        if not self._closed:
            self._closed = True
            if self._chan is not None:
                self._chan.close()