"""Virtual shell state associated with each session.

Represents the effective shell environment for a logged-in user, including
current working directory, environment variables, umask, and identity
information.  This state is session-scoped and derived from the VirtualOS
databases (UserDatabase, GroupDatabase) rather than the host's environ.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, FrozenSet, Optional

from shared import persona


DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass
class VirtualShellState:
    """Virtual shell state for a logged-in session.

    This state is  owned by the session and persists across commands
    within that session.  It is derived from the VirtualOS databases
    (UserDatabase, GroupDatabase) and is the single source of truth
    for shell identity and environment.

    Invariants:
    - cwd always resolves to an existing directory in the virtual filesystem
    - umask is always a valid octal mode (0o###)
    - env is a dict of string-to-string key/value pairs
    - groups always includes the primary group (the user's gid)
    - PWD and OLDPWD are always consistent (never null, never broken)
    """

    # Identity
    user: str          # login username
    uid: int           # effective UID
    gid: int           # primary group GID
    groups: FrozenSet[int]  # supplementary group GIDs (includes primary gid)

    # Working directory
    cwd: str           # current working directory (always absolute, resolves in fs)
    old_pwd: str       # previous working directory (set by cd -)

    # Home directory
    home: str          # user's home directory

    # Shell environment
    shell: str         # login shell path (e.g. /bin/bash)
    term: str          # terminal type (e.g. xterm-256color)

    # Environment variables  (session-scoped)
    env: Dict[str, str] = field(default_factory=dict)

    # umask (octal string, e.g. "022")
    umask: str = "022"

    # Who is logged in on this shell, for who/w/last and the auth log.
    login_ip: str = "10.0.2.2"
    login_port: int = 51000
    login_time: datetime = field(default_factory=persona.now)
    tty: str = "pts/0"

    # Process identity: the sshd session process, this shell, and the next
    # PID a command run from it would get. 0 means "derive from the login".
    sshd_pid: int = 0
    shell_pid: int = 0
    pid_cursor: int = 0
    proc_self_pid: int = 0
    killed_pids: set = field(default_factory=set)
    jobs: list = field(default_factory=list)
    # False while an `ssh host 'cmd'` exec line (or a script) runs: a
    # non-interactive bash words errors differently and prints no job lines.
    interactive: bool = True
    protocol: str = "ssh"

    # Exit status of the previous command, for $?.
    last_status: int = 0

    # Hostname, as configured in persona
    hostname: str = field(default_factory=lambda: persona.hostname())

    def __post_init__(self) -> None:
        """Validate invariants after object creation."""
        # Ensure cwd is absolute
        if not self.cwd.startswith("/"):
            self.cwd = "/" + self.cwd
        # Ensure old_pwd is absolute
        if self.old_pwd and not self.old_pwd.startswith("/"):
            self.old_pwd = "/" + self.old_pwd
        # Ensure umask is a valid octal string
        if self.umask:
            try:
                int(self.umask, 8)
            except ValueError:
                self.umask = "022"
        if not self.shell_pid:
            seed = f"{self.login_ip}:{self.login_time.isoformat()}"
            self.sshd_pid, self.shell_pid = persona.session_pids(self.login_time, seed)
        if not self.pid_cursor:
            self.pid_cursor = self.shell_pid + 1
        # Ensure gid is in groups
        if self.gid not in self.groups:
            self.groups = frozenset([self.gid] | set(self.groups))
        # A login shell starts with the standard environment; anything the
        # caller passed in wins.
        for name, value in (
            ("HOME", self.home),
            ("USER", self.user),
            ("SHELL", self.shell),
            ("PATH", DEFAULT_PATH),
            ("LANG", "en_US.UTF-8"),
            ("TERM", self.term),
            ("PWD", self.cwd),
        ):
            self.env.setdefault(name, value)

    def copy(self) -> "VirtualShellState":
        """Return a shallow copy of this state."""
        return VirtualShellState(
            user=self.user,
            uid=self.uid,
            gid=self.gid,
            groups=self.groups,
            cwd=self.cwd,
            old_pwd=self.old_pwd,
            home=self.home,
            shell=self.shell,
            term=self.term,
            env=dict(self.env),
            umask=self.umask,
            login_ip=self.login_ip,
            login_port=self.login_port,
            login_time=self.login_time,
            tty=self.tty,
            sshd_pid=self.sshd_pid,
            shell_pid=self.shell_pid,
            pid_cursor=self.pid_cursor,
            proc_self_pid=self.proc_self_pid,
            killed_pids=set(self.killed_pids),
            jobs=[dict(j) for j in self.jobs],
            interactive=self.interactive,
            protocol=self.protocol,
            last_status=self.last_status,
            hostname=self.hostname,
        )

    def start_job(self, command: str) -> dict:
        """Record a command started with `&` and return its job-table entry."""
        number = max((j["number"] for j in self.jobs), default=0) + 1
        job = {"number": number, "pid": self.spawn_pid(), "command": command.strip()}
        self.jobs.append(job)
        return job

    def spawn_pid(self) -> int:
        """PID for the next process started from this shell.

        The host forks in the background too, so the number never lags behind
        the machine-wide counter and is not simply the previous one plus one.
        """
        pid = max(self.pid_cursor, persona.pid_at(persona.now()))
        self.pid_cursor = pid + 1 + persona.jitter(f"{self.shell_pid}:{pid}", 3)
        return pid

    def env_var(self, name: str, default: str | None = None) -> str:
        """Return an environment variable, falling back to default."""
        return self.env.get(name, default)

    def set_env(self, name: str, value: str) -> None:
        """Set an environment variable within this session."""
        self.env[name] = value

    def unset_env(self, name: str) -> None:
        """Remove an environment variable within this session."""
        self.env.pop(name, None)


# ── Session-state management ──────────────────────────────────────────────

# The virtual shell state is stored per-session.  The host process has
# no shell state; all state is in VirtualOS.

# The _login_user function sets the initial state when a session begins.
# The _login_user function is called from the SSH/Telnet adapters when
# a user successfully authenticates.

# ── Shell-state-aware command handlers ────────────────────────────────────

# The following handlers use ctx.shell_state (passed via _Ctx) to
# implement stateful shell behavior.  The _Ctx.dataclass must include
# a shell_state field; callers must pass it when constructing _Ctx.

# Example:
#   ctx = _Ctx(
#       cmd=cmd,
#       base=cmd.split()[0] if cmd else "",
#       args=parameters.get("args", []),
#       cwd=parameters.get("cwd", "/"),
#       fs=fs,
#       username=username,
#       identity=identity,
#       shell_state=shell_state,  # new field
#   )


# ── State transition: cd ──────────────────────────────────────────────────

# When cd succeeds:
#   old_pwd := current cwd
#   cwd := resolved path (validated against filesystem)
#   PWD env var := cwd
#   OLDPWD env var := old_pwd

# When cd fails (directory not found, not a directory, permission denied):
#   cwd unchanged
#   old_pwd unchanged
#   return error response

# When cd - succeeds:
#   cwd := old_pwd
#   old_pwd := previous cwd (before this cd)
#   PWD env var := old_pwd
#   OLDPWD env var := cwd (before the cd)

# When cd - fails (old_pwd not set or directory not accessible):
#   cwd unchanged
#   return error response
