"""The host's identity and timeline, defined once.

Everything an attacker can cross-check (the hostname in the prompt versus
`uname` versus /etc/hostname, the uptime versus the last-login date versus the
log files, file timestamps versus the install date) is derived from here, so
the fake box cannot contradict itself.

The timeline is anchored on process start: the machine "booted" a fixed span
before it, was installed long before that, and its recent admin logins fall in
between. Uptime then keeps growing in real time.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from shared.config import get

OS_VERSION = "22.04.4 LTS"
OS_PRETTY = f"Ubuntu {OS_VERSION}"
KERNEL_RELEASE = "5.15.0-105-generic"
KERNEL_BUILD = "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024"
MACHINE = "x86_64"

PRIMARY_IP = "10.0.2.15"
ADMIN_IP = "10.0.1.45"
# systemd-logind numbers sessions from boot; the admin logins in the seeded
# auth.log are 13 and 20, so a connection made now is the next one.
LIVE_SESSION_NO = 27

_START = datetime.now(timezone.utc).replace(microsecond=0)
_BOOT = _START - timedelta(days=11, hours=4, minutes=17, seconds=9)
_PREVIOUS_BOOT = _BOOT - timedelta(days=23, hours=6, minutes=41, seconds=12)
_INSTALL = _PREVIOUS_BOOT - timedelta(days=161, hours=1, minutes=52, seconds=33)


def proc_version() -> str:
    return (f"Linux version {KERNEL_RELEASE} (buildd@lcy02-amd64-099) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) "
            f"11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) {KERNEL_BUILD}\n")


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


# ── timeline ────────────────────────────────────────────────────────────────

def now() -> datetime:
    return datetime.now(timezone.utc)


def boot_time() -> datetime:
    return _BOOT


def previous_boot_time() -> datetime:
    return _PREVIOUS_BOOT


def install_time() -> datetime:
    return _INSTALL


def jitter(key: str, span: int) -> int:
    """A stable pseudo-random integer in [0, span) for ``key``."""
    return zlib.crc32(key.encode()) % span


def uptime_text(at: datetime | None = None) -> str:
    """The span `uptime` prints after "up", e.g. ``11 days,  4:17``."""
    total = int(((at or now()) - _BOOT).total_seconds())
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    clock = f"{hours:2d}:{minutes:02d}" if hours else f"{minutes} min"
    if days:
        return f"{days} day{'s' if days != 1 else ''}, {clock}"
    return clock


def load_average(at: datetime | None = None) -> tuple[float, float, float]:
    """Small, slowly changing load figures for an idle web server."""
    minute = int((at or now()).timestamp() // 60)
    return (
        jitter(f"load1:{minute}", 25) / 100,
        jitter(f"load5:{minute // 5}", 20) / 100,
        jitter(f"load15:{minute // 15}", 15) / 100,
    )


def uptime_line(users: int = 1, at: datetime | None = None) -> str:
    at = at or now()
    a, b, c = load_average(at)
    return (
        f" {at:%H:%M:%S} up {uptime_text(at)},  {users} user{'s' if users != 1 else ''},"
        f"  load average: {a:.2f}, {b:.2f}, {c:.2f}"
    )


def pid_at(when: datetime) -> int:
    """The next free PID at ``when``: a quiet server forks a few per second."""
    return 900 + int((when - _BOOT).total_seconds() / 3)


def session_pids(login_time: datetime, seed: str) -> tuple[int, int]:
    """(sshd session PID, login shell PID) for a login at ``login_time``."""
    sshd = pid_at(login_time) + jitter(seed + ":sshd", 5)
    # logind starts the user's systemd manager between sshd and the shell.
    return sshd, sshd + 25 + jitter(seed + ":bash", 60)


@dataclass(frozen=True)
class Login:
    user: str
    tty: str
    ip: str
    start: datetime
    end: datetime | None


def past_logins() -> list[Login]:
    """Earlier admin logins, newest first (the live session is not included)."""
    def at(delta: timedelta, minutes: int) -> Login:
        start = _START - delta
        return Login("root", "pts/0", ADMIN_IP, start, start + timedelta(minutes=minutes))

    return [
        at(timedelta(days=1, hours=3, minutes=12, seconds=44), 38),
        at(timedelta(days=7, hours=22, minutes=5, seconds=19), 65),
        # Logged out when the machine went down for the reboot.
        Login("root", "pts/0", ADMIN_IP, _BOOT - timedelta(hours=9, minutes=44, seconds=3),
              _BOOT - timedelta(hours=9, minutes=23, seconds=11)),
    ]


def last_login() -> Login:
    return past_logins()[0]


# ── log formatting ──────────────────────────────────────────────────────────

def syslog_stamp(when: datetime) -> str:
    """`Dec  4 06:27:05`, the traditional rsyslog timestamp."""
    return f"{when:%b} {when.day:2d} {when:%H:%M:%S}"


def journal_stamp(when: datetime) -> str:
    """`Dec 04 06:27:05`, journalctl's short timestamp."""
    return f"{when:%b %d %H:%M:%S}"


def ctime_stamp(when: datetime) -> str:
    """`Mon Dec 15 10:42:13 2026`, as `Last login:` and `date` print it."""
    return f"{when:%a %b} {when.day:2d} {when:%H:%M:%S %Y}"


def _noise(count: int) -> list[tuple[datetime, int, str]]:
    """Internet password-guessing noise between boot and process start."""
    attackers = ("103.74.55.18", "45.129.14.201", "193.32.162.77", "218.92.0.112")
    users = ("admin", "ubuntu", "test", "oracle", "user", "postgres", "git")
    span = int((_START - _BOOT).total_seconds())
    out = []
    for i in range(count):
        when = _BOOT + timedelta(seconds=300 + jitter(f"noise:{i}", span - 600))
        ip = attackers[jitter(f"noiseip:{i}", len(attackers))]
        user = users[jitter(f"noiseuser:{i}", len(users))]
        pid = pid_at(when)
        port = 30000 + jitter(f"noiseport:{i}", 30000)
        out.append((when, pid, f"Invalid user {user} from {ip} port {port}"))
        out.append((when + timedelta(seconds=2), pid,
                    f"Failed password for invalid user {user} from {ip} port {port} ssh2"))
        out.append((when + timedelta(seconds=4), pid,
                    f"Connection closed by invalid user {user} {ip} port {port} [preauth]"))
    return out


def auth_log_text() -> str:
    """/var/log/auth.log: sshd events since the last boot, oldest first."""
    host = hostname()
    events: list[tuple[datetime, str, int, str]] = []
    for when, pid, message in _noise(7):
        events.append((when, "sshd", pid, message))
    session_no = 6
    for login in reversed(past_logins()):
        if login.start < _BOOT:
            continue
        session_no += 7
        pid = pid_at(login.start)
        port = 40000 + jitter(f"port:{login.start}", 20000)
        events += [
            (login.start, "sshd", pid,
             f"Accepted password for {login.user} from {login.ip} port {port} ssh2"),
            (login.start, "sshd", pid,
             f"pam_unix(sshd:session): session opened for user {login.user}(uid=0) by (uid=0)"),
            (login.start, "systemd-logind", 640,
             f"New session {session_no} of user {login.user}."),
        ]
        if login.end:
            events += [
                (login.end, "sshd", pid,
                 f"pam_unix(sshd:session): session closed for user {login.user}"),
                (login.end, "systemd-logind", 640,
                 f"Session {session_no} logged out. Waiting for processes to exit."),
                (login.end, "systemd-logind", 640, f"Removed session {session_no}."),
            ]
    events.sort(key=lambda e: e[0])
    return "".join(
        f"{syslog_stamp(when)} {host} {prog}[{pid}]: {message}\n"
        for when, prog, pid, message in events
    )


def syslog_text() -> str:
    """/var/log/syslog: the boot sequence and a little routine activity."""
    host = hostname()
    boot = _BOOT
    lines = [
        (boot + timedelta(seconds=4), "systemd", 1, "Starting OpenBSD Secure Shell server..."),
        (boot + timedelta(seconds=5), "sshd", 812, "Server listening on 0.0.0.0 port 22."),
        (boot + timedelta(seconds=5), "sshd", 812, "Server listening on :: port 22."),
        (boot + timedelta(seconds=5), "systemd", 1, "Started OpenBSD Secure Shell server."),
        (boot + timedelta(seconds=7), "systemd", 1, "Reached target Multi-User System."),
        (boot + timedelta(seconds=7), "systemd", 1, "Reached target Graphical Interface."),
    ]
    hour = boot.replace(minute=17, second=1) + timedelta(hours=1)
    while hour < _START and len(lines) < 60:
        lines.append((hour, "CRON", pid_at(hour),
                      "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)"))
        hour += timedelta(hours=1)
    lines.sort(key=lambda e: e[0])
    return "".join(
        f"{syslog_stamp(when)} {host} {prog}[{pid}]: {message}\n"
        for when, prog, pid, message in lines
    )


def journal_tail() -> str:
    """The recent end of `journalctl`: sshd start-up and the admin logins."""
    host = hostname()
    rows = [(_BOOT + timedelta(seconds=5), "sshd", 812, "Server listening on 0.0.0.0 port 22."),
            (_BOOT + timedelta(seconds=5), "sshd", 812, "Server listening on :: port 22.")]
    for login in reversed(past_logins()):
        if login.start >= _BOOT:
            rows.append((login.start, "sshd", pid_at(login.start),
                         f"Accepted password for {login.user} from {login.ip} "
                         f"port {40000 + jitter(f'port:{login.start}', 20000)} ssh2"))
    rows.sort(key=lambda e: e[0])
    body = "".join(f"{journal_stamp(w)} {host} {p}[{pid}]: {m}\n" for w, p, pid, m in rows)
    first = _BOOT + timedelta(seconds=1)
    head = (f"-- Journal begins at {first:%a %Y-%m-%d %H:%M:%S} UTC, "
            f"ends at {now():%a %Y-%m-%d %H:%M:%S} UTC. --\n")
    return head + body


# ── file timestamps ─────────────────────────────────────────────────────────

_SKEL_DATES = {
    ".bashrc": datetime(2021, 10, 15, 9, 41, 37, tzinfo=timezone.utc),
    ".profile": datetime(2019, 7, 9, 14, 3, 22, tzinfo=timezone.utc),
    ".bash_logout": datetime(2019, 7, 9, 14, 3, 22, tzinfo=timezone.utc),
}


@dataclass(frozen=True)
class FileTimes:
    mtime: datetime
    ctime: datetime
    atime: datetime
    btime: datetime


def seed_times(path: str) -> FileTimes:
    """Believable, stable timestamps for a file that exists from install.

    Package files keep their upstream build date but were created when the
    package was unpacked; /etc files change after install; logs are recent.
    Sub-second parts are derived from the path and field, so they never repeat.
    """
    parts = [p for p in path.split("/") if p]
    top = parts[0] if parts else ""
    name = parts[-1] if parts else ""
    j = jitter(path, 1 << 30)

    birth = _INSTALL + timedelta(seconds=j % 3600)
    if top in ("proc", "sys", "run", "dev"):
        mtime = birth = _BOOT + timedelta(seconds=j % 300)
    elif top == "tmp":
        mtime = birth = _START - timedelta(seconds=j % (2 * 86400))
    elif top == "var" and len(parts) > 1 and parts[1] == "log":
        mtime = _START - timedelta(seconds=j % (3 * 3600))
        birth = _START - timedelta(days=6, seconds=j % 3600)
    elif name.startswith("ssh_host_") and top == "etc":
        mtime = birth = _INSTALL + timedelta(seconds=45 + j % 20)
    elif name in _SKEL_DATES and top in ("root", "home"):
        mtime = _SKEL_DATES[name]
    elif top in ("etc", "var", "root", "home", "srv", "mnt", "media"):
        mtime = birth + timedelta(seconds=j % (150 * 86400))
    elif top in ("bin", "sbin", "usr", "lib", "lib64", "opt", "boot"):
        mtime = _INSTALL - timedelta(days=30, seconds=j % (400 * 86400))
    else:
        mtime = birth
    ctime = max(mtime, birth)
    atime = max(mtime, _START - timedelta(seconds=j % (7 * 86400)))

    def stamp(t: datetime, which: str) -> datetime:
        return t.replace(microsecond=jitter(f"{path}:{which}", 1_000_000))

    return FileTimes(stamp(mtime, "m"), stamp(ctime, "c"), stamp(atime, "a"), stamp(birth, "b"))
