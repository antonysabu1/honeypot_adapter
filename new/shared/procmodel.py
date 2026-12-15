"""One process list behind `ps`, `/proc/<pid>` and `$$`.

A canned `ps aux` with no matching /proc is detectable in one command
(`ls /proc`, `cat /proc/1/cmdline`). Here the host's processes are defined once:
the system services started at boot, plus the attacker's own login chain
(sshd or telnetd -> bash -> the command being run), and both views are
rendered from that list.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from datetime import datetime, timedelta

from shared import persona

_MEM_TOTAL_KB = 8166116
_CLK_TCK = 100

_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    user: str
    uid: int
    comm: str
    argv: tuple[str, ...]
    stat: str = "Ss"
    tty: str = "?"
    start: datetime | None = None
    cpu_seconds: int = 0
    vsz_kb: int = 0
    rss_kb: int = 0
    exe: str = ""
    cwd: str = "/"
    cgroup: str = "/"
    kernel: bool = False
    env: tuple[str, ...] = ()

    @property
    def cmdline(self) -> str:
        return f"[{self.comm}]" if self.kernel else " ".join(self.argv)

    @property
    def state_letter(self) -> str:
        return self.stat[0]


def _svc(pid, ppid, user, uid, comm, argv, stat, exe, cgroup, cpu, vsz, rss, boot_offset=3):
    return Proc(pid, ppid, user, uid, comm, tuple(argv), stat, "?",
                persona.boot_time() + timedelta(seconds=boot_offset + pid // 100),
                cpu, vsz, rss, exe, "/", cgroup,
                env=("LANG=C.UTF-8", f"PATH={_PATH}", f"INVOCATION_ID={persona.jitter(comm, 1 << 30):032x}"))


def _kthread(pid, comm, stat="S"):
    return Proc(pid, 2, "root", 0, comm, (), stat, "?",
                persona.boot_time() + timedelta(seconds=1), 0, 0, 0, "", "/", "/", kernel=True)


def system_processes() -> list[Proc]:
    boot = persona.boot_time()
    procs = [
        Proc(1, 0, "root", 0, "systemd", ("/sbin/init",), "Ss", "?", boot + timedelta(seconds=2),
             7, 168404, 13164, "/usr/lib/systemd/systemd", "/", "/init.scope"),
        Proc(2, 0, "root", 0, "kthreadd", (), "S", "?", boot + timedelta(seconds=1), 0, 0, 0, "", "/",
             "/", kernel=True),
    ]
    for pid, comm, stat in ((3, "rcu_gp", "I<"), (4, "rcu_par_gp", "I<"), (5, "slub_flushwq", "I<"),
                            (6, "netns", "I<"), (8, "kworker/0:0H-events_highpri", "I<"),
                            (10, "mm_percpu_wq", "I<"), (11, "rcu_tasks_rude_", "S"),
                            (12, "rcu_tasks_trace", "S"), (13, "ksoftirqd/0", "S"),
                            (14, "rcu_sched", "I"), (15, "migration/0", "S"), (16, "idle_inject/0", "S"),
                            (18, "cpuhp/0", "S"), (19, "cpuhp/1", "S"), (20, "idle_inject/1", "S"),
                            (21, "migration/1", "S"), (22, "ksoftirqd/1", "S"),
                            (24, "kworker/1:0H-events_highpri", "I<"), (25, "kdevtmpfs", "S"),
                            (26, "inet_frag_wq", "I<"), (27, "kauditd", "S"), (28, "khungtaskd", "S"),
                            (29, "oom_reaper", "S"), (30, "writeback", "I<"), (31, "kcompactd0", "S"),
                            (32, "ksmd", "SN"), (33, "khugepaged", "SN")):
        procs.append(_kthread(pid, comm, stat))
    sys_slice = "/system.slice/"
    procs += [
        _svc(355, 1, "root", 0, "systemd-journal", ["/lib/systemd/systemd-journald"], "Ss",
             "/usr/lib/systemd/systemd-journald", sys_slice + "systemd-journald.service", 3, 52184, 36512),
        _svc(394, 1, "root", 0, "systemd-udevd", ["/lib/systemd/systemd-udevd"], "Ss",
             "/usr/lib/systemd/systemd-udevd", sys_slice + "systemd-udevd.service", 1, 25268, 6012),
        _svc(567, 1, "systemd-resolve", 102, "systemd-resolve", ["/lib/systemd/systemd-resolved"], "Ss",
             "/usr/lib/systemd/systemd-resolved", sys_slice + "systemd-resolved.service", 2, 25664, 13368),
        _svc(568, 1, "systemd-timesync", 104, "systemd-timesyn", ["/lib/systemd/systemd-timesyncd"], "Ssl",
             "/usr/lib/systemd/systemd-timesyncd", sys_slice + "systemd-timesyncd.service", 0, 89364, 6204),
        _svc(611, 1, "root", 0, "cron", ["/usr/sbin/cron", "-f", "-P"], "Ss",
             "/usr/sbin/cron", sys_slice + "cron.service", 1, 8540, 2764),
        _svc(612, 1, "messagebus", 103, "dbus-daemon",
             ["@dbus-daemon", "--system", "--address=systemd:", "--nofork", "--nopidfile",
              "--systemd-activation", "--syslog-only"], "Ss",
             "/usr/bin/dbus-daemon", sys_slice + "dbus.service", 4, 8656, 4660),
        _svc(620, 1, "root", 0, "networkd-dispat",
             ["/usr/bin/python3", "/usr/bin/networkd-dispatcher", "--run-startup-triggers"], "Ss",
             "/usr/bin/python3.10", sys_slice + "networkd-dispatcher.service", 1, 30040, 21008),
        _svc(622, 1, "syslog", 107, "rsyslogd", ["/usr/sbin/rsyslogd", "-n", "-iNONE"], "Ssl",
             "/usr/sbin/rsyslogd", sys_slice + "rsyslog.service", 2, 222404, 5004),
        _svc(640, 1, "root", 0, "systemd-logind", ["/lib/systemd/systemd-logind"], "Ss",
             "/usr/lib/systemd/systemd-logind", sys_slice + "systemd-logind.service", 3, 15432, 7368),
        _svc(668, 1, "root", 0, "agetty", ["/sbin/agetty", "-o", "-p -- \\u", "--noclear", "tty1", "linux"],
             "Ss+", "/usr/sbin/agetty", sys_slice + "getty@tty1.service", 0, 6176, 1944),
        _svc(669, 1, "root", 0, "agetty",
             ["/sbin/agetty", "-o", "-p -- \\u", "--keep-baud", "115200,57600,38400,9600", "ttyS0", "vt220"],
             "Ss+", "/usr/sbin/agetty", sys_slice + "serial-getty@ttyS0.service", 0, 6176, 1944),
        _svc(812, 1, "root", 0, "sshd", ["sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"], "Ss",
             "/usr/sbin/sshd", sys_slice + "ssh.service", 0, 15424, 6920),
        _svc(845, 1, "root", 0, "apache2", ["/usr/sbin/apache2", "-k", "start"], "Ss",
             "/usr/sbin/apache2", sys_slice + "apache2.service", 2, 6636, 4820),
        _svc(860, 845, "www-data", 33, "apache2", ["/usr/sbin/apache2", "-k", "start"], "S",
             "/usr/sbin/apache2", sys_slice + "apache2.service", 0, 1998176, 4720),
        _svc(861, 845, "www-data", 33, "apache2", ["/usr/sbin/apache2", "-k", "start"], "S",
             "/usr/sbin/apache2", sys_slice + "apache2.service", 0, 1998176, 4716),
        _svc(905, 1, "root", 0, "unattended-upgr",
             ["/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown",
              "--wait-for-signal"], "Ssl", "/usr/bin/python3.10",
             sys_slice + "unattended-upgrades.service", 0, 109012, 22044),
    ]
    return procs


def session_processes(st) -> list[Proc]:
    """The attacker's own login chain, as sshd (or telnetd) would have made it."""
    start = st.login_time
    session_cgroup = f"/user.slice/user-0.slice/session-{persona.LIVE_SESSION_NO}.scope"
    user_manager = (st.sshd_pid + st.shell_pid) // 2
    env = tuple(f"{k}={v}" for k, v in st.env.items())
    front = "sshd: root@pts/0" if getattr(st, "protocol", "ssh") == "ssh" else "/usr/sbin/in.telnetd"
    procs = [
        Proc(st.sshd_pid, 812 if front.startswith("sshd") else 1, "root", 0,
             "sshd" if front.startswith("sshd") else "in.telnetd", (front,), "Ss", "?", start,
             0, 17036, 8512, "/usr/sbin/sshd" if front.startswith("sshd") else "/usr/sbin/in.telnetd",
             "/", session_cgroup),
        Proc(user_manager, 1, "root", 0, "systemd", ("/lib/systemd/systemd", "--user"), "Ss", "?", start,
             0, 17160, 9716, "/usr/lib/systemd/systemd", "/", "/user.slice/user-0.slice/user@0.service/init.scope"),
        Proc(user_manager + 1, user_manager, "root", 0, "(sd-pam)", ("(sd-pam)",), "S", "?", start,
             0, 169436, 3992, "/usr/lib/systemd/systemd", "/", "/user.slice/user-0.slice/user@0.service/init.scope"),
        Proc(st.shell_pid, st.sshd_pid, "root", 0, "bash", ("-bash",), "Ss", "pts/0", start,
             0, 8276, 5124, "/usr/bin/bash", st.cwd, session_cgroup, env=env),
    ]
    return procs


def command_process(st, argv: list[str], pid: int) -> Proc:
    name = posixpath.basename(argv[0]) if argv else "bash"
    return Proc(pid, st.shell_pid, "root", 0, name[:15], tuple(argv), "R+", "pts/0", persona.now(),
                0, 10072, 3352, f"/usr/bin/{name}", st.cwd, f"/user.slice/user-0.slice/session-{persona.LIVE_SESSION_NO}.scope",
                env=tuple(f"{k}={v}" for k, v in st.env.items()))


def all_processes(st, command: Proc | None = None) -> list[Proc]:
    procs = system_processes() + session_processes(st)
    if command is not None:
        procs.append(command)
    return sorted(procs, key=lambda p: p.pid)


# ── ps formatting ───────────────────────────────────────────────────────────

def _cpu_time(p: Proc) -> str:
    return f"{p.cpu_seconds // 60}:{p.cpu_seconds % 60:02d}"


def _start_text(p: Proc) -> str:
    at = p.start or persona.boot_time()
    return f"{at:%H:%M}" if persona.now() - at < timedelta(hours=24) else f"{at:%b%d}"


def _user_column(user: str) -> str:
    return user if len(user) <= 8 else user[:7] + "+"


def ps_aux(procs: list[Proc]) -> str:
    lines = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
    for p in procs:
        mem = f"{100 * p.rss_kb / _MEM_TOTAL_KB:.1f}"
        lines.append(
            f"{_user_column(p.user):<8} {p.pid:>7}  0.0 {mem:>4} {p.vsz_kb:>6} {p.rss_kb:>5} "
            f"{p.tty:<8} {p.stat:<4} {_start_text(p):>5} {_cpu_time(p):>6} {p.cmdline}")
    return "\n".join(lines)


def ps_ef(procs: list[Proc]) -> str:
    lines = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
    for p in procs:
        t = p.cpu_seconds
        lines.append(
            f"{_user_column(p.user):<8} {p.pid:>7} {p.ppid:>7}  0 {_start_text(p):>5} {p.tty:<8} "
            f"{t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d} {p.cmdline}")
    return "\n".join(lines)


def ps_short(procs: list[Proc]) -> str:
    """Bare `ps`: only this terminal's processes."""
    lines = ["    PID TTY          TIME CMD"]
    for p in procs:
        lines.append(f"{p.pid:>7} {p.tty:<8} 00:00:00 {p.comm}")
    return "\n".join(lines)


def ps_e(procs: list[Proc]) -> str:
    lines = ["    PID TTY          TIME CMD"]
    for p in procs:
        t = p.cpu_seconds
        lines.append(f"{p.pid:>7} {p.tty:<8} {t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d} {p.comm}")
    return "\n".join(lines)


# ── /proc ───────────────────────────────────────────────────────────────────

def _stat_line(p: Proc) -> str:
    start_ticks = int(((p.start or persona.boot_time()) - persona.boot_time()).total_seconds() * _CLK_TCK)
    fields = [p.pid, f"({p.comm})", p.state_letter, p.ppid, p.pid, p.pid, 0 if p.tty == "?" else 34816,
              -1, 4194560, 1211, 0, 0, 0, p.cpu_seconds * _CLK_TCK, 0, 0, 0, 20, 0, 1, 0, start_ticks,
              p.vsz_kb * 1024, p.rss_kb // 4, 18446744073709551615, 0, 0, 0, 0, 0, 0, 0, 4096, 0, 0, 0, 0,
              17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    return " ".join(str(f) for f in fields) + "\n"


def _status_text(p: Proc) -> str:
    names = {"S": "sleeping", "R": "running", "I": "idle", "D": "disk sleep", "Z": "zombie"}
    return (
        f"Name:\t{p.comm}\nUmask:\t0022\nState:\t{p.state_letter} ({names.get(p.state_letter, 'sleeping')})\n"
        f"Tgid:\t{p.pid}\nNgid:\t0\nPid:\t{p.pid}\nPPid:\t{p.ppid}\nTracerPid:\t0\n"
        f"Uid:\t{p.uid}\t{p.uid}\t{p.uid}\t{p.uid}\nGid:\t{p.uid}\t{p.uid}\t{p.uid}\t{p.uid}\n"
        f"FDSize:\t64\nGroups:\t{p.uid} \nNStgid:\t{p.pid}\nNSpid:\t{p.pid}\n"
        f"VmPeak:\t{p.vsz_kb:>8} kB\nVmSize:\t{p.vsz_kb:>8} kB\nVmRSS:\t{p.rss_kb:>8} kB\n"
        f"Threads:\t1\nSigQ:\t0/31697\nCpus_allowed_list:\t0-1\nvoluntary_ctxt_switches:\t{p.cpu_seconds * 40 + 11}\n"
        f"nonvoluntary_ctxt_switches:\t{p.cpu_seconds * 3 + 1}\n")


def write_process(fs, p: Proc) -> None:
    base = f"/proc/{p.pid}"
    fs.mkdir(base)
    fs.chmod(base, 0o555)
    if p.start is not None and not p.pid == 0:
        fs.restamp(base, mtime=p.start)
    fs.write_file(f"{base}/cmdline", "" if p.kernel else "\0".join(p.argv) + "\0", mode=0o444)
    fs.write_file(f"{base}/comm", p.comm + "\n", mode=0o644)
    fs.write_file(f"{base}/status", _status_text(p), mode=0o444)
    fs.write_file(f"{base}/stat", _stat_line(p), mode=0o444)
    fs.write_file(f"{base}/cgroup", f"0::{p.cgroup}\n", mode=0o444)
    fs.write_file(f"{base}/environ", "" if p.kernel else "\0".join(p.env) + "\0", mode=0o400)
    fs.write_file(f"{base}/limits", "Limit                     Soft Limit           Hard Limit           Units\n", mode=0o444)
    fs.mkdir(f"{base}/fd")
    fs.mkdir(f"{base}/task")
    if not p.kernel:
        if p.exe:
            fs.symlink(p.exe, f"{base}/exe")
        fs.symlink(p.cwd, f"{base}/cwd")
        fs.symlink("/", f"{base}/root")
        tty = f"/dev/{'pts/0' if p.tty == 'pts/0' else 'null'}"
        for fd in ("0", "1", "2"):
            fs.symlink(tty, f"{base}/fd/{fd}")


def _uptime_text() -> str:
    up = (persona.now() - persona.boot_time()).total_seconds()
    return f"{up:.2f} {up * 1.93:.2f}\n"


def seed_proc(fs, st) -> None:
    """Populate /proc for one session (the static part comes from the base image)."""
    procs = all_processes(st)
    for p in procs:
        write_process(fs, p)
    fs.symlink(str(st.shell_pid), "/proc/self")
    fs.symlink(f"{st.shell_pid}/task/{st.shell_pid}", "/proc/thread-self")
    for name, producer in (("uptime", _uptime_text),
                           ("loadavg", lambda: "{:.2f} {:.2f} {:.2f} 1/{} {}\n".format(
                               *persona.load_average(), 118 + len(procs) % 7, st.pid_cursor))):
        fs.write_file(f"/proc/{name}", producer(), mode=0o444)
        fs.set_producer(f"/proc/{name}", producer)
    fs.write_file("/proc/cmdline", f"BOOT_IMAGE=/boot/vmlinuz-{persona.KERNEL_RELEASE} root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0\n", mode=0o444)
    fs.write_file("/proc/mounts", (
        "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
        "udev /dev devtmpfs rw,nosuid,relatime,size=4015212k,nr_inodes=1003803,mode=755 0 0\n"
        "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\n"
        "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=816612k,mode=755 0 0\n"
        "/dev/sda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
        "securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0\n"
        "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
        "tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k 0 0\n"
        "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n"
        "/dev/sda15 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro 0 0\n"
        "tmpfs /run/user/0 tmpfs rw,nosuid,nodev,relatime,size=816608k,nr_inodes=204152,mode=700 0 0\n"), mode=0o444)
    fs.write_file("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", mode=0o444)
    fs.write_file("/proc/filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tdevpts\n\text4\n\tvfat\n", mode=0o444)
    fs.mkdir("/proc/net")
    fs.write_file("/proc/net/dev", (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo:  1049870    9818    0    0    0     0          0         0  1049870    9818    0    0    0     0       0          0\n"
        "  eth0: 982611402 1127603    0    0    0     0          0         0 417280911  821914    0    0    0     0       0          0\n"), mode=0o444)
    fs.mkdir("/proc/sys/kernel", parents=True)
    fs.write_file("/proc/sys/kernel/hostname", persona.hostname() + "\n", mode=0o644)
    fs.write_file("/proc/sys/kernel/ostype", "Linux\n", mode=0o444)
    fs.write_file("/proc/sys/kernel/osrelease", persona.KERNEL_RELEASE + "\n", mode=0o444)
    fs.write_file("/proc/sys/kernel/pid_max", "4194304\n", mode=0o644)
    fs.mkdir("/proc/sys/net/ipv4", parents=True)
    fs.write_file("/proc/sys/net/ipv4/ip_forward", "0\n", mode=0o644)
    # The pty this session is attached to.
    fs.mknod("/dev/pts/0", "c", 136, 0, 0o620, 5)


def prepare_command(fs, st, argv: list[str]) -> None:
    """Point /proc/self at a fresh process for the command about to run.

    `cat /proc/self/cmdline` is `cat`, not the shell, and `readlink /proc/self`
    differs from `echo $$`. Only done for lines that mention /proc.
    """
    old = getattr(st, "proc_self_pid", 0)
    if old:
        fs.remove_tree(f"/proc/{old}")
    pid = st.spawn_pid()
    st.proc_self_pid = pid
    write_process(fs, command_process(st, argv, pid))
    fs.remove_tree("/proc/self")
    fs.symlink(str(pid), "/proc/self")
    fs.remove_tree(f"/proc/{st.shell_pid}/cwd")
    fs.symlink(st.cwd, f"/proc/{st.shell_pid}/cwd")
