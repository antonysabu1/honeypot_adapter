"""Process control, power, and system-information commands."""

from __future__ import annotations

import random
import re

from shared import hardware, persona, procmodel
from shared.cmdkit import fail, ok, path_of, run_line, split_args

_SIGNALS = {
    "HUP": 1, "INT": 2, "QUIT": 3, "ILL": 4, "TRAP": 5, "ABRT": 6, "BUS": 7, "FPE": 8, "KILL": 9,
    "USR1": 10, "SEGV": 11, "USR2": 12, "PIPE": 13, "ALRM": 14, "TERM": 15, "STKFLT": 16, "CHLD": 17,
    "CONT": 18, "STOP": 19, "TSTP": 20, "TTIN": 21, "TTOU": 22, "URG": 23, "XCPU": 24, "XFSZ": 25,
    "VTALRM": 26, "PROF": 27, "WINCH": 28, "IO": 29, "PWR": 30, "SYS": 31,
}
_HARMLESS = {0, 17, 18, 19, 20, 21, 22, 23, 28}


def _signal(token: str) -> int | None:
    name = token.upper().removeprefix("SIG")
    if name.isdigit():
        return int(name)
    return _SIGNALS.get(name)


def _live(ctx):
    return procmodel.all_processes(ctx.shell_state)


def _end_session():
    return ("", "0", "session_end")


def _terminate(ctx, pids: list[int], sig: int):
    """Kill processes (and their children) for this session; True if the login dies."""
    st = ctx.shell_state
    if sig in _HARMLESS:
        return False
    procs = {p.pid: p for p in _live(ctx)}
    doomed: set[int] = set()

    def add(pid: int) -> None:
        p = procs.get(pid)
        if p is None or p.kernel or pid == 1 or pid in doomed:
            return
        doomed.add(pid)
        for child in procs.values():
            if child.ppid == pid:
                add(child.pid)

    for pid in pids:
        add(pid)
    for pid in doomed:
        st.killed_pids.add(pid)
        ctx.fs.remove_tree(f"/proc/{pid}")
    return bool({st.shell_pid, st.sshd_pid} & doomed)


def kill(ctx):
    args = list(ctx.args)
    if not args:
        return fail("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n", "2")
    if args[0] == "-l" or args[0] == "-L":
        names = ["SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL",
                 "SIGUSR1", "SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGSTKFLT", "SIGCHLD",
                 "SIGCONT", "SIGSTOP", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ",
                 "SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO", "SIGPWR", "SIGSYS"]
        table = {i + 1: n for i, n in enumerate(names)}
        table[34] = "SIGRTMIN"
        for n in range(35, 50):
            table[n] = f"SIGRTMIN+{n - 34}"
        for n in range(50, 64):
            table[n] = f"SIGRTMAX-{64 - n}"
        table[64] = "SIGRTMAX"
        if len(args) > 1:
            sig = _signal(args[1])
            return ok(f"{names[sig - 1][3:]}\n" if sig and 0 < sig <= 31 else "") if args[1].isdigit() \
                else ok(f"{sig}\n" if sig else "")
        rows = [f"{n:2d}) {table[n]}" for n in sorted(table)]
        return ok("\n".join("\t".join(rows[i:i + 5]) for i in range(0, len(rows), 5)) + "\n")
    sig = 15
    if args[0] in ("-s", "-n") and len(args) > 1:
        parsed = _signal(args[1])
        if parsed is None:
            return fail(f"bash: kill: {args[1]}: invalid signal specification\n")
        sig, args = parsed, args[2:]
    elif args[0].startswith("-") and len(args[0]) > 1:
        parsed = _signal(args[0][1:])
        if parsed is None:
            return fail(f"bash: kill: {args[0][1:]}: invalid signal specification\n")
        sig, args = parsed, args[1:]
    if not args:
        return fail("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n", "2")
    live = {p.pid for p in _live(ctx)}
    errors, targets = [], []
    for a in list(args):
        if a.startswith("%"):
            from shared.cmds_shell import _job_for
            job = _job_for(ctx, a)
            if job is None:
                errors.append(f"bash: kill: {a}: no such job\n")
            elif sig not in _HARMLESS:
                ctx.shell_state.jobs.remove(job)
            args.remove(a)
    for a in args:
        if not re.fullmatch(r"-?\d+", a):
            errors.append(f"bash: kill: {a}: arguments must be process or job IDs\n")
        elif int(a) not in live:
            errors.append(f"bash: kill: ({a}) - No such process\n")
        else:
            targets.append(int(a))
    if _terminate(ctx, targets, sig):
        return _end_session()
    return ("".join(errors), "1" if errors else "0")


def _match(ctx, pattern: str, *, full: bool = False, exact: bool = False, user: str | None = None):
    out = []
    try:
        rx = re.compile(pattern)
    except re.error:
        rx = re.compile(re.escape(pattern))
    for p in _live(ctx):
        subject = p.cmdline if full else p.comm
        hit = (subject == pattern) if exact else bool(rx.search(subject))
        if hit and (user is None or p.user == user) and p.pid != 1:
            out.append(p)
    return [p for p in out if not (p.argv and p.argv[0] in ("pgrep", "pkill", "killall"))]


def _opts(args):
    """(short flags, operands, -u user, signal) for pgrep/pkill/killall."""
    flags, clean, user, sig = "", [], None, 15
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-u" and i + 1 < len(args):
            user = args[i + 1]
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            parsed = _signal(a[1:])
            if parsed is not None:
                sig = parsed
            else:
                flags += a.lstrip("-")
        else:
            clean.append(a)
        i += 1
    return flags, clean, user, sig


def pgrep(ctx):
    flags, operands, user, _sig = _opts(ctx.args)
    if not operands:
        return fail("pgrep: no matching criteria specified\nTry `pgrep --help' for more information.\n", "2")
    hits = _match(ctx, operands[0], full="f" in flags, exact="x" in flags, user=user)
    if "c" in flags:
        return (f"{len(hits)}\n", "0" if hits else "1")
    if not hits:
        return ("", "1")
    if "a" in flags:
        return ok("".join(f"{p.pid} {p.cmdline}\n" for p in hits))
    if "l" in flags:
        return ok("".join(f"{p.pid} {p.comm}\n" for p in hits))
    return ok("".join(f"{p.pid}\n" for p in hits))


def pkill(ctx):
    flags, operands, user, sig = _opts(ctx.args)
    if not operands:
        return fail("pkill: no matching criteria specified\nTry `pkill --help' for more information.\n", "2")
    hits = _match(ctx, operands[0], full="f" in flags, exact="x" in flags, user=user)
    if not hits:
        return ("", "1")
    if _terminate(ctx, [p.pid for p in hits], sig):
        return _end_session()
    return ok()


def killall(ctx):
    flags, operands, _user, sig = _opts(ctx.args)
    if not operands:
        return fail("Usage: killall [OPTION]... [--] NAME...\n", "1")
    missing, targets = [], []
    for name in operands:
        hits = _match(ctx, name, exact=True)
        if hits:
            targets += [p.pid for p in hits]
        else:
            missing.append(name)
    if targets and _terminate(ctx, targets, sig):
        return _end_session()
    return ("".join(f"{n}: no process found\n" for n in missing), "1" if missing else "0")


# ── pstree ──────────────────────────────────────────────────────────────────

def _render(node, children, show_pids: bool) -> list[str]:
    label = f"{node.comm}({node.pid})" if show_pids else node.comm
    kids = children.get(node.pid, [])
    groups: list[tuple[str, object]] = []
    if show_pids:
        groups = [(None, k) for k in kids]
    else:
        seen: dict[tuple, int] = {}
        for k in kids:
            if children.get(k.pid):
                groups.append((None, k))
                continue
            key = (k.comm,)
            if key in seen:
                idx = seen[key]
                groups[idx] = (groups[idx][0] + 1 if isinstance(groups[idx][0], int) else 2, groups[idx][1])
            else:
                seen[key] = len(groups)
                groups.append((None, k))
    if not groups:
        return [label]
    blocks = []
    for count, k in groups:
        if isinstance(count, int):
            blocks.append([f"{count}*[{k.comm}]"])
        else:
            blocks.append(_render(k, children, show_pids))
    if len(blocks) == 1:
        first = blocks[0]
        return [f"{label}───{first[0]}"] + [" " * (len(label) + 3) + line for line in first[1:]]
    out = []
    last = len(blocks) - 1
    for i, lines in enumerate(blocks):
        head = f"{label}─┬─" if i == 0 else (" " * len(label) + (" └─" if i == last else " ├─"))
        cont = " " * len(label) + ("   " if i == last else " │ ")
        out.append(head + lines[0])
        out += [cont + line for line in lines[1:]]
    return out


def pstree(ctx):
    flags, operands, _user, _sig = _opts(ctx.args)
    st = ctx.shell_state
    me = procmodel.command_process(st, ["pstree"] + list(ctx.args), st.spawn_pid())
    procs = [p for p in procmodel.all_processes(st, me) if not p.kernel]
    children: dict[int, list] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p)
    for siblings in children.values():
        siblings.sort(key=lambda p: (p.comm, p.pid))     # pstree orders siblings by name
    root = next(p for p in procs if p.pid == 1)
    return ok("\n".join(_render(root, children, "p" in flags)) + "\n")


# ── top / vmstat ────────────────────────────────────────────────────────────

def top(ctx):
    st = ctx.shell_state
    me = procmodel.command_process(st, ["top"] + list(ctx.args), st.spawn_pid())
    procs = procmodel.all_processes(st, me)
    f = hardware.meminfo_fields()
    mib = lambda kb: kb / 1024  # noqa: E731
    used = f["MemTotal"] - f["MemFree"] - f["Buffers"] - f["Cached"] - f["SReclaimable"]
    a, b, c = persona.load_average()
    lines = [
        "top -" + persona.uptime_line(),
        f"Tasks: {len(procs):>3} total,   1 running, {len(procs) - 1:>3} sleeping,   0 stopped,   0 zombie",
        "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.3 id,  0.0 wa,  0.0 hi,  0.0 si,  0.2 st",
        f"MiB Mem : {mib(f['MemTotal']):8.1f} total, {mib(f['MemFree']):8.1f} free, {mib(used):8.1f} used, "
        f"{mib(f['Buffers'] + f['Cached'] + f['SReclaimable']):8.1f} buff/cache",
        f"MiB Swap: {0:8.1f} total, {0:8.1f} free, {0:8.1f} used. {mib(f['MemAvailable']):8.1f} avail Mem ",
        "",
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
    ]
    ordered = [me] + [p for p in procs if not p.kernel and p.pid != me.pid]
    for p in ordered[:20]:
        share = max(p.rss_kb * 3 // 5, 1)
        cpu = "0.3" if p.pid == me.pid else "0.0"
        t = p.cpu_seconds
        lines.append(f"{p.pid:>7} {p.user[:8]:<9} {20:>2}   0 {p.vsz_kb:>7} {p.rss_kb:>6} {share:>6} {p.state_letter} "
                     f"{cpu:>5} {100 * p.rss_kb / hardware.MEM_TOTAL_KB:>5.1f} {t // 60:>3}:{t % 60:02d}.{persona.jitter(str(p.pid), 100):02d} "
                     f"{p.comm}")
    return ok("\n".join(lines) + "\n")


def vmstat(ctx):
    _flags, operands = split_args(ctx.args)
    count = int(operands[1]) if len(operands) > 1 and operands[1].isdigit() else 1
    f = hardware.meminfo_fields()
    head = ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
            " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n")
    rows = ""
    for i in range(max(1, min(count, 20))):
        rows += (f" {1 if i == 0 else 0}  0      0 {f['MemFree']:>6} {f['Buffers']:>6} {f['Cached']:>6}    0    0 "
                 f"{4 + persona.jitter(f'bi{i}', 5):>5} {11 + persona.jitter(f'bo{i}', 9):>5} {50 + persona.jitter(f'in{i}', 30):>4} "
                 f"{90 + persona.jitter(f'cs{i}', 40):>4}  0  0 99  0  0\n")
    return ok(head + rows)


# ── running things on behalf of other things ───────────────────────────────

def nohup(ctx):
    if not ctx.args:
        return fail("nohup: missing operand\nTry 'nohup --help' for more information.\n", "125")
    plan = run_line(ctx, " ".join(ctx.args))
    if plan.status == "127" or (plan.response_type == "command_not_found" and plan.status != "0"):
        return fail(f"nohup: failed to run command '{ctx.args[0]}': No such file or directory\n", "127")
    return ("nohup: ignoring input and appending output to 'nohup.out'\n", plan.status)


def timeout(ctx):
    _flags, operands = split_args([a for a in ctx.args if not a.startswith("--")])
    if len(operands) < 2:
        return fail("timeout: missing operand\nTry 'timeout --help' for more information.\n", "125")
    duration, command = operands[0], operands[1:]
    plan = run_line(ctx, " ".join(command))
    if command[0] == "sleep" and len(command) > 1:
        try:
            if float(command[1].rstrip("smhd")) > float(duration.rstrip("smhd")):
                return ("", "124")
        except ValueError:
            pass
    return plan


def watch(ctx):
    _flags, operands = split_args([a for a in ctx.args if not a.startswith("--")])
    if not operands:
        return fail("watch: no command\n", "1")
    plan = run_line(ctx, " ".join(operands))
    stamp = f"{persona.hostname()}: {persona.ctime_stamp(persona.now())}"
    head = f"Every 2.0s: {' '.join(operands)}"
    return ok(f"{head:<{max(80 - len(stamp), len(head) + 1)}}{stamp}\n\n{plan.content}")


def nice(ctx):
    if not ctx.args:
        return ok("0\n")
    args = list(ctx.args)
    if args[0] == "-n" and len(args) > 2:
        args = args[2:]
    elif args[0].startswith("-n") or (args[0].startswith("-") and args[0][1:].isdigit()):
        args = args[1:]
    return run_line(ctx, " ".join(args)) if args else ok("0\n")


def renice(ctx):
    _flags, operands = split_args(ctx.args)
    if len(operands) < 2:
        return fail("Usage: renice [-n] <priority> [-p|--pid] <pid>...\n       renice [-n] <priority>  -g|--pgrp <pgid>...\n       renice [-n] <priority>  -u|--user <user>...\n", "1")
    return ok("".join(f"{pid} (process ID) old priority 0, new priority {operands[0]}\n" for pid in operands[1:]))


def sync(ctx):
    return ok()


# ── power ───────────────────────────────────────────────────────────────────

def power(ctx):
    base = ctx.base
    args = [a for a in ctx.args if a]
    if base == "shutdown":
        flags, operands = split_args(args)
        if "c" in flags:
            return ok()
        if not operands or operands[0] in ("now", "+0", "0"):
            return _end_session() if operands else ok(
                f"Shutdown scheduled for {persona.ctime_stamp(persona.now()).rsplit(' ', 1)[0]} UTC, use 'shutdown -c' to cancel.\n")
        when = persona.now()
        return ok(f"Shutdown scheduled for {when:%a %Y-%m-%d %H:%M:%S} UTC, use 'shutdown -c' to cancel.\n")
    return _end_session()


# ── system information ──────────────────────────────────────────────────────

def hostnamectl(ctx):
    if any(a.startswith("set-") for a in ctx.args):
        return ok()
    machine_id = ctx.fs.cat("/etc/machine-id").strip() if ctx.fs.exists("/etc/machine-id") else "3f2504e04f8911d39a0c0305e82c3301"
    boot_id = f"{persona.jitter('bootid', 1 << 30):08x}{persona.jitter('bootid2', 1 << 30):08x}{persona.jitter('bootid3', 1 << 30):08x}{persona.jitter('bootid4', 1 << 30):08x}"
    return ok(
        f"   Static hostname: {persona.hostname()}\n"
        "         Icon name: computer-vm\n"
        "           Chassis: vm\n"
        f"        Machine ID: {machine_id}\n"
        f"           Boot ID: {boot_id}\n"
        "    Virtualization: kvm\n"
        f"  Operating System: {persona.OS_PRETTY}\n"
        f"            Kernel: Linux {persona.KERNEL_RELEASE}\n"
        "      Architecture: x86-64\n"
        "   Hardware Vendor: QEMU\n"
        "    Hardware Model: Standard PC _i440FX + PIIX, 1996_\n")


def timedatectl(ctx):
    n = persona.now()
    return ok(
        f"               Local time: {n:%a %Y-%m-%d %H:%M:%S} UTC\n"
        f"           Universal time: {n:%a %Y-%m-%d %H:%M:%S} UTC\n"
        f"                 RTC time: {n:%a %Y-%m-%d %H:%M:%S}\n"
        "                Time zone: Etc/UTC (UTC, +0000)\n"
        "System clock synchronized: yes\n"
        "              NTP service: active\n"
        "          RTC in local TZ: no\n")


def lsmod(ctx):
    rows = (("tcp_diag", 16384, 0), ("inet_diag", 24576, 1, "tcp_diag"), ("nls_iso8859_1", 16384, 1),
            ("dm_multipath", 40960, 0), ("scsi_dh_rdac", 16384, 0), ("scsi_dh_emc", 16384, 0),
            ("scsi_dh_alua", 20480, 0), ("sch_fq_codel", 20480, 2), ("ipmi_devintf", 20480, 0),
            ("ipmi_msghandler", 122880, 2, "ipmi_devintf"), ("msr", 16384, 0), ("efi_pstore", 16384, 0),
            ("ip_tables", 36864, 0), ("x_tables", 61440, 1, "ip_tables"), ("autofs4", 53248, 2),
            ("btrfs", 1384448, 0), ("zstd_compress", 163840, 1, "btrfs"), ("raid10", 65536, 0),
            ("raid456", 180224, 0), ("async_raid6_recov", 24576, 1, "raid456"), ("async_memcpy", 20480, 2, "raid456,async_raid6_recov"),
            ("async_pq", 24576, 2, "raid456,async_raid6_recov"), ("async_xor", 20480, 3, "async_pq,raid456,async_raid6_recov"),
            ("async_tx", 20480, 5, "async_pq,async_memcpy,async_xor,raid456,async_raid6_recov"),
            ("xor", 24576, 2, "async_xor,btrfs"), ("raid6_pq", 122880, 4, "async_pq,btrfs,raid456,async_raid6_recov"),
            ("libcrc32c", 16384, 2, "btrfs,raid456"), ("raid1", 49152, 0), ("raid0", 24576, 0),
            ("multipath", 20480, 0), ("linear", 20480, 0), ("crct10dif_pclmul", 16384, 1),
            ("crc32_pclmul", 16384, 0), ("ghash_clmulni_intel", 16384, 0), ("sha256_ssse3", 32768, 0),
            ("sha1_ssse3", 32768, 0), ("aesni_intel", 376832, 0), ("crypto_simd", 16384, 1, "aesni_intel"),
            ("cryptd", 24576, 2, "ghash_clmulni_intel,crypto_simd"), ("e1000", 155648, 0), ("psmouse", 176128, 0),
            ("floppy", 81920, 0), ("virtio_scsi", 24576, 2))
    lines = ["Module                  Size  Used by"]
    for row in rows:
        used = f"{row[2]}" + (f" {row[3]}" if len(row) > 3 else "")
        lines.append(f"{row[0]:<19} {row[1]:>8}  {used}")
    return ok("\n".join(lines) + "\n")


def lspci(ctx):
    return ok(
        "00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n"
        "00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n"
        "00:01.1 IDE interface: Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]\n"
        "00:01.2 USB controller: Intel Corporation 82371SB PIIX3 USB [Natoma/Triton II] (rev 01)\n"
        "00:01.3 Bridge: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 03)\n"
        "00:02.0 VGA compatible controller: Device 1234:1111 (rev 02)\n"
        "00:03.0 Ethernet controller: Intel Corporation 82540EM Gigabit Ethernet Controller (rev 03)\n"
        "00:04.0 SCSI storage controller: Red Hat, Inc. Virtio SCSI\n"
        "00:05.0 Unclassified device [00ff]: Red Hat, Inc. Virtio memory balloon\n")


def lsusb(ctx):
    return ok("Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd QEMU USB Tablet\n"
              "Bus 001 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub\n")


_SYSCTL = {
    "kernel.hostname": lambda: persona.hostname(), "kernel.ostype": lambda: "Linux",
    "kernel.osrelease": lambda: persona.KERNEL_RELEASE, "kernel.pid_max": lambda: "4194304",
    "kernel.randomize_va_space": lambda: "2", "kernel.dmesg_restrict": lambda: "1",
    "kernel.panic": lambda: "0", "kernel.ngroups_max": lambda: "65536",
    "net.ipv4.ip_forward": lambda: "0", "net.ipv4.tcp_syncookies": lambda: "1",
    "net.ipv4.conf.all.rp_filter": lambda: "2", "net.core.somaxconn": lambda: "4096",
    "vm.swappiness": lambda: "60", "vm.overcommit_memory": lambda: "0", "vm.max_map_count": lambda: "65530",
    "fs.file-max": lambda: "9223372036854775807", "fs.inotify.max_user_watches": lambda: "124983",
    "fs.suid_dumpable": lambda: "2", "net.ipv6.conf.all.disable_ipv6": lambda: "0",
}


def sysctl(ctx):
    flags, operands = split_args(ctx.args)
    if "a" in flags or "A" in flags or not operands:
        if not operands and "a" not in flags and "A" not in flags:
            return fail("sysctl: no variables specified\nTry `sysctl --help' for more information.\n", "255")
        return ok("".join(f"{k} = {v()}\n" for k, v in sorted(_SYSCTL.items())))
    lines, status = [], "0"
    for item in operands:
        if "=" in item:
            key, value = item.split("=", 1)
            lines.append(f"{key} = {value}")
            continue
        if item in _SYSCTL:
            lines.append(_SYSCTL[item]() if "n" in flags else f"{item} = {_SYSCTL[item]()}")
        else:
            lines.append(f"sysctl: cannot stat /proc/sys/{item.replace('.', '/')}: No such file or directory")
            status = "255"
    return ("\n".join(lines) + "\n", status)


def users(ctx):
    return ok("root\n")


def lastlog(ctx):
    st = ctx.shell_state
    rows = ["Username         Port     From             Latest"]
    for name in ctx.fs.users.all_names():
        if name == "root":
            rows.append(f"{name:<16} {st.tty:<8} {st.login_ip:<16} {st.login_time:%a %b} {st.login_time.day:2d} "
                        f"{st.login_time:%H:%M:%S %z} {st.login_time:%Y}")
        else:
            rows.append(f"{name:<16}                                **Never logged in**")
    return ok("\n".join(rows) + "\n")


def umount(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail("umount: bad usage\nTry 'umount --help' for more information.\n", "1")
    mounted = {m[1] for m in hardware.MOUNTS} | {m[0] for m in hardware.MOUNTS}
    out, status = "", "0"
    for target in operands:
        if target in mounted:
            out += f"umount: {target}: target is busy.\n"
            status = "32"
        else:
            out += f"umount: {target}: not mounted.\n"
            status = "32"
    return (out, status)


def fdisk(ctx):
    flags, operands = split_args(ctx.args)
    if "l" in flags:
        return ok(
            "Disk /dev/sda: 40 GiB, 42949672960 bytes, 83886080 sectors\n"
            "Disk model: QEMU HARDDISK   \n"
            "Units: sectors of 1 * 512 = 512 bytes\n"
            "Sector size (logical/physical): 512 bytes / 512 bytes\n"
            "I/O size (minimum/optimal): 512 bytes / 512 bytes\n"
            "Disklabel type: gpt\n"
            "Disk identifier: 8F3B5E2C-1D7A-4B6C-9E0F-3A4D5C6B7E8F\n\n"
            "Device      Start      End  Sectors  Size Type\n"
            "/dev/sda1  227328 83886046 83658719 39.9G Linux filesystem\n"
            "/dev/sda14   2048    10239     8192    4M BIOS boot\n"
            "/dev/sda15  10240   227327   217088  106M EFI System\n\n"
            "Partition table entries are not in disk order.\n")
    if not operands:
        return fail("fdisk: bad usage\nTry 'fdisk --help' for more information.\n", "1")
    return ok("\nWelcome to fdisk (util-linux 2.37.2).\nChanges will remain in memory only, until you decide to write them.\n"
              "Be careful before using the write command.\n\n\nCommand (m for help): ")


def _uuid(seed: str) -> str:
    h = "".join(f"{persona.jitter(seed + str(i), 1 << 16):04x}" for i in range(8))
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def blkid(ctx):
    return ok(
        f'/dev/sda1: LABEL="cloudimg-rootfs" UUID="{_uuid("root")}" BLOCK_SIZE="4096" TYPE="ext4" PARTUUID="{_uuid("p1")}"\n'
        f'/dev/sda14: PARTUUID="{_uuid("p14")}"\n'
        f'/dev/sda15: LABEL_FATBOOT="UEFI" LABEL="UEFI" UUID="{persona.jitter("efi", 1 << 16):04X}-{persona.jitter("efi2", 1 << 16):04X}" BLOCK_SIZE="512" TYPE="vfat" PARTUUID="{_uuid("p15")}"\n')


def getent(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail("Usage: getent [OPTION...] database [key ...]\n", "1")
    db, keys = operands[0], operands[1:]
    fs = ctx.fs
    if db == "passwd":
        names = fs.users.all_names()
        if not keys:
            return ok("".join(fs.users.passwd_line(n) + "\n" for n in names))
        lines = [fs.users.passwd_line(k) for k in keys if k in names]
        return ("".join(l + "\n" for l in lines), "0" if lines else "2")
    if db == "group":
        names = fs.groups.all_names()
        if not keys:
            return ok("".join(fs.groups.group_line(n) + "\n" for n in names))
        lines = [fs.groups.group_line(k) for k in keys if k in names]
        return ("".join(l + "\n" for l in lines), "0" if lines else "2")
    if db in ("hosts", "ahosts", "ahostsv4"):
        table = {"localhost": "127.0.0.1       localhost", persona.hostname(): f"127.0.1.1       {persona.hostname()}"}
        lines = [table[k] for k in keys if k in table]
        return ("".join(l + "\n" for l in lines), "0" if lines else "2")
    if db == "shadow":
        return ctx.fs.cat("/etc/shadow"), "0"
    return fail(f"Unknown database: {db}\nTry `getent --help' or `getent --usage' for more information.\n", "1")


def ldd(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail("ldd: missing file arguments\nTry `ldd --help' for more information.\n", "1")
    out = []
    for operand in operands:
        path = path_of(ctx, operand)
        if not ctx.fs.exists(path):
            out.append(f"ldd: {operand}: No such file or directory")
            continue
        if not ctx.fs.cat(path).startswith("\x7fELF"):
            out.append("\tnot a dynamic executable")
            continue
        base = 0x7F0000000000 + persona.jitter(path, 1 << 28) * 4096
        libs = [("linux-vdso.so.1", None), ("libselinux.so.1", "/lib/x86_64-linux-gnu/libselinux.so.1"),
                ("libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"), ("libpcre2-8.so.0", "/lib/x86_64-linux-gnu/libpcre2-8.so.0")]
        for i, (name, target) in enumerate(libs):
            addr = f"0x{base + i * 0x200000:016x}"
            out.append(f"\t{name} => {target} ({addr})" if target else f"\t{name} ({addr})")
        out.append(f"\t/lib64/ld-linux-x86-64.so.2 (0x{base + 0x800000:016x})")
    return ok("\n".join(out) + "\n")


def logger(ctx):
    return ok()


def gpg(ctx):
    if "--version" in ctx.args:
        return ok("gpg (GnuPG) 2.2.27\nlibgcrypt 1.9.4\nCopyright (C) 2021 Free Software Foundation, Inc.\n"
                  "License GNU GPL-3.0-or-later <https://gnu.org/licenses/gpl.html>\n"
                  "This is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\n"
                  "Home: /root/.gnupg\nSupported algorithms:\nPubkey: RSA, ELG, DSA, ECDH, ECDSA, EDDSA\n"
                  "Cipher: IDEA, 3DES, CAST5, BLOWFISH, AES, AES192, AES256, TWOFISH,\n        CAMELLIA128, CAMELLIA192, CAMELLIA256\n"
                  "Hash: SHA1, RIPEMD160, SHA256, SHA384, SHA512, SHA224\nCompression: Uncompressed, ZIP, ZLIB, BZIP2\n")
    if any(a in ("--list-keys", "-k", "--list-secret-keys", "-K") for a in ctx.args):
        return ok("gpg: directory '/root/.gnupg' created\ngpg: keybox '/root/.gnupg/pubring.kbx' created\n"
                  "gpg: /root/.gnupg/trustdb.gpg: trustdb created\n")
    return ok()


def lsattr(ctx):
    _flags, operands = split_args(ctx.args)
    targets = operands or ["."]
    out = []
    for operand in targets:
        path = path_of(ctx, operand)
        if not ctx.fs.exists(path):
            out.append(f"lsattr: No such file or directory while trying to stat {operand}")
        elif ctx.fs.is_dir(path) and not operands:
            out += [f"--------------e------- {operand.rstrip('/')}/{n}" for n in ctx.fs.ls(path)]
        else:
            out.append(f"--------------e------- {operand}")
    return ok("\n".join(out) + "\n")


def chattr(ctx):
    _flags, operands = split_args(ctx.args)
    modes = [a for a in ctx.args if a[:1] in "+-=" and len(a) > 1 and not a.startswith("--")]
    files = [o for o in operands if o not in modes]
    if not files:
        return fail("Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...\n", "1")
    for f in files:
        if not ctx.fs.exists(path_of(ctx, f)):
            return fail(f"chattr: No such file or directory while trying to stat {f}\n")
    return ok()


def getfacl(ctx):
    _flags, operands = split_args(ctx.args)
    out = []
    for f in operands:
        p = path_of(ctx, f)
        node = ctx.fs.resolve(p)
        if node is None:
            out.append(f"getfacl: {f}: No such file or directory\n")
            continue
        uname = ctx.fs.users.name_by_uid(node.uid) or str(node.uid)
        gname = ctx.fs.groups.name_by_gid(node.gid) or str(node.gid)
        bits = lambda shift: "".join(c if node.mode >> shift & b else "-" for c, b in zip("rwx", (4, 2, 1)))  # noqa: E731
        out.append(f"# file: {f.lstrip('/')}\n# owner: {uname}\n# group: {gname}\nuser::{bits(6)}\ngroup::{bits(3)}\nother::{bits(0)}\n\n")
    return ok("".join(out))


def xargs_bare(ctx):
    # Standalone xargs reads standard input; piped use is handled in the pipeline.
    return ok()


def loginctl(ctx):
    st = ctx.shell_state
    sub = next((a for a in ctx.args if not a.startswith("-")), "list-sessions")
    if sub in ("list-sessions", "list"):
        return ok("SESSION  UID USER SEAT TTY\n"
                  f"{persona.LIVE_SESSION_NO:>7} {0:>4} root      {st.tty}\n\n1 sessions listed.\n")
    if sub in ("list-users",):
        return ok("UID USER\n  0 root\n\n1 users listed.\n")
    if sub in ("terminate-session", "kill-session"):
        return _end_session() if str(persona.LIVE_SESSION_NO) in ctx.args else ok()
    return ok()


def ufw(ctx):
    sub = next((a for a in ctx.args if not a.startswith("-")), "")
    if sub == "status":
        return ok("Status: inactive\n")
    if sub == "disable":
        return ok("Firewall stopped and disabled on system startup\n")
    if sub == "version":
        return ok("ufw 0.36.1\nCopyright 2008-2021 Canonical Ltd.\n")
    if sub in ("allow", "deny", "reject", "limit", "delete", "default", "reload", "logging", "reset"):
        return ok("Rules updated\n" if sub in ("allow", "deny", "reject", "limit") else "")
    if sub == "enable":
        return ok("Command may disrupt existing ssh connections. Proceed with operation (y|n)? ")
    return fail("ERROR: not enough args\n", "1")


def snap(ctx):
    sub = next((a for a in ctx.args if not a.startswith("-")), "")
    if sub == "list":
        return ok("Name    Version        Rev    Tracking       Publisher   Notes\n"
                  "core20  20240227       2264   latest/stable  canonical**  base\n"
                  "lxd     5.0.3-80aeb4e  27948  5.0/stable/…   canonical**  -\n"
                  "snapd   2.62           21465  latest/stable  canonical**  snapd\n".replace("**", "✓"))
    if sub == "version":
        return ok("snap    2.62\nsnapd   2.62\nseries  16\nubuntu  22.04\nkernel  " + persona.KERNEL_RELEASE + "\n")
    return ok()


def iptables(ctx):
    flags, _operands = split_args(ctx.args)
    if "L" in flags:
        chain = ("target     prot opt source               destination         \n")
        return ok("Chain INPUT (policy ACCEPT)\n" + chain + "\nChain FORWARD (policy ACCEPT)\n" + chain
                  + "\nChain OUTPUT (policy ACCEPT)\n" + chain)
    if "S" in flags:
        return ok("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n")
    return ok()


COMMANDS = {
    "xargs": xargs_bare, "loginctl": loginctl, "ufw": ufw, "snap": snap, "iptables": iptables,
    "ip6tables": iptables, "iptables-save": logger, "kill": kill, "pkill": pkill, "killall": killall, "pgrep": pgrep, "pstree": pstree, "top": top,
    "vmstat": vmstat, "nohup": nohup, "timeout": timeout, "watch": watch, "nice": nice, "renice": renice,
    "sync": sync, "shutdown": power, "reboot": power, "halt": power, "poweroff": power,
    "hostnamectl": hostnamectl, "timedatectl": timedatectl, "lsmod": lsmod, "lspci": lspci, "lsusb": lsusb,
    "sysctl": sysctl, "users": users, "lastlog": lastlog, "umount": umount, "fdisk": fdisk, "blkid": blkid,
    "getent": getent, "ldd": ldd, "logger": logger, "gpg": gpg, "lsattr": lsattr, "chattr": chattr,
    "getfacl": getfacl, "setfacl": logger,
}
