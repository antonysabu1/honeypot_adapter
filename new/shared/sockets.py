"""The host's open sockets, defined once for `ss`, `netstat` and `lsof`.

Listening ports belong to processes that exist in `ps` (same PIDs), and the
attacker's own connection appears with their real address, so the three
tools cannot disagree with each other or with the process list.
"""

from __future__ import annotations

from dataclasses import dataclass

from shared import persona


@dataclass(frozen=True)
class Socket:
    proto: str            # tcp, tcp6, udp
    local: str
    local_port: int
    peer: str
    peer_port: int | None
    state: str            # LISTEN, ESTAB, UNCONN
    owners: tuple[tuple[str, int, int], ...]   # (program, pid, fd)

    @property
    def listening(self) -> bool:
        return self.state in ("LISTEN", "UNCONN")


def _owner(name: str, pid: int, fd: int) -> tuple[str, int, int]:
    return (name, pid, fd)


def sockets(st) -> list[Socket]:
    ip = persona.PRIMARY_IP
    socks = [
        Socket("tcp", "127.0.0.53%lo", 53, "0.0.0.0", None, "LISTEN", (_owner("systemd-resolve", 567, 14),)),
        Socket("tcp", "0.0.0.0", 22, "0.0.0.0", None, "LISTEN", (_owner("sshd", 812, 3),)),
        Socket("tcp6", "[::]", 22, "[::]", None, "LISTEN", (_owner("sshd", 812, 4),)),
        Socket("tcp6", "*", 80, "*", None, "LISTEN",
               (_owner("apache2", 861, 4), _owner("apache2", 860, 4), _owner("apache2", 845, 4))),
        Socket("udp", "127.0.0.53%lo", 53, "0.0.0.0", None, "UNCONN", (_owner("systemd-resolve", 567, 13),)),
        Socket("udp", f"{ip}%eth0", 68, "0.0.0.0", None, "UNCONN", (_owner("systemd-network", 566, 15),)),
    ]
    port = 22
    if st.protocol != "ssh":
        port = 23
        socks.insert(2, Socket("tcp", "0.0.0.0", 23, "0.0.0.0", None, "LISTEN", (_owner("systemd", 1, 40),)))
    socks.append(Socket("tcp", ip, port, st.login_ip, st.login_port, "ESTAB",
                        (_owner("sshd" if port == 22 else "in.telnetd", st.sshd_pid, 4),)))
    return socks


def _state_filter(flags: str, socks: list[Socket]) -> list[Socket]:
    if "a" in flags:
        return socks
    if "l" in flags:
        return [s for s in socks if s.listening]
    return [s for s in socks if not s.listening]


def _proto_filter(flags: str, socks: list[Socket]) -> list[Socket]:
    wanted = set()
    if "t" in flags:
        wanted |= {"tcp", "tcp6"}
    if "u" in flags:
        wanted |= {"udp"}
    return [s for s in socks if s.proto in wanted] if wanted else socks


def _flags(args: list[str]) -> str:
    return "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))


def _service(port: int | None, numeric: bool) -> str:
    names = {22: "ssh", 23: "telnet", 53: "domain", 68: "bootpc", 80: "http"}
    if port is None:
        return "*"
    return str(port) if numeric else names.get(port, str(port))


def ss_text(st, args: list[str]) -> str:
    flags = _flags(args)
    numeric = "n" in flags
    rows = _proto_filter(flags, _state_filter(flags, sockets(st)))
    show_netid = not any(f in flags for f in "tu")
    with_proc = "p" in flags
    header = (["Netid"] if show_netid else []) + ["State", "Recv-Q", "Send-Q", "Local Address:Port", "Peer Address:Port"]
    if with_proc:
        header.append("Process")
    table = [header]
    for s in rows:
        proto = "udp" if s.proto == "udp" else "tcp"
        local = f"{s.local}:{_service(s.local_port, numeric)}"
        peer = f"{s.peer}:{_service(s.peer_port, numeric)}"
        cells = ([proto] if show_netid else []) + [
            s.state, "0", "0" if s.state != "LISTEN" else ("511" if s.local_port == 80 else "4096" if s.local_port == 53 else "128"),
            local, peer]
        if with_proc:
            cells.append("users:(" + ",".join(f'("{n}",pid={p},fd={fd})' for n, p, fd in s.owners) + ")" if s.owners else "")
        table.append(cells)
    left = (2 if show_netid else 1) + 2          # netid/state/recv-q/send-q are left aligned
    widths = [max(len(r[i]) for r in table) for i in range(len(header))]
    lines = []
    for r in table:
        parts = []
        for i, cell in enumerate(r):
            if i == len(r) - 1 and with_proc:
                parts.append(cell)
            elif i < left:
                parts.append(cell.ljust(widths[i]))
            else:
                parts.append(cell.rjust(widths[i]))
        lines.append("  ".join(parts).rstrip() if with_proc else "  ".join(parts))
    return "\n".join(lines) + "\n"


def netstat_text(st, args: list[str]) -> str:
    flags = _flags(args)
    numeric = "n" in flags
    rows = [s for s in _proto_filter(flags, _state_filter(flags, sockets(st))) if s.proto != "udp" or "u" in flags or "t" not in flags]
    if "a" in flags:
        title = "Active Internet connections (servers and established)"
    elif "l" in flags:
        title = "Active Internet connections (only servers)"
    else:
        title = "Active Internet connections (w/o servers)"
    head = "Proto Recv-Q Send-Q Local Address           Foreign Address         State" + (
        "       PID/Program name" if "p" in flags else "")
    lines = [title, head]
    for s in rows:
        local_addr = "::" if s.local == "*" else s.local.split("%")[0]
        local_addr = "::" if local_addr == "[::]" else local_addr
        peer_addr = ":::" if s.peer in ("*", "[::]") else s.peer
        local = f"{local_addr}:{_service(s.local_port, numeric)}"
        peer = f"{peer_addr}:{_service(s.peer_port, numeric) if s.peer_port is not None else '*'}"
        if s.proto == "tcp6":
            local = f":::{_service(s.local_port, numeric)}" if local_addr == "::" else local
            peer = ":::*" if s.peer_port is None else peer
        state = "" if s.proto == "udp" else s.state.replace("ESTAB", "ESTABLISHED")
        prog = ""
        if "p" in flags and s.owners:
            n, p, _fd = s.owners[-1]
            prog = f"{p}/{n}"
        lines.append(f"{s.proto:<5} {0:>6} {0:>6} {local:<23} {peer:<23} {state:<11}" + (f" {prog}" if prog else "")
                     if "p" in flags else f"{s.proto:<5} {0:>6} {0:>6} {local:<23} {peer:<23} {state}".rstrip())
    return "\n".join(lines) + "\n"


def lsof_text(st, args: list[str]) -> str:
    lines = ["COMMAND   PID            USER   FD   TYPE DEVICE SIZE/OFF NODE NAME"]
    for s in sockets(st):
        for name, pid, fd in s.owners[:1]:
            user = {567: "systemd-resolve", 566: "systemd-network", 861: "www-data"}.get(pid, "root")
            kind = "IPv6" if s.proto == "tcp6" else "IPv4"
            proto = "UDP" if s.proto == "udp" else "TCP"
            where = f"{s.local.split('%')[0]}:{_service(s.local_port, False)}"
            if s.state == "ESTAB":
                where += f"->{s.peer}:{s.peer_port} (ESTABLISHED)"
            elif s.state == "LISTEN":
                where += " (LISTEN)"
            device = 19000 + persona.jitter(f"{pid}:{fd}", 9000)
            lines.append(f"{name[:9]:<9} {pid:>3} {user:<15} {fd:>3}u  {kind} {device:>6}      0t0  {proto} {where}")
    return "\n".join(lines) + "\n"
