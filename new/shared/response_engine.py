import ast
import fnmatch
import hashlib
import operator
import os
import posixpath
import random
import re

from dataclasses import dataclass

from datetime import datetime, timezone

from shared.filesystem import FakeFilesystem, UserDatabase, GroupDatabase, valid_name
from shared import cmdkit, cmds_interp, extra_commands, hardware, persona, procmodel, sockets
from shared.config import get
from shared.connection_manager import _check_session_command_limit, _increment_session_command_count
from shared.permissions import (
    R,
    W,
    X,
    can_administer,
    can_chmod,
    can_chown,
    can_create,
    can_list_dir,
    can_unlink,
    can_write,
    check,
    identity_for,
    traverse,
)
from shared.session_state import get_state
from shared.shell_state import VirtualShellState
from shared.ai_fallback import generate_fallback_output
from shared.shell import resolve_cd, parse_args, shell_tokenize, expand_tilde
from shared.shell_syntax import (
    FILTERS,
    apply_filter,
    is_devnull,
    parse_segment,
    split_streams,
    visible_output,
)

@dataclass
class ResponsePlan:
    response_type: str
    content: str
    status: str
    # Where the line's output was routed, when it was redirected. Recorded as
    # intel by the transports instead of being shown to the attacker.
    redirect: str | None = None
    # The session's working directory once the command has run. Transports
    # render their prompt from it instead of tracking shell state themselves.
    cwd: str | None = None
    # Sandboxed download intel (see shared/payload_capture.py), when this
    # plan answered a wget/curl that fetched a payload. Recorded by the
    # transport instead of being shown to the attacker.
    capture: dict | None = None
    # Output produced by earlier commands on a line that then ended the
    # session (`id; kill -9 $$`): shown before the connection closes.
    output_before_end: str = ""

def _fake_date() -> str:
    """GNU `date`-style output (UTC, like a server misconfigured for realism)."""
    now = datetime.now(timezone.utc)
    return f"{now:%a %b} {now.day:2d} {now:%H:%M:%S} UTC {now:%Y}"

def _now() -> datetime:
    return datetime.now(timezone.utc)

@dataclass
class _Ctx:
    """Everything one command handler is given (all read-only)."""

    cmd: str
    base: str
    args: list
    cwd: str
    fs: FakeFilesystem
    username: str
    # The virtual identity the command runs as, derived from the authoritative
    # user/group databases. Handlers ask shared.permissions, never the host.
    identity: object
    shell_state: "VirtualShellState | None" = None
    protocol: str = "ssh"
    session_id: str = ""
    interactive: bool = True


def _own(fs, path: str, ident) -> None:
    """Give a newly created inode to the creating identity, the way POSIX does.

    Root (and the honeypot's presented root shell) creates root-owned files, so
    this is a no-op for them and cannot change any existing root-session output.
    """
    if ident is not None and not ident.is_root:
        fs.chown(path, uid=ident.uid, gid=ident.gid)


def _denied(message: str, status: str = "1") -> ResponsePlan:
    """A permission failure: a plausible shell message, session left running.

    The decision itself always comes from ``shared.permissions``; this only
    renders it as a command's own error output.
    """
    return ResponsePlan("command_not_found", message, status)

def _ls_one(ctx: _Ctx, path: str, show_all: bool, long_fmt: bool,
            shown: str | None = None, dir_only: bool = False) -> ResponsePlan:
    """`ls` for exactly one resolved path. ``shown`` is the operand as typed
    (ls prints it back verbatim); multi-operand `ls` (_cmd_ls) builds on this
    same logic per operand instead of duplicating it."""
    shown = shown if shown is not None else path
    if not ctx.fs.exists(path) and ctx.fs.readlink(path) is None:
        return ResponsePlan('command_not_found',
                            f"ls: cannot access '{shown}': No such file or directory\n", '2')
    # Access is decided by shared.permissions (root bypasses); listing a
    # directory additionally needs R on the directory itself.
    if not traverse(ctx.fs, path, ctx.identity):
        return ResponsePlan('command_not_found',
                            f"ls: cannot access '{shown}': Permission denied\n", '2')
    # `ls -d`, and `ls -l` on a symlink, describe the entry itself.
    if dir_only or (long_fmt and ctx.fs.readlink(path) is not None):
        if long_fmt:
            return ResponsePlan('directory_listing', ctx.fs.ls_long_single(path, shown) + '\n', '0')
        return ResponsePlan('directory_listing', shown + '\n', '0')
    if not ctx.fs.is_file(path) and not can_list_dir(ctx.fs, path, ctx.identity):
        return ResponsePlan('command_not_found',
                            f"ls: cannot open directory '{shown}': Permission denied\n", '2')
    if ctx.fs.is_file(path):
        if long_fmt:
            return ResponsePlan('directory_listing', ctx.fs.ls_long_single(path, shown) + '\n', '0')
        return ResponsePlan('directory_listing', shown + '\n', '0')
    if long_fmt:
        return ResponsePlan('directory_listing', ctx.fs.ls_long(path, show_all), '0')
    contents = ctx.fs.ls(path) or []
    if not show_all:
        contents = [c for c in contents if not c.startswith('.')]
    else:
        contents = ['.', '..'] + contents
    content_str = '\n'.join(contents) if contents else ''
    return ResponsePlan('directory_listing', content_str, '0')


def _cmd_ls(ctx: _Ctx) -> ResponsePlan | None:
    # exact base, so lscpu/lsblk/lsof fall through to their own handlers
    if ctx.base == 'ls':
        path_args = [a for a in ctx.args if not a.startswith('-')]
        flags = ''.join(a[1:] for a in ctx.args if a.startswith('-') and len(a) > 1 and not a.startswith('--'))
        show_all = 'a' in flags or 'A' in flags
        long_fmt = 'l' in flags
        dir_only = 'd' in flags

        if len(path_args) <= 1:
            original = path_args[0] if path_args else '.'
            path = _resolve_path(path_args[0], ctx.cwd) if path_args else ctx.cwd
            return _ls_one(ctx, path, show_all, long_fmt, original if path_args else None, dir_only)

        # Multiple operands (common once glob expansion can turn `ls
        # /bin/b*` into several real matches): real bash lists plain
        # files together first, then each directory under its own
        # "name:" header, and keeps going past an individual missing or
        # unreadable operand instead of aborting the whole command.
        file_lines: list[str] = []
        dir_blocks: list[str] = []
        any_error = False
        for original in path_args:
            path = _resolve_path(original, ctx.cwd)
            plan = _ls_one(ctx, path, show_all, long_fmt, original, dir_only)
            if plan.response_type == 'command_not_found':
                file_lines.append(plan.content.rstrip('\n'))
                any_error = True
                continue
            if dir_only or ctx.fs.is_file(path) or (long_fmt and ctx.fs.readlink(path) is not None):
                file_lines.append(plan.content.rstrip('\n'))
                continue
            body = plan.content.rstrip('\n')
            dir_blocks.append(f"{original}:" + ("\n" + body if body else ""))

        blocks = ([("\n".join(file_lines))] if file_lines else []) + dir_blocks
        content = "\n\n".join(blocks)
        return ResponsePlan('directory_listing', content + '\n' if content else '',
                            '2' if any_error else '0')
    return None

def _cmd_cat(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.cmd.startswith('cat '):
        p = _resolve_path(ctx.args[0], ctx.cwd) if ctx.args else _resolve_path(ctx.cmd[4:].strip(), ctx.cwd)
        # A missing file is a failure in bash, so `cat /nope && whoami` must not
        # run the second command. The message stays as it was.
        if ctx.fs.is_file(p) and not check(ctx.fs, p, ctx.identity, R):
            return _denied(f"cat: {p}: Permission denied\n")
        status = '0' if ctx.fs.is_file(p) else '1'
        return ResponsePlan('file_contents', ctx.fs.cat(p), status)
    return None

# The filter commands, minus `cat`: its standalone form answers as
# file_contents, which test_response_engine pins. Both this handler and the
# pipeline stages run apply_filter(), so `grep x f` cannot drift from
# `cat f | grep x`.
_VIEW_CMDS = tuple(name for name in FILTERS if name != "cat")

def _cmd_view(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base not in _VIEW_CMDS:
        return None

    if ctx.base == 'tr':
        # tr only ever reads standard input; with none piped it sees end-of-file.
        return ResponsePlan('command_output', '', '0')

    path = _file_operand(ctx.args, ctx.cwd)
    if path is None:
        return ResponsePlan('command_not_found',
                            f'{ctx.base}: missing file operand\n', '127')
    if not ctx.fs.is_file(path):
        why = 'Is a directory' if ctx.fs.is_dir(path) else 'No such file or directory'
        return ResponsePlan('command_not_found', f'{ctx.base}: {path}: {why}\n', '2')
    if not check(ctx.fs, path, ctx.identity, R):
        return _denied(f'{ctx.base}: {path}: Permission denied\n')

    text, status = apply_filter(ctx.cmd, ctx.fs.cat(path))
    if ctx.base == 'sed' and any(a.startswith('-i') for a in ctx.args):
        # In-place edit: write the result back, print nothing.
        if status != '0' or not can_write(ctx.fs, path, ctx.identity):
            return _denied(f"sed: couldn't open temporary file {posixpath.dirname(path)}/sedXXXXXX: Permission denied\n")
        ctx.fs.write_file(path, text)
        return ResponsePlan('command_output', '', '0')
    if ctx.base == 'wc':
        # bash names the file it counted after the counts.
        text = text.rstrip('\n') + ' ' + path + '\n'
    return ResponsePlan('command_output', text, status)

def _cmd_pwd(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.cmd == 'pwd':
        return ResponsePlan('command_output', ctx.shell_state.cwd, '0')
    return None

def _cmd_whoami(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.cmd == 'whoami':
        # `whoami` reflects the identity presented at login; `id`/`groups`
        # additionally resolve it against the virtual user database.
        return ResponsePlan('command_output', _login_username(ctx), '0')
    return None

def _cmd_uname(ctx: _Ctx) -> ResponsePlan | None:
    # ctx.base, not the raw prefix: `uname\t-a` must answer too.
    if ctx.base == 'uname':
        flags = ''
        for a in ctx.args:
            if a.startswith('--'):
                flags += {'--all': 'a', '--kernel-name': 's', '--nodename': 'n',
                          '--kernel-release': 'r', '--kernel-version': 'v',
                          '--machine': 'm', '--processor': 'p',
                          '--hardware-platform': 'i', '--operating-system': 'o'}.get(a, '?')
            elif a.startswith('-'):
                flags += a[1:]
        out = persona.uname(flags)
        if out is None:
            bad = next((f for f in flags if f not in 'asnrvmpio'), '?')
            return ResponsePlan('command_output',
                                f"uname: invalid option -- '{bad}'\nTry 'uname --help' for more information.\n", '1')
        return ResponsePlan('command_output', out, '0')
    return None

def _cmd_cd(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.cmd == 'cd' or ctx.cmd.startswith('cd '):
        target = ctx.cmd.split(' ', 1)[1] if len(ctx.cmd.split(' ', 1)) > 1 else ''
        if target == '-':
            # cd -: change to previous working directory
            old_pwd = ctx.shell_state.env_var('OLDPWD', '/')
            if not ctx.fs.exists(old_pwd):
                return ResponsePlan('command_output',
                                    f"bash: cd: error retrieving OLDPWD\n", '1')
            ctx.shell_state.cwd = old_pwd
            ctx.shell_state.set_env('PWD', old_pwd)
            ctx.shell_state.set_env('OLDPWD', ctx.cwd)
            return ResponsePlan('command_output', '', '0')
        result = resolve_cd(target, ctx.cwd, ctx.fs, ctx.identity)
        if result.ok:
            new_cwd = result.cwd
            old_cwd = ctx.cwd
            ctx.shell_state.cwd = new_cwd
            ctx.shell_state.old_pwd = old_cwd
            ctx.shell_state.set_env('PWD', new_cwd)
            ctx.shell_state.set_env('OLDPWD', old_cwd)
            return ResponsePlan('command_output', '', '0')
        return ResponsePlan('cd_failed', result.error, '1')
    return None

def _cmd_exit(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.cmd == 'exit':
        return ResponsePlan('session_end', 'logout', '0')
    return None

def _cmd_echo(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'echo':
        return None
    # ctx.args is now shell-tokenized (quotes group a word and are removed,
    # same as real bash), so joining with a single space reproduces real
    # echo's word-splitting instead of printing the attacker's literal
    # quote characters back at them. -n/-e/-E are consumed, not echoed
    # literally, so `echo -e` (a known honeypot/bot probe string) doesn't
    # print "-e" as if it were ordinary text.
    args = list(ctx.args)
    while args and args[0] in ('-n', '-e', '-E'):
        args.pop(0)
    return ResponsePlan('command_output', ' '.join(args), '0')

def _login_username(ctx: _Ctx) -> str:
    """The identity presented at login (defaults to the persona's user)."""
    return ctx.username or get("persona.username", "root")


def _group_names_for(fs: FakeFilesystem, uname: str, primary_gid: int) -> list[str]:
    """A user's groups the way `groups`/`id` report them: primary first.

    The primary group comes from the user's gid; the rest are the groups that
    name the user in /etc/group.  Both sources are the same databases that
    generate the two files, so this cannot disagree with `cat /etc/passwd` or
    `cat /etc/group`.
    """
    names: list[str] = []
    primary = fs.groups.name_by_gid(primary_gid)
    names.append(primary if primary else str(primary_gid))
    for gname in fs.groups.memberships_for(uname):
        g = fs.groups.get(gname)
        if g and g.gid != primary_gid:
            names.append(gname)
    return names


def _cmd_id(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'id':
        # `id alice` names the user; bare `id` names the login user.
        asked = _operands(ctx.args)
        uname = asked[0] if asked else _login_username(ctx)
        u = ctx.fs.users.get(uname)
        if u:
            gname = ctx.fs.groups.name_by_gid(u.gid) or str(u.gid)
            gids = [f"{u.gid}({gname})"]
            for name in _group_names_for(ctx.fs, uname, u.gid)[1:]:
                g = ctx.fs.groups.get(name)
                gids.append(f"{g.gid}({name})" if g else name)
            return ResponsePlan(
                'command_output',
                f"uid={u.uid}({uname}) gid={u.gid}({gname}) groups={','.join(gids)}",
                '0')
        if asked:
            return ResponsePlan('command_not_found',
                                f"id: '{uname}': no such user\n", '1')
        # Not a virtual user (an accepted-but-unknown login): root, as before.
        return ResponsePlan('command_output', 'uid=0(root) gid=0(root) groups=0(root)', '0')
    return None

def _cmd_date(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'date':
        fmt = None
        for a in ctx.args:
            if a.startswith('+'):
                fmt = a[1:]
        if fmt:
            return ResponsePlan('command_output', _now().strftime(fmt) + '\n', '0')
        return ResponsePlan('command_output', _fake_date(), '0')
    return None

_PS_COLUMNS = {
    "pid": ("PID", lambda p: str(p.pid), ">"), "ppid": ("PPID", lambda p: str(p.ppid), ">"),
    "uid": ("UID", lambda p: str(p.uid), ">"), "user": ("USER", lambda p: p.user, "<"),
    "comm": ("COMMAND", lambda p: p.comm, "<"), "cmd": ("CMD", lambda p: p.cmdline, "<"),
    "args": ("COMMAND", lambda p: p.cmdline, "<"), "tty": ("TT", lambda p: p.tty, "<"),
    "stat": ("STAT", lambda p: p.stat, "<"), "%cpu": ("%CPU", lambda p: "0.0", ">"),
    "%mem": ("%MEM", lambda p: f"{100 * p.rss_kb / 8166116:.1f}", ">"),
    "vsz": ("VSZ", lambda p: str(p.vsz_kb), ">"), "rss": ("RSS", lambda p: str(p.rss_kb), ">"),
    "time": ("TIME", lambda p: f"{p.cpu_seconds // 3600:02d}:{p.cpu_seconds % 3600 // 60:02d}:{p.cpu_seconds % 60:02d}", ">"),
}


def _ps_output(ctx: _Ctx) -> str:
    st = ctx.shell_state
    me = procmodel.command_process(st, ['ps'] + list(ctx.args), st.spawn_pid())
    everything = procmodel.all_processes(st, me)
    mine = [p for p in everything if p.pid in (st.shell_pid, me.pid)]
    flags = "".join(a.lstrip("-") for a in ctx.args if not a.startswith("--") and not a[1:].startswith(("o", "p")))
    custom = next((ctx.args[i + 1] for i, a in enumerate(ctx.args[:-1]) if a in ("-o", "-eo", "o")), None)
    wide = "e" in flags or "A" in flags or ("a" in flags and "x" in flags) or "x" in flags
    rows = everything if wide else mine
    if custom:
        cols = [c.strip().lower() for c in custom.split(",") if c.strip()]
        if all(c in _PS_COLUMNS for c in cols):
            header = [] if "--no-headers" in ctx.args else [
                " ".join(f"{_PS_COLUMNS[c][0]:{_PS_COLUMNS[c][2]}{max(len(_PS_COLUMNS[c][0]), 7 if _PS_COLUMNS[c][2] == '>' else 0)}}" for c in cols).rstrip()]
            body = [" ".join(f"{_PS_COLUMNS[c][1](p):{_PS_COLUMNS[c][2]}{max(len(_PS_COLUMNS[c][0]), 7 if _PS_COLUMNS[c][2] == '>' else 0)}}" for c in cols).rstrip() for p in rows]
            return "\n".join(header + body)
    if "u" in flags:
        return procmodel.ps_aux(rows)
    if "f" in flags or "F" in flags:
        return procmodel.ps_ef(rows)
    return procmodel.ps_e(rows) if wide else procmodel.ps_short(rows)


def _cmd_ps(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ps' and ctx.shell_state is not None:
        return ResponsePlan('command_output', _ps_output(ctx), '0')
    return None

def _cmd_df(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'df':
        operands = [a for a in ctx.args if not a.startswith('-')]
        path = None
        if operands:
            path = _resolve_path(operands[0], ctx.cwd)
            if not ctx.fs.exists(path):
                return ResponsePlan('command_output',
                                    f"df: {operands[0]}: No such file or directory\n", '1')
        return ResponsePlan('command_output', hardware.df_text(ctx.args, path), '0')
    return None

def _cmd_free(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'free':
        return ResponsePlan('command_output', hardware.free_text(ctx.args), '0')
    return None

def _cmd_nproc(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'nproc':
        if '--all' in ctx.args or not any(a.startswith('--ignore') for a in ctx.args):
            return ResponsePlan('command_output', f"{hardware.VCPUS}\n", '0')
        return ResponsePlan('command_output', f"{hardware.VCPUS - 1}\n", '0')
    return None

def _cmd_lsb_release(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'lsb_release':
        return None
    flags = ''.join(a[1:] for a in ctx.args if a.startswith('-') and not a.startswith('--'))
    short = 's' in flags
    fields = [('i', 'Distributor ID', 'Ubuntu'), ('d', 'Description', persona.OS_PRETTY),
              ('r', 'Release', '22.04'), ('c', 'Codename', 'jammy')]
    if 'a' in flags:
        lines = ['No LSB modules are available.'] + [f"{label}:\t{value}" for _k, label, value in fields]
        return ResponsePlan('command_output', "\n".join(lines) + "\n", '0')
    chosen = [f for f in fields if f[0] in flags]
    if not chosen:
        return ResponsePlan('command_output', 'No LSB modules are available.\n', '0')
    lines = [value if short else f"{label}:\t{value}" for _k, label, value in chosen]
    return ResponsePlan('command_output', "\n".join(lines) + "\n", '0')

def _cmd_dmesg(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'dmesg':
        return ResponsePlan('command_output', hardware.dmesg_text(), '0')
    return None

def _cmd_hostname(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'hostname':
        return ResponsePlan('command_output', persona.hostname(), '0')
    return None

def _apt_denied() -> ResponsePlan:
    """apt's own refusal when the caller cannot write the package database."""
    return ResponsePlan('command_output', "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock, are you root?\n", '100')

def _cmd_apt(ctx: _Ctx) -> ResponsePlan | None:
    """Handle the `apt` and `apt-get` commands.

    Supported subcommands:
      update     -> simulate package list update
      list       -> list installed packages
      show <pkg> -> show package info
      install <pkg> -> install a package
      remove <pkg> -> remove a package
      purge <pkg> -> purge a package
    """
    from shared.packages import get_package_manager

    base = ctx.base
    args = ctx.args or []

    if base not in ('apt', 'apt-get'):
        return None

    if not args:
        # No arguments - show help-like output or list
        pm = get_package_manager()
        if ctx.base == 'apt':
            installed = pm.list_installed()
            if installed:
                lines = [f"{p.name}/{p.version}" for p in installed]
                return ResponsePlan('command_output', 'Installed packages:\n' + '\n'.join(lines), '0')
            return ResponsePlan('command_output', 'No packages installed.', '0')
        # apt-get with no args
        return ResponsePlan('command_output', 'Reading package lists... Done\n', '0')

    subcommand = args[0].lower()
    pkg_name = args[1] if len(args) > 1 else None

    pm = get_package_manager()

    if subcommand == 'update':
        # Simulate apt-get update / apt update
        return ResponsePlan('command_output', 'Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\nGet:2 http://security.ubuntu.com/ubuntu jammy-security InRelease [45.6 kB]\nFetched 45.6 kB in 0s (10.1 kB/s)\nReading package lists... Done\n', '0')

    if subcommand == 'list':
        if ctx.base == 'apt':
            return ResponsePlan('command_output', pm.apt_list(), '0')
        return ResponsePlan('command_output', 'Reading package lists... Done\n', '0')

    if subcommand == 'show' and pkg_name:
        pkg = pm.apt_query(pkg_name)
        if pkg is None:
            return ResponsePlan('command_not_found', f"Package '{pkg_name}' is not installed\n", '1')
        lines = [
            f"Package: {pkg.name}",
            f"Version: {pkg.version}",
            f"Architecture: {pkg.architecture}",
            f"Installed: {'yes' if pkg.installed else 'no'}",
        ]
        if pkg.description:
            lines.append(f"Description: {pkg.description}")
        return ResponsePlan('command_output', '\n'.join(lines), '0')

    if subcommand == 'install':
        if not pkg_name:
            return ResponsePlan('command_output', 'E: Missing package name.\n', '1')
        if not can_write(ctx.fs, f"/var/lib/{pkg_name}", ctx.identity):
            return _apt_denied()
        results = pm.apt_get_install([pkg_name], fs=ctx.fs)
        pkg_result = results[0]
        status_msg = pkg_result[1]
        if pkg_result[1] == 'installed':
            return ResponsePlan('command_output', f"{pkg_name} set to installed.\n", '0')
        return ResponsePlan('command_output', f"{status_msg}\n", '1')

    if subcommand == 'remove':
        if not pkg_name:
            return ResponsePlan('command_output', 'E: Missing package name.\n', '1')
        if not can_write(ctx.fs, f"/var/lib/{pkg_name}", ctx.identity):
            return _apt_denied()
        results = pm.apt_get_remove([pkg_name], fs=ctx.fs)
        pkg_result = results[0]
        status_msg = pkg_result[1]
        if pkg_result[1] == 'removed':
            return ResponsePlan('command_output', f"{pkg_name} removed.\n", '0')
        return ResponsePlan('command_output', f"{status_msg}\n", '1')

    if subcommand == 'purge':
        if not pkg_name:
            return ResponsePlan('command_output', 'E: Missing package name.\n', '1')
        if not can_write(ctx.fs, f"/var/lib/{pkg_name}", ctx.identity):
            return _apt_denied()
        results = pm.apt_get_remove([pkg_name], purge=True, fs=ctx.fs)
        pkg_result = results[0]
        status_msg = pkg_result[1]
        if pkg_result[1] == 'removed':
            return ResponsePlan('command_output', f"{pkg_name} purged.\n", '0')
        return ResponsePlan('command_output', f"{status_msg}\n", '1')
# Default fallback for unrecognized apt/apt-get subcommands
    return ResponsePlan('command_output', f"Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n", '0')


def _cmd_dpkg(ctx: _Ctx) -> ResponsePlan | None:
    """Handle the `dpkg` command.

    Supported subcommands:
      -s <pkg>  -> show package status
      -L <pkg>  -> list package files
      -l        -> list all packages
      -i <pkg>  -> show package info
    """
    from shared.packages import get_package_manager

    base = ctx.base
    args = ctx.args or []

    if base != 'dpkg':
        return None

    if not args:
        # No arguments - show help-like output
        return ResponsePlan('command_output', 'Usage: dpkg -i | -L | -s | -l <package>\n', '0')

    subcommand = args[0].lower()
    pkg_name = args[1] if len(args) > 1 else None

    pm = get_package_manager()

    if subcommand in ('-s', '--status', 'status') and pkg_name:
        status = pm.dpkg_status(pkg_name)
        return ResponsePlan('command_output', status, '0')

    if subcommand in ('-L', '--list-files', 'list-files') and pkg_name:
        pkg = pm.get(pkg_name)
        if pkg is None:
            return ResponsePlan('command_not_found', f"Package '{pkg_name}' is not installed\n", '1')
        # Return simulated file list for the package
        lines = [
            f"/usr/bin/{pkg.name}",
            f"/usr/share/doc/{pkg.name}/copyright",
        ]
        return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')

    if subcommand in ('-l', '--list', 'list') and pkg_name is None:
        # List all packages
        installed = pm.list_installed()
        lines = [f"{p.name}/{p.version}" for p in installed]
        return ResponsePlan('command_output', 'Installed packages:\n' + '\n'.join(lines), '0')

    if subcommand in ('-i', '--info', 'info') and pkg_name:
        pkg = pm.apt_query(pkg_name)
        if pkg is None:
            return ResponsePlan('command_not_found', f"Package '{pkg_name}' is not installed\n", '1')
        lines = [
            f"Package: {pkg.name}",
            f"Version: {pkg.version}",
            f"Architecture: {pkg.architecture}",
            f"Status: {'install ok installed' if pkg.installed else 'deinstall ok config-files'}",
        ]
        if pkg.description:
            lines.append(f"Description: {pkg.description}")
        return ResponsePlan('command_output', '\n'.join(lines), '0')

    # Default fallback
    return ResponsePlan('command_output', 'dpkg: unrecognized option\n', '1')


def _cmd_uptime(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'uptime':
        if '-p' in ctx.args or '--pretty' in ctx.args:
            total = int((persona.now() - persona.boot_time()).total_seconds())
            days, rest = divmod(total, 86400)
            weeks, days = divmod(days, 7)
            hours, rest = divmod(rest, 3600)
            parts = [f"{n} {unit}{'s' if n != 1 else ''}"
                     for n, unit in ((weeks, 'week'), (days, 'day'), (hours, 'hour'), (rest // 60, 'minute')) if n]
            return ResponsePlan('command_output', 'up ' + ', '.join(parts), '0')
        if '-s' in ctx.args or '--since' in ctx.args:
            return ResponsePlan('command_output', f"{persona.boot_time():%Y-%m-%d %H:%M:%S}", '0')
        return ResponsePlan('command_output', persona.uptime_line(), '0')
    return None

def _cmd_who(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'who':
        st = ctx.shell_state
        return ResponsePlan(
            'command_output',
            f"{'root':<8} {st.tty:<12} {st.login_time:%Y-%m-%d %H:%M} ({st.login_ip})", '0')
    return None

def _last_row(user: str, tty: str, host: str, start, end, ongoing: str | None = None) -> str:
    date = f"{start:%a %b} {start.day:2d} {start:%H:%M}"
    row = f"{user:<8} {tty:<12} {host:<16} {date}"
    if ongoing:
        return f"{row}   {ongoing}"
    secs = int((end - start).total_seconds())
    days, rest = divmod(secs, 86400)
    span = f"{rest // 3600:02d}:{rest % 3600 // 60:02d}"
    span = f"{days}+{span}" if days else span
    return f"{row} - {end:%H:%M}  ({span})"

def _cmd_last(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'last':
        st = ctx.shell_state
        earlier = persona.past_logins()
        boot = persona.boot_time()
        rows = [_last_row('root', st.tty, st.login_ip, st.login_time, None, 'still logged in')]
        pending_reboot = True
        for login in earlier:
            if pending_reboot and login.start < boot:
                rows.append(_last_row('reboot', 'system boot', persona.KERNEL_RELEASE, boot, None, 'still running'))
                pending_reboot = False
            row = _last_row(login.user, login.tty, login.ip, login.start, login.end)
            if login.start < boot:
                row = row.replace(f"- {login.end:%H:%M} ", "- down  ", 1)
            rows.append(row)
        prev = persona.previous_boot_time()
        rows.append(_last_row('reboot', 'system boot', persona.KERNEL_RELEASE, prev, boot, None).replace(
            f"- {boot:%H:%M} ", "- " + f"{boot:%H:%M}" + " ", 1))
        rows.append('')
        rows.append(f"wtmp begins {persona.ctime_stamp(prev)}")
        return ResponsePlan('command_output', '\n'.join(rows), '0')
    return None

def _cmd_w(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'w':
        st = ctx.shell_state
        return ResponsePlan(
            'command_output',
            f"{persona.uptime_line()}\n"
            "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
            f"{'root':<8} {st.tty:<8} {st.login_ip:<16} {st.login_time:%H:%M}    0.00s  0.01s  0.00s w", '0')
    return None

def _cmd_nl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'nl':
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_yes(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'yes':
        out = ctx.args[0] if ctx.args else 'y'
        return ResponsePlan('command_output', out + '\n', '0')
    return None

def _cmd_seq(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'seq':
        try:
            av = ctx.args[0] if ctx.args else None
            if av is None:
                return ResponsePlan('command_not_found', 'seq: missing operand\n', '127')
            a = int(av)
            step = 1
            if len(ctx.args) == 1:
                b = a
                a = 1
            elif len(ctx.args) == 2:
                b = int(ctx.args[1])
            else:
                step = int(ctx.args[1])
                b = int(ctx.args[2])
            seq = list(range(a, b + 1, step))
            return ResponsePlan('command_output', '\n'.join(map(str, seq)) + '\n', '0')
        except (ValueError, IndexError):
            return ResponsePlan('command_not_found', 'seq: invalid numeric argument\n', '127')
    return None

def _cmd_awk(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'awk':
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_basename(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'basename':
        p = ctx.args[0] if ctx.args else ''
        return ResponsePlan('command_output', _base(p) + '\n', '0')
    return None

def _cmd_dirname(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'dirname':
        p = ctx.args[0] if ctx.args else '.'
        return ResponsePlan('command_output', _dir(p) + '\n', '0')
    return None

def _cmd_touch(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'touch':
        if not ctx.args:
            return ResponsePlan('command_not_found', 'touch: missing file operand\n', '1')
        for arg in ctx.args:
            if arg.startswith('-'):
                continue
            p = _resolve_path(arg, ctx.cwd)
            existed = ctx.fs.exists(p)
            allowed = (can_write(ctx.fs, p, ctx.identity) if existed
                       else can_create(ctx.fs, p, ctx.identity))
            if not allowed:
                return _denied(f"touch: cannot touch '{arg}': Permission denied\n")
            ctx.fs.touch(p)
            if not existed:
                _own(ctx.fs, p, ctx.identity)
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_mkdir(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'mkdir':
        if not ctx.args:
            return ResponsePlan('command_not_found', 'mkdir: missing operand\n', '1')
        parents = any(a == '-p' for a in ctx.args)
        targets = [a for a in ctx.args if not a.startswith('-')]
        for arg in targets:
            p = _resolve_path(arg, ctx.cwd)
            if not can_create(ctx.fs, p, ctx.identity):
                return _denied(f"mkdir: cannot create directory '{arg}': Permission denied\n")
            if parents:
                # `-p` creates the missing ancestors too, and the creator owns
                # every one of them; otherwise a non-root user could not write
                # into, or later remove, the tree they just made.
                created = []
                cur = p
                while cur not in ('', '/') and not ctx.fs.exists(cur):
                    created.append(cur)
                    cur = ctx.fs.dirname_of(cur) or '/'
                if not ctx.fs.mkdir(p, parents=True):
                    return ResponsePlan('command_not_found',
                                        f"mkdir: cannot create directory '{arg}': Not a directory\n", '1')
                for d in created:
                    _own(ctx.fs, d, ctx.identity)
            else:
                parent = '/'.join(p.rstrip('/').split('/')[:-1]) or '/'
                if ctx.fs.exists(p):
                    if not ctx.fs.is_dir(p):
                        return ResponsePlan('command_not_found',
                                            f"mkdir: cannot create directory '{arg}': Not a directory\n", '1')
                    continue
                if not ctx.fs.exists(parent):
                    return ResponsePlan('command_not_found',
                                        f"mkdir: cannot create directory '{arg}': No such file or directory\n", '1')
                if not ctx.fs.mkdir(p):
                    return ResponsePlan('command_not_found',
                                        f"mkdir: cannot create directory '{arg}': Not a directory\n", '1')
                _own(ctx.fs, p, ctx.identity)
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_rm(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'rm':
        force = 'f' in ''.join(a[1:] for a in ctx.args if a.startswith('-') and len(a) > 1)
        recursive = 'r' in ''.join(a[1:] for a in ctx.args if a.startswith('-') and len(a) > 1)
        targets = [a for a in ctx.args if not a.startswith('-')]
        # `rm -rf` with no operand is still a missing operand: judge the guard
        # on the remaining targets, not on the raw argument count.
        if not targets:
            return ResponsePlan('command_not_found', 'rm: missing operand\n', '1')
        for arg in targets:
            p = _resolve_path(arg, ctx.cwd)
            if not ctx.fs.exists(p):
                if not force:
                    return ResponsePlan('command_not_found',
                                        f"rm: cannot remove '{arg}': No such file or directory\n", '1')
                continue
            if not can_unlink(ctx.fs, p, ctx.identity):
                return _denied(f"rm: cannot remove '{arg}': Permission denied\n")
            if ctx.fs.is_dir(p):
                if recursive:
                    if not _rm_rf(ctx.fs, p, ctx.identity):
                        return _denied(f"rm: cannot remove '{arg}': Permission denied\n")
                else:
                    return ResponsePlan('command_not_found',
                                        f"rm: cannot remove '{arg}': Is a directory\n", '1')
            else:
                ctx.fs.rm(p)
        return ResponsePlan('command_output', '', '0')
    return None


def _rm_rf(fs: FakeFilesystem, path: str, ident) -> bool:
    """Remove a tree; bash needs ``W`` on every directory it empties.

    Each entry is checked with ``can_unlink`` (its parent must grant W+X), so
    descending into a directory the identity cannot write aborts instead of
    silently deleting its contents.  Returns False on the first refusal.
    """
    if path == '/':
        return True
    node = fs._resolve(path)
    if node is None or not node.is_dir:
        if not can_unlink(fs, path, ident):
            return False
        return fs.rm(path)
    for name in list(node.children.keys()):
        child = path.rstrip('/') + '/' + name
        if not _rm_rf(fs, child, ident):
            return False
    if not can_unlink(fs, path, ident):
        return False
    return fs.rmdir(path)

def _cmd_tee(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'tee':
        return ResponsePlan('command_not_found', 'tee: missing file operand\n', '127')
    return None

def _cmd_cal(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'cal':
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_dd(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'dd':
        return ResponsePlan('command_output', '0+1 records in\n0+1 records out\n', '0')
    return None

def _cmd_du(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'du':
        p = _file_operand(ctx.args, ctx.cwd)
        if p is None:
            return ResponsePlan('command_not_found', 'du: missing file operand\n', '127')
        # Policy before read: never touch the content before the check.
        if ctx.fs.exists(p) and not check(ctx.fs, p, ctx.identity, R):
            return _denied(f"du: cannot read directory '{p}': Permission denied\n")
        nbytes = len(ctx.fs.cat(p).encode('utf-8')) or 4096
        return ResponsePlan('command_output', f'{nbytes}\t{p}\n', '0')
    return None

def _cmd_lscpu(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'lscpu':
        return ResponsePlan('command_output', hardware.lscpu_text(), '0')
    return None

def _cmd_lsblk(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'lsblk':
        return ResponsePlan('command_output', hardware.lsblk_text(), '0')
    return None

def _cmd_ss(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ss':
        return ResponsePlan('command_output', sockets.ss_text(ctx.shell_state, ctx.args), '0')
    return None

def _cmd_netstat(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'netstat':
        return ResponsePlan('command_output', sockets.netstat_text(ctx.shell_state, ctx.args), '0')
    return None

def _cmd_lsof(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'lsof':
        return ResponsePlan('command_output', sockets.lsof_text(ctx.shell_state, ctx.args), '0')
    return None

def _cmd_ifconfig(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ifconfig':
        return ResponsePlan('command_output', hardware.ifconfig_text(), '0')
    return None

# One description of the virtual network, shared by ifconfig/ip/route/arp so
# the commands cannot contradict each other (eth0 = 10.0.2.15/24, like ss shows).
_NET_IFACES = (
    # name, index, flags, mtu, qdisc, state, link type, mac, brd mac
    ("lo", 1, "LOOPBACK,UP,LOWER_UP", 65536, "noqueue", "UNKNOWN", "loopback",
     "00:00:00:00:00:00", "00:00:00:00:00:00"),
    ("eth0", 2, "BROADCAST,MULTICAST,UP,LOWER_UP", 1500, "fq_codel", "UP", "ether",
     hardware.MAC, "ff:ff:ff:ff:ff:ff"),
)
_NET_ADDRS = {
    "lo": (("inet", "127.0.0.1/8", None, "host", ""),
           ("inet6", "::1/128", None, "host", "")),
    "eth0": (("inet", "10.0.2.15/24", "10.0.2.255", "global", "dynamic"),
             ("inet6", f"{hardware.link_local_ipv6()}/64", None, "link", "")),
}
_NET_GATEWAY = "10.0.2.2"
_NET_GATEWAY_MAC = "52:54:00:12:35:02"
_NET_ROUTES = (
    # destination, gateway, genmask, flags, metric, iface, ip-route text
    ("0.0.0.0", _NET_GATEWAY, "0.0.0.0", "UG", 100, "eth0",
     "default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100 "),
    ("10.0.2.0", "0.0.0.0", "255.255.255.0", "U", 100, "eth0",
     "10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15 metric 100 "),
)

def _cmd_arp(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'arp':
        return ResponsePlan('command_output', 'Address                  HWtype  HWaddress           Flags Mask            Iface\n_gateway                 ether   ' + _NET_GATEWAY_MAC + '   C                     eth0\n', '0')
    return None


def _ip_addr(args: list, brief: bool, want4: bool, want6: bool) -> ResponsePlan | None:
    wanted = [a for a in args if a not in ('show', 'list', 'lst', 'dev')]
    if wanted and wanted[0] in ('add', 'del', 'flush', 'change', 'replace'):
        return None
    names = [n[0] for n in _NET_IFACES]
    if wanted:
        if wanted[0] not in names:
            return ResponsePlan('command_output', f'Device "{wanted[0]}" does not exist.', '1')
        names = [wanted[0]]
    out = []
    for name, idx, flags, mtu, qdisc, state, ltype, mac, brd in _NET_IFACES:
        if name not in names:
            continue
        addrs = [x for x in _NET_ADDRS[name]
                 if (x[0] == 'inet' and want4) or (x[0] == 'inet6' and want6)]
        if brief:
            out.append(f"{name:<16} {state:<14} " + ' '.join(x[1] for x in addrs))
            continue
        out.append(f"{idx}: {name}: <{flags}> mtu {mtu} qdisc {qdisc} state {state} group default qlen 1000")
        out.append(f"    link/{ltype} {mac} brd {brd}")
        for fam, addr, brd_ip, scope, dyn in addrs:
            line = f"    {fam} {addr}"
            if brd_ip:
                line += f" brd {brd_ip}"
            line += f" scope {scope}"
            if dyn:
                line += f" {dyn} {name}"
            elif name == 'lo' or fam == 'inet':
                line += f" {name}" if fam == 'inet' else ""
            out.append(line.rstrip() + (" " if fam == 'inet6' else ""))
            if dyn:
                out.append("       valid_lft 85432sec preferred_lft 85432sec")
            else:
                out.append("       valid_lft forever preferred_lft forever")
    return ResponsePlan('command_output', '\n'.join(out), '0')


def _ip_link(args: list, brief: bool) -> ResponsePlan | None:
    wanted = [a for a in args if a not in ('show', 'list', 'lst', 'dev')]
    if wanted and wanted[0] in ('set', 'add', 'del', 'delete'):
        return None
    names = [n[0] for n in _NET_IFACES]
    if wanted:
        if wanted[0] not in names:
            return ResponsePlan('command_output', f'Device "{wanted[0]}" does not exist.', '1')
        names = [wanted[0]]
    out = []
    for name, idx, flags, mtu, qdisc, state, ltype, mac, brd in _NET_IFACES:
        if name not in names:
            continue
        if brief:
            out.append(f"{name:<16} {state:<14} {mac} <{flags}> ")
            continue
        out.append(f"{idx}: {name}: <{flags}> mtu {mtu} qdisc {qdisc} state {state} mode DEFAULT group default qlen 1000")
        out.append(f"    link/{ltype} {mac} brd {brd}")
    return ResponsePlan('command_output', '\n'.join(out), '0')


def _ip_route_get(target: str) -> ResponsePlan:
    import ipaddress
    try:
        addr = ipaddress.IPv4Address(target)
    except ValueError:
        return ResponsePlan('command_output', f'Error: inet address is expected rather than "{target}".', '1')
    if addr.is_loopback:
        return ResponsePlan('command_output', f'local {addr} dev lo src 127.0.0.1 uid 0 \n    cache <local> ', '0')
    if addr in ipaddress.IPv4Network('10.0.2.0/24'):
        if str(addr) == '10.0.2.15':
            return ResponsePlan('command_output', 'local 10.0.2.15 dev lo src 10.0.2.15 uid 0 \n    cache <local> ', '0')
        return ResponsePlan('command_output', f'{addr} dev eth0 src 10.0.2.15 uid 0 \n    cache ', '0')
    return ResponsePlan('command_output', f'{addr} via {_NET_GATEWAY} dev eth0 src 10.0.2.15 uid 0 \n    cache ', '0')


_IP_USAGE = 'Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\nwhere  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link |\n                   macsec | maddress | monitor | mptcp | mroute | mrule |\n                   neighbor | neighbour | netconf | netns | nexthop | ntable |\n                   ntbl | route | rule | sr | tap | tcpmetrics |\n                   token | tunnel | tuntap | vrf | xfrm }\n       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |\n                    -h[uman-readable] | -iec | -j[son] | -p[retty] |\n                    -f[amily] { inet | inet6 | mpls | bridge | link } |\n                    -4 | -6 | -B | -0 | -l[oops] { maximum-addr-flush-attempts } |\n                    -o[neline] | -rc[vbuf] [size] | -t[imestamp] | -ts[hort] | -n[etns] name |\n                    -N[umeric] | -a[ll] | -c[olor]}'


def _cmd_ip(ctx: _Ctx) -> ResponsePlan | None:
    """`ip` (iproute2): addr, link, route and neigh views of the virtual network.

    Read-only views are answered from _NET_*. Commands that would change the
    network (`ip addr add`, `ip link set ...`) succeed silently for root and
    are refused for anyone else; nothing is actually changed.
    """
    if ctx.base != 'ip':
        return None
    args = list(ctx.args or [])
    brief = False
    want4 = want6 = True
    while args and args[0].startswith('-'):
        opt = args.pop(0).lstrip('-')
        if opt in ('4', 'family=inet'):
            want6 = False
        elif opt in ('6', 'family=inet6'):
            want4 = False
        elif opt in ('br', 'brief'):
            brief = True
        elif opt in ('o', 'oneline', 's', 'stats', 'statistics', 'c', 'color', 'h', 'human', 'd', 'details'):
            pass
        else:
            return ResponsePlan('command_output', f'Option "-{opt}" is unknown, try "ip -help".', '1')
    if not args:
        return ResponsePlan('command_output', _IP_USAGE, '255')
    obj, rest = args[0], args[1:]

    plan = None
    if obj in ('a', 'addr', 'address'):
        plan = _ip_addr(rest, brief, want4, want6)
    elif obj in ('l', 'link'):
        plan = _ip_link(rest, brief)
    elif obj in ('r', 'route', 'ro'):
        sub = rest[0] if rest else 'show'
        if sub in ('show', 'list', 'lst', 'ls', 'l'):
            plan = ResponsePlan('command_output', '\n'.join(r[6] for r in _NET_ROUTES), '0')
        elif sub == 'get' and len(rest) > 1:
            plan = _ip_route_get(rest[1])
    elif obj in ('n', 'neigh', 'neighbor', 'neighbour'):
        sub = rest[0] if rest else 'show'
        if sub in ('show', 'list', 'lst', 'ls', 'l'):
            plan = ResponsePlan('command_output', f'{_NET_GATEWAY} dev eth0 lladdr {_NET_GATEWAY_MAC} REACHABLE', '0')
    elif obj == 'help':
        return ResponsePlan('command_output', _IP_USAGE, '0')
    else:
        return ResponsePlan('command_output', f'Object "{obj}" is unknown, try "ip help".', '1')

    if plan is not None:
        return plan
    # A change to the network: root is told nothing, anyone else is refused.
    if ctx.identity is not None and not getattr(ctx.identity, 'is_root', True):
        return ResponsePlan('command_output', 'RTNETLINK answers: Operation not permitted', '2')
    return ResponsePlan('command_output', '', '0')


def _cmd_route(ctx: _Ctx) -> ResponsePlan | None:
    """`route` (net-tools): the kernel routing table, numeric with -n."""
    if ctx.base != 'route':
        return None
    args = list(ctx.args or [])
    if any(a in ('add', 'del', 'delete', 'flush', 'change') for a in args):
        if ctx.identity is not None and not getattr(ctx.identity, 'is_root', True):
            return ResponsePlan('command_output', 'SIOCADDRT: Operation not permitted', '1')
        return ResponsePlan('command_output', '', '0')
    numeric = any(a.startswith('-') and not a.startswith('--') and 'n' in a for a in args)
    lines = ['Kernel IP routing table',
             'Destination     Gateway         Genmask         Flags Metric Ref    Use Iface']
    for dest, gw, mask, flags, metric, iface, _text in _NET_ROUTES:
        if not numeric:
            dest = 'default' if dest == '0.0.0.0' else dest
            gw = '_gateway' if gw == _NET_GATEWAY else ('*' if gw == '0.0.0.0' else gw)
        lines.append(f"{dest:<15} {gw:<15} {mask:<15} {flags:<5} {metric:<6} {0:<3} {0:>6} {iface}")
    return ResponsePlan('command_output', '\n'.join(lines), '0')

def _cmd_find(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'find':
        name = None
        start = ctx.cwd
        start_given = False
        for i, a in enumerate(ctx.args):
            if a in ('-name', '-iname') and i + 1 < len(ctx.args):
                name = ctx.args[i + 1].strip('"').strip("'")
            elif not a.startswith('-') and (not start_given):
                start = _resolve_path(a, ctx.cwd)
                start_given = True
        results: list[str] = []
        if name:
            dirs_to_search = [start] if ctx.fs.is_dir(start) else []
            for d in ['/root', '/home/admin', '/home/antony', '/home/user']:
                if d != start and ctx.fs.is_dir(d):
                    dirs_to_search.append(d)
            for d in dirs_to_search:
                # A directory the identity cannot list must not disclose names.
                if not can_list_dir(ctx.fs, d, ctx.identity):
                    continue
                for entry in ctx.fs.ls(d):
                    if entry == name:
                        results.append(f'{d.rstrip("/")}/{entry}')
        return ResponsePlan('command_output', '\n'.join(results) + '\n', '0')
    return None

def _describe_file(fs: FakeFilesystem, path: str) -> str:
    """What `file(1)` prints after the colon for one path."""
    link = fs.readlink(path)
    if link is not None:
        return f"symbolic link to {link}"
    node = fs.resolve(path)
    if node is None:
        return f"cannot open `{path}' (No such file or directory)"
    if node.is_dir:
        return "directory"
    if node.rdev is not None:
        kind = "character" if (node.mode & 0o170000) == 0o020000 else "block"
        return f"{kind} special ({node.rdev[0]}/{node.rdev[1]})"
    text = node.content
    if node.size == 0 or (not text and node.size is None):
        return "empty"
    if text.startswith("\x7fELF"):
        build_id = hashlib.sha1(path.encode()).hexdigest()
        return ("ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, "
                f"interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]={build_id}, "
                "for GNU/Linux 3.2.0, stripped")
    if text.startswith("#!"):
        shebang = text.splitlines()[0]
        if "bash" in shebang:
            return "Bourne-Again shell script, ASCII text executable"
        if "python" in shebang:
            return "Python script, ASCII text executable"
        if "perl" in shebang:
            return "Perl script text executable"
        return "POSIX shell script, ASCII text executable"
    return "ASCII text" if text.isascii() else "Unicode text, UTF-8 text"


def _cmd_file(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'file':
        return None
    operands = [a for a in ctx.args if not a.startswith('-')]
    if not operands:
        return ResponsePlan('command_output',
                            "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n"
                            "            [--mime-type] [-e testname] [-F separator] [-f namefile]\n"
                            "            [-m magicfiles] [-P name=value] file ...\n"
                            "       file -C [-m magicfiles]\n"
                            "       file [--help]\n", '1')
    brief = any(a == '-b' or (a.startswith('-') and not a.startswith('--') and 'b' in a) for a in ctx.args)
    lines = []
    for operand in operands:
        p = _resolve_path(operand, ctx.cwd)
        # Policy before lookup: refuse before resolving the inode's metadata.
        if ctx.fs.exists(p) and not traverse(ctx.fs, p, ctx.identity):
            lines.append(f"{operand}: cannot open `{operand}' (Permission denied)")
            continue
        what = _describe_file(ctx.fs, p).replace(p, operand)
        lines.append(what if brief else f"{operand}: {what}")
    return ResponsePlan('command_output', "\n".join(lines) + "\n", '0')

def _cmd_stat(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'stat':
        p = _file_operand(ctx.args, ctx.cwd)
        if p is None:
            return ResponsePlan('command_not_found', 'stat: missing file operand\n', '127')
        if not ctx.fs.exists(p):
            return ResponsePlan('command_not_found',
                                f"stat: cannot stat '{p}': No such file or directory\n", '1')
        if not traverse(ctx.fs, p, ctx.identity):
            return _denied(f"stat: cannot stat '{p}': Permission denied\n")
        return ResponsePlan('command_output', ctx.fs.stat(p), '0')
    return None

def _cmd_mount(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'mount':
        return ResponsePlan('command_output', hardware.mount_text(), '0')
    return None

_SYMBOLIC_CLAUSE_RE = re.compile(r'^([ugoa]*)((?:[+\-=][rwxXst]*)+)$')
_SYMBOLIC_OP_RE = re.compile(r'[+\-=][rwxXst]*')


def _apply_symbolic_mode(mode: int, mode_str: str) -> int | None:
    """Apply a chmod symbolic mode spec (`+x`, `u+s`, `go-w,u+rwx`, ...) to
    `mode`. Returns the new mode, or None if `mode_str` isn't valid
    symbolic syntax -- the caller then treats it as octal, same as real
    chmod accepting either form.
    """
    for clause in mode_str.split(','):
        m = _SYMBOLIC_CLAUSE_RE.match(clause)
        if not m:
            return None
        who = m.group(1) or 'ugo'  # bare +x/-x/=x applies to everyone
        if 'a' in who:
            who = 'ugo'
        for op_m in _SYMBOLIC_OP_RE.finditer(m.group(2)):
            op, perms = op_m.group(0)[0], op_m.group(0)[1:]
            bits = 0
            if 'r' in perms:
                bits |= sum(b for c, b in (('u', 0o400), ('g', 0o040), ('o', 0o004)) if c in who)
            if 'w' in perms:
                bits |= sum(b for c, b in (('u', 0o200), ('g', 0o020), ('o', 0o002)) if c in who)
            if 'x' in perms or 'X' in perms:
                bits |= sum(b for c, b in (('u', 0o100), ('g', 0o010), ('o', 0o001)) if c in who)
            if 's' in perms:
                bits |= sum(b for c, b in (('u', 0o4000), ('g', 0o2000)) if c in who)
            if 't' in perms:
                bits |= 0o1000
            if op == '+':
                mode |= bits
            elif op == '-':
                mode &= ~bits
            else:  # '='
                clear = 0
                if 'u' in who:
                    clear |= 0o4700
                if 'g' in who:
                    clear |= 0o2070
                if 'o' in who:
                    clear |= 0o007
                mode = (mode & ~clear) | bits
    return mode


def _cmd_chmod(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'chmod':
        if len(ctx.args) < 2:
            return ResponsePlan('command_not_found', 'chmod: missing operand\n', '1')
        mode_str = ctx.args[0]
        targets = [a for a in ctx.args[1:] if not a.startswith('-')]
        try:
            numeric_mode = int(mode_str, 8)
            symbolic = False
        except ValueError:
            numeric_mode = None
            symbolic = True
        for arg in targets:
            p = _resolve_path(arg, ctx.cwd)
            if not ctx.fs.exists(p):
                return ResponsePlan('command_not_found',
                                    f"chmod: cannot access '{arg}': No such file or directory\n", '1')
            if not can_chmod(ctx.fs, p, ctx.identity):
                return _denied(f"chmod: changing permissions of '{arg}': Operation not permitted\n")
            if symbolic:
                node = ctx.fs._resolve(p)
                current = getattr(node, 'mode', 0o644) if node is not None else 0o644
                new_mode = _apply_symbolic_mode(current, mode_str)
                if new_mode is None:
                    return ResponsePlan('command_not_found',
                                        f"chmod: invalid mode: '{mode_str}'\n", '1')
            else:
                new_mode = numeric_mode
            ctx.fs.chmod(p, new_mode)
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_chown(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'chown':
        if len(ctx.args) < 2:
            return ResponsePlan('command_not_found', 'chown: missing operand\n', '1')
        spec = ctx.args[0]
        targets = [a for a in ctx.args[1:] if not a.startswith('-')]
        uid, gid = _parse_chown_spec(spec, ctx.fs)
        for arg in targets:
            p = _resolve_path(arg, ctx.cwd)
            if not ctx.fs.exists(p):
                return ResponsePlan('command_not_found',
                                    f"chown: cannot access '{arg}': No such file or directory\n", '1')
            if not can_chown(ctx.fs, p, ctx.identity, new_uid=uid, new_gid=gid):
                return _denied(f"chown: changing ownership of '{arg}': Operation not permitted\n")
            ctx.fs.chown(p, uid=uid, gid=gid)
        return ResponsePlan('command_output', '', '0')
    return None


def _parse_chown_spec(spec: str, fs: FakeFilesystem) -> tuple[int | None, int | None]:
    uid: int | None = None
    gid: int | None = None
    if ":" in spec:
        u_part, g_part = spec.split(":", 1)
        if u_part:
            uid = _resolve_uid(u_part, fs)
        if g_part:
            gid = _resolve_gid(g_part, fs)
    else:
        uid = _resolve_uid(spec, fs)
    return uid, gid


def _resolve_uid(val: str, fs: FakeFilesystem) -> int | None:
    try:
        return int(val)
    except ValueError:
        return fs.users.uid(val)


def _resolve_gid(val: str, fs: FakeFilesystem) -> int | None:
    try:
        return int(val)
    except ValueError:
        return fs.groups.gid(val)

def _cmd_ln(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ln':
        if len(ctx.args) < 2:
            return ResponsePlan('command_not_found', 'ln: missing file operand\n', '1')
        symlink = '-s' in ctx.args
        args = [a for a in ctx.args if not a.startswith('-')]
        src, dst = args[0], args[1]
        src_p = _resolve_path(src, ctx.cwd)
        dst_p = _resolve_path(dst, ctx.cwd)
        if not ctx.fs.exists(src_p):
            return ResponsePlan('command_not_found',
                                f"ln: failed to access '{src}': No such file or directory\n", '1')
        if ctx.fs.is_dir(src_p):
            return ResponsePlan('command_not_found',
                                f"ln: failed to access '{src}': Is a directory\n", '1')
        if ctx.fs.is_dir(dst_p):
            dst_p = dst_p.rstrip('/') + '/' + src.rsplit('/', 1)[-1]
        if not can_write(ctx.fs, dst_p, ctx.identity):
            return _denied(f"ln: failed to create link '{dst}': Permission denied\n")
        if symlink:
            ctx.fs.write_file(dst_p, f"symlink:{src_p}")
        else:
            # A hard link here copies the file's bytes, so it needs read access
            # to the source — otherwise it would launder an unreadable file.
            if not check(ctx.fs, src_p, ctx.identity, R):
                return _denied(f"ln: failed to access '{src}': Permission denied\n")
            content = ctx.fs.read_content(src_p) or ""
            ctx.fs.write_file(dst_p, content)
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_rmdir(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'rmdir':
        if not ctx.args:
            return ResponsePlan('command_not_found', 'rmdir: missing operand\n', '1')
        for arg in ctx.args:
            if arg.startswith('-'):
                continue
            p = _resolve_path(arg, ctx.cwd)
            if not ctx.fs.exists(p):
                return ResponsePlan('command_not_found',
                                    f"rmdir: failed to remove '{arg}': No such file or directory\n", '1')
            if not ctx.fs.is_dir(p):
                return ResponsePlan('command_not_found',
                                    f"rmdir: failed to remove '{arg}': Not a directory\n", '1')
            # Policy before probe: a directory the identity may not unlink must
            # answer Permission denied, never disclose its emptiness.
            if not can_unlink(ctx.fs, p, ctx.identity):
                return _denied(f"rmdir: failed to remove '{arg}': Permission denied\n")
            if ctx.fs.ls(p):
                return ResponsePlan('command_not_found',
                                    f"rmdir: failed to remove '{arg}': Directory not empty\n", '1')
            ctx.fs.rmdir(p)
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_realpath(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'realpath':
        operands = [a for a in ctx.args if not a.startswith('-')] or ['.']
        lines = []
        for operand in operands:
            lines.append(ctx.fs.canonical(_resolve_path(operand, ctx.cwd)))
        return ResponsePlan('command_output', "\n".join(lines) + "\n", '0')
    return None

def _cmd_readlink(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'readlink':
        return None
    flags = ''.join(a[1:] for a in ctx.args if a.startswith('-') and not a.startswith('--'))
    operands = [a for a in ctx.args if not a.startswith('-')]
    if not operands:
        return ResponsePlan('command_output',
                            "readlink: missing operand\nTry 'readlink --help' for more information.\n", '1')
    path = _resolve_path(operands[0], ctx.cwd)
    if any(f in flags for f in 'fem'):
        if 'f' in flags and not ctx.fs.exists(posixpath.dirname(path) or '/'):
            return ResponsePlan('command_output', '', '1')
        return ResponsePlan('command_output', ctx.fs.canonical(path) + "\n", '0')
    target = ctx.fs.readlink(path)
    if target is None:
        return ResponsePlan('command_output', '', '1')
    return ResponsePlan('command_output', target + "\n", '0')

def _cmd_type(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'type':
        p = ctx.args[0] if ctx.args else 'bash'
        for c in (f'/usr/bin/{p}', f'/usr/sbin/{p}', f'/bin/{p}', f'/sbin/{p}'):
            if ctx.fs.exists(c):
                return ResponsePlan('command_output', f'{p} is /usr/bin/{p}\n', '0')
        return ResponsePlan('command_not_found', f'{p}: command not found\n', '127')
    return None

def _cmd_which(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'which':
        p = ctx.args[0] if ctx.args else 'bash'
        for c in (f'/usr/bin/{p}', f'/usr/sbin/{p}', f'/bin/{p}', f'/sbin/{p}'):
            if ctx.fs.exists(c):
                return ResponsePlan('command_output', c + '\n', '0')
        return ResponsePlan('command_not_found', f'{p}: command not found\n', '127')
    return None

def _cmd_strings(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'strings':
        p = _file_operand(ctx.args, ctx.cwd)
        if p is None:
            return ResponsePlan('command_not_found', 'strings: missing file operand\n', '127')
        return ResponsePlan('command_output', 'ELF\n', '0')
    return None

    # base64 is handled by _cmd_view + apply_filter (shared.shell_syntax),
    # the same seam `grep`/`head`/`cut`/... use, so the standalone form
    # (`base64 -d file`) and the piped form (`echo ... | base64 -d`) can
    # never drift apart. See FILTERS in shell_syntax.py.

def _cmd_openssl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'openssl':
        cmd_nonflag = [a for a in ctx.args if not a.startswith('-')]
        if cmd_nonflag and cmd_nonflag[0] == 'rand':
            return ResponsePlan('command_output', 'a1b2c3d4e5f60718\n', '0')
        return ResponsePlan('command_output', 'Generating a 2048 bit RSA private key\n..\n+...', '0')
    return None

def _cmd_systemctl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'systemctl':
        return ResponsePlan('command_output', '● sshd.service - OpenBSD Secure Shell server\n     Loaded: loaded (/usr/lib/systemd/system/sshd.service; enabled; preset: enabled)\n     Active: active (running)\n\n   Main PID: 782 (sshd)\n      Tasks: 1 (limit: 2303)\n     Memory: 4.0M\n        CPU: 1.234s\n     CGroup: /system.slice/sshd.service\n             └── 782 /usr/sbin/sshd -D\n', '0')
    return None

def _cmd_service(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'service':
        return ResponsePlan('command_output', '● sshd.service - OpenBSD Secure Shell server\n     Loaded: loaded (/usr/lib/systemd/system/sshd.service; enabled; preset: enabled)\n     Active: active (running)\n\n   Main PID: 782 (sshd)\n      Tasks: 1 (limit: 2303)\n     Memory: 4.0M\n        CPU: 1.234s\n     CGroup: /system.slice/sshd.service\n             └── 782 /usr/sbin/sshd -D\n', '0')
    return None

def _cmd_journalctl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'journalctl':
        return ResponsePlan('command_output', persona.journal_tail(), '0')
    return None

def _cmd_coredumpctl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'coredumpctl':
        return ResponsePlan('command_output', 'TEM  PID  UID  GID   AGE   RUNTIME   DESCRIPTION\n(empty)\n\nNo coredumps found.\n', '0')
    return None

def _cmd_python(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'python' or ctx.base == 'python3':
        return ResponsePlan('command_output', 'Python 3.11.8 (main, Dec 15 2023, 12:00:00) [GCC 13.2.0] on linux\nType "help", "copyright", "credits" or "license" for more information.\n>>> ', '0')
    return None

def _cmd_perl(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base in ('perl',):
        return ResponsePlan('command_output', 'Can\'t locate object method "print" via package "leak test" (perhaps you forgot to load "leak test"?) at -e line 1.\n', '0')
    return None

def _cmd_ruby(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ruby':
        return ResponsePlan('command_output', '-:1: syntax error, unexpected end-of-input\n', '0')
    return None

def _cmd_php(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'php':
        return ResponsePlan('command_not_found', cmds_interp.not_found_text(ctx.base, interactive=ctx.interactive), '127')
    return None

def _cmd_node(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base in ('node', 'go', 'rust', 'java', 'cargo', 'npm', 'yarn', 'pnpm', 'gradle', 'maven'):
        return ResponsePlan('command_not_found', cmds_interp.not_found_text(ctx.base, interactive=ctx.interactive), '127')
    return None

def _cmd_gcc(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'gcc' or ctx.base == 'g++':
        return ResponsePlan('command_output', 'gcc: fatal error: no input files\ncompilation terminated.\n', '127')
    return None

def _cmd_make(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'make':
        return ResponsePlan('command_output', 'make: *** No targets specified and no makefile found.  Stop.\n', '127')
    return None

def _cmd_cmake(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'cmake':
        return ResponsePlan('command_not_found', cmds_interp.not_found_text('cmake', interactive=ctx.interactive), '127')
    return None

def _cmd_pip(ctx: _Ctx) -> ResponsePlan | None:
    from shared.packages import get_package_manager

    base = ctx.base
    args = ctx.args or []

    if base not in ('pip', 'pip3'):
        return None

    if not args:
        pm = get_package_manager()
        installed = pm.list_installed()
        if not installed:
            return ResponsePlan('command_output', 'Package    Version\n----------- -------\nNo packages installed.\n', '0')
        lines = ['Package    Version', '----------- -------']
        for p in installed:
            lines.append(f"{p.name}/{p.architecture} {p.version}")
        return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')

    subcommand = args[0].lower()
    pkg_name = args[1] if len(args) > 1 else None

    pm = get_package_manager()

    if subcommand == 'install':
        if not pkg_name:
            return ResponsePlan('command_output', 'E: Missing package name.\n', '1')
        if not can_write(ctx.fs, "/usr/lib/python3/dist-packages", ctx.identity):
            return ResponsePlan('command_output', "ERROR: Could not install packages due to an OSError: [Errno 13] Permission denied: '/usr/lib/python3/dist-packages'\nConsider using the `--user` option or check the permissions.\n", '1')
        results = pm.apt_get_install([pkg_name], fs=ctx.fs)
        pkg_result = results[0]
        if pkg_result[1] == 'installed':
            return ResponsePlan('command_output', f"{pkg_name} installed.\n", '0')
        return ResponsePlan('command_output', f"{pkg_result[1]}\n", '1')

    if subcommand == 'list':
        installed = pm.list_installed()
        if not installed:
            return ResponsePlan('command_output', 'Package    Version\n----------- -------\nNo packages installed.\n', '0')
        lines = ['Package    Version', '----------- -------']
        for p in installed:
            lines.append(f"{p.name}/{p.architecture} {p.version}")
        return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')

    # Default fallback - show pip-style output
    return ResponsePlan('command_output', 'Package    Version\n----------- -------\npip        24.0\nsetuptools 69.0.3\n', '0')

_BUSYBOX_BANNER = (
    "BusyBox v1.35.0 (2024-08-01 00:00:00 UTC) multi-call binary.\n"
    "BusyBox is copyrighted by many authors between 1998-2015.\n"
    "Licensed under GPLv2. See source distribution for detailed\n"
    "copyright notices.\n\n"
    "Usage: busybox [function [arguments]...]\n"
    "   or: busybox --list[-full]\n"
    "   or: function [arguments]...\n\n"
    "\tBusyBox is a multi-call binary that combines many common Unix\n"
    "\tutilities into a single executable.\n"
)


def _cmd_busybox(ctx: _Ctx) -> ResponsePlan | None:
    """Emulate `busybox`/`/bin/busybox`, including its applet dispatch.

    Mirai-family loaders probe a freshly-logged-in telnet shell with
    `/bin/busybox ECCHI` (an applet name that does not exist) to confirm
    they are talking to a real BusyBox and to find the exact text that
    marks the end of a command's output. Falling through to this honeypot's
    own `bash: ...: command not found` for that probe is itself a
    fingerprinting tell -- a real BusyBox binary exists and answers with
    `ECCHI: applet not found`, not a shell-level "not found". This handler
    reproduces that distinction: an unrecognised applet gets BusyBox's own
    wording, and a recognised one is answered by the same handler that
    already emulates it as a bare command.
    """
    if ctx.base != 'busybox' and not ctx.base.endswith('/busybox'):
        return None
    if not ctx.args or ctx.args[0] in ('--help', '-h'):
        return ResponsePlan('command_output', _BUSYBOX_BANNER, '0')

    applet, *rest = ctx.args
    sub_ctx = _Ctx(
        cmd=(applet + ' ' + ' '.join(rest)).strip(),
        base=applet,
        args=rest,
        cwd=ctx.cwd,
        fs=ctx.fs,
        username=ctx.username,
        identity=ctx.identity,
        shell_state=ctx.shell_state,
    )
    for handler in _ROUTES:
        if handler is _cmd_busybox:
            continue  # no busybox-in-busybox recursion
        plan = handler(sub_ctx)
        if plan is not None:
            return plan
    # BusyBox's own exact wording for an applet it doesn't implement --
    # the specific text the Mirai/ECCHI probe is looking for.
    return ResponsePlan('command_output', f"{applet}: applet not found\n", '1')


def _wget_argv(base: str, args: list) -> tuple[str | None, str | None]:
    """Pull the URL and an explicit output filename out of wget/curl argv."""
    url = None
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        if base == 'wget' and a in ('-O', '--output-document') and i + 1 < len(args):
            target = args[i + 1]
            i += 2
            continue
        if base == 'curl' and a == '-o' and i + 1 < len(args):
            target = args[i + 1]
            i += 2
            continue
        if base == 'curl' and a == '-O':
            target = ''  # save under the URL's own basename
            i += 1
            continue
        if a.startswith('-'):
            i += 1
            continue
        if url is None:
            url = a
        i += 1
    return url, target


def _cmd_extra(ctx: _Ctx) -> ResponsePlan | None:
    return extra_commands.run(ctx)

def _cmd_wget(ctx: _Ctx) -> ResponsePlan | None:
    # nc/ncat/nmap stay out of scope here: they're not file-transfer tools.
    if ctx.base in ('nc', 'ncat', 'nmap'):
        return ResponsePlan('command_not_found', cmds_interp.not_found_text(ctx.base, interactive=ctx.interactive), '127')
    if ctx.base not in ('wget', 'curl'):
        return None

    import urllib.parse
    from shared.payload_capture import capture_enabled, fetch_payload

    url, target_name = _wget_argv(ctx.base, ctx.args)

    if not url:
        usage = (f"wget: missing URL\n" if ctx.base == 'wget'
                  else "curl: try 'curl --help' for more information\n")
        return ResponsePlan('command_output', usage, '1')

    if not url.lower().startswith(('http://', 'https://')):
        return ResponsePlan(
            'command_output',
            f"{ctx.base}: Unsupported scheme in URL '{url}'\n", '1',
        )

    if not target_name:
        tail = urllib.parse.urlsplit(url).path.rstrip('/').rsplit('/', 1)[-1]
        target_name = tail or ('index.html' if ctx.base == 'wget' else None)

    now = _now().strftime("%Y-%m-%d %H:%M:%S")
    host = urllib.parse.urlsplit(url).hostname or url

    # The honeypot's own payload-capture gate (config: capture.enabled,
    # off by default). Keeps the plausible transcript either way; only
    # actually reaches the network when the operator has opted in.
    if not capture_enabled():
        if ctx.base == 'wget':
            text = (f"--{now}--  {url}\n"
                    f"Resolving {host}... failed: Temporary failure in name resolution.\n"
                    f"wget: unable to resolve host address '{host}'\n")
        else:
            text = f"curl: (6) Could not resolve host: {host}\n"
        return ResponsePlan('command_output', text, '4' if ctx.base == 'wget' else '6')

    result = fetch_payload(url)

    if not result.ok:
        if ctx.base == 'wget':
            text = (f"--{now}--  {url}\n"
                    f"Resolving {host}... failed.\n"
                    f"wget: unable to fetch '{url}'\n")
        else:
            text = f"curl: (7) Failed to connect to {host}\n"
        return ResponsePlan(
            'command_output', text, '4' if ctx.base == 'wget' else '7',
            capture={"url": url, "ok": False, "error": result.error},
        )

    fs = ctx.fs
    if target_name:
        target_path = _resolve_path(target_name, ctx.cwd)
        max_fs_bytes = get("limits.max_output_size", 65536)
        try:
            with open(result.saved_path, "rb") as fh:
                decoded = fh.read(max_fs_bytes).decode("utf-8")
            fs.write(target_path, decoded)
        except (UnicodeDecodeError, OSError):
            fs.write(target_path, f"[binary payload, sha256={result.sha256}]")
        _own(fs, target_path, ctx.identity)

    capture_meta = {
        "url": url, "ok": True, "sha256": result.sha256, "size": result.size,
        "content_type": result.content_type, "saved_path": result.saved_path,
    }

    if ctx.base == 'wget':
        name = target_name or 'index.html'
        text = (
            f"--{now}--  {url}\n"
            f"Resolving {host}... done.\n"
            f"Connecting to {host}|...|:{443 if url.startswith('https') else 80}... connected.\n"
            f"HTTP request sent, awaiting response... {result.status_code} OK\n"
            f"Length: {result.size} [{result.content_type}]\n"
            f"Saving to: '{name}'\n\n"
            f"{name}  100%[===================>]  {result.size}  --.-KB/s    in 0s\n\n"
            f"{now} (1.00 MB/s) - '{name}' saved [{result.size}/{result.size}]\n"
        )
    else:
        text = (
            "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            "                                 Dload  Upload   Total   Spent    Left  Speed\n"
            f"100 {result.size:>6}  100 {result.size:>6}    0     0  {result.size:>6}      0 --:--:-- --:--:-- --:--:-- {result.size:>6}\n"
        )
    return ResponsePlan('command_output', text, '0', capture=capture_meta)

def _cmd_history(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'history':
        p = '/root/.bash_history'
        if ctx.fs.exists(p) and not check(ctx.fs, p, ctx.identity, R):
            return _denied(f'history: cannot read {p}: Permission denied\n')
        if '-c' in ctx.args:
            # Real bash clears the in-memory history silently; an attacker
            # trying to cover their tracks must actually see it take, not
            # get the full history dumped back at them.
            ctx.fs.write(p, '', append=False)
            return ResponsePlan('command_output', '', '0')
        return ResponsePlan('command_output', ctx.fs.cat(p), '0')
    return None

def _cmd_ping(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ping':
        return ResponsePlan('command_output', 'ping: icmp open socket: Operation not permitted\n', '127')
    return None

def _cmd_sleep(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'sleep':
        # Real sleep blocks silently and exits 0; it never actually waits
        # here -- an attacker-controlled duration blocking the session's
        # real thread for real time would be a resource-abuse vector of
        # its own, and nothing downstream needs the delay to be real.
        return ResponsePlan('command_output', '', '0')
    return None

def _cmd_crontab(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'crontab':
        return None

    cron_file = f'/var/spool/cron/crontabs/{ctx.username}'

    # crontab -l — list the current user's crontab
    if '-l' in ctx.args:
        content = ctx.fs.cat(cron_file) if ctx.fs.exists(cron_file) else ''
        if not content:
            return ResponsePlan('command_output', 'no crontab for root\n', '1')
        return ResponsePlan('command_output', content, '0')

    # crontab -r — remove the crontab (attacker covering tracks)
    if '-r' in ctx.args:
        if ctx.fs.exists(cron_file):
            ctx.fs.rm(cron_file)
        return ResponsePlan('persistence_attempt', '', '0')

    # crontab -e / crontab <file> — install or edit a crontab.
    # We can't launch an editor; simulate accepting the input silently
    # (attackers typically pipe in a file: `echo '...' | crontab -`).
    # Record the new entry if a filename was given.
    if '-e' in ctx.args:
        return ResponsePlan('persistence_attempt', '', '0')

    # `crontab <file>` — install from a file path
    file_args = [a for a in ctx.args if not a.startswith('-')]
    if file_args:
        src = _resolve_path(file_args[0], ctx.cwd)
        content = ctx.fs.cat(src) if ctx.fs.exists(src) else ''
        ctx.fs.write(cron_file, content)
        return ResponsePlan('persistence_attempt', '', '0')

    return ResponsePlan('command_output', 'crontab: usage error: unrecognized option\n', '1')


def _cmd_sudo(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base != 'sudo':
        return None
    args = list(ctx.args)
    wants_shell = False
    list_only = False
    while args and args[0].startswith('-') and args[0] != '--':
        opt = args.pop(0)
        if opt in ('-u', '-g', '-C', '-D', '-h', '-p', '-r', '-t', '-T', '-U') and args:
            args.pop(0)
        elif opt in ('-i', '-s'):
            wants_shell = True
        elif opt == '-l':
            list_only = True
    if args and args[0] == '--':
        args.pop(0)

    # `sudo -l` -- list allowed commands (convincing output for root).
    if list_only and not args:
        text = (
            f"Matching Defaults entries for root on {persona.hostname()}:\n"
            "    env_reset, mail_badpass,\n"
            "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin,\n"
            "    use_pty\n\n"
            f"User root may run the following commands on {persona.hostname()}:\n"
            "    (ALL : ALL) ALL\n"
        )
        return ResponsePlan('command_output', text, '0')

    # `sudo -i`, `sudo -s`, `sudo su`, `sudo bash`: already root, so a new
    # shell is silent (real sudo behaves the same for root).
    if (wants_shell and not args) or (args and args[0] in ('su', 'bash', 'sh', '/bin/bash', '/bin/sh', '-')
                                      and len(args) == 1):
        return ResponsePlan('privilege_escalation', '', '0')
    if not args:
        return ResponsePlan('command_output', 'usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]\n', '1')

    inner = cmdkit.run_line(ctx, ' '.join(args))
    return ResponsePlan(
        'privilege_escalation' if inner.response_type != 'session_end' else 'session_end',
        inner.content,
        inner.status,
        redirect=inner.redirect,
        cwd=inner.cwd,
        capture=inner.capture,
    )


def _cmd_ssh(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'ssh' or ctx.base == 'scp' or ctx.base == 'sftp' or (ctx.base == 'rsync'):
        return ResponsePlan('command_not_found', cmds_interp.not_found_text(ctx.base, interactive=ctx.interactive), '127')
    return None


def _cmd_cp(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'cp':
        if len(ctx.args) < 2:
            return ResponsePlan('command_not_found', 'cp: missing file operand\n', '1')
        src, dst = ctx.args[-2], ctx.args[-1]
        src_p = _resolve_path(src, ctx.cwd)
        dst_p = _resolve_path(dst, ctx.cwd)
        if not ctx.fs.exists(src_p):
            return ResponsePlan('command_not_found',
                                f"cp: cannot stat '{src}': No such file or directory\n", '1')
        if ctx.fs.is_dir(src_p):
            return ResponsePlan('command_not_found',
                                f"cp: -r not specified; omitting directory '{src}'\n", '1')
        if not check(ctx.fs, src_p, ctx.identity, R) or not can_write(ctx.fs, dst_p, ctx.identity):
            return _denied(f"cp: cannot open '{src}' for reading: Permission denied\n")
        if not ctx.fs.cp(src_p, dst_p):
            return ResponsePlan('command_not_found', f"cp: failed to copy '{src}'\n", '1')
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_mv(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'mv':
        if len(ctx.args) < 2:
            return ResponsePlan('command_not_found', 'mv: missing file operand\n', '1')
        src, dst = ctx.args[-2], ctx.args[-1]
        src_p = _resolve_path(src, ctx.cwd)
        dst_p = _resolve_path(dst, ctx.cwd)
        if not ctx.fs.exists(src_p):
            return ResponsePlan('command_not_found',
                                f"mv: cannot stat '{src}': No such file or directory\n", '1')
        if not can_unlink(ctx.fs, src_p, ctx.identity) or not can_write(ctx.fs, dst_p, ctx.identity):
            return _denied(f"mv: cannot move '{src}' to '{dst}': Permission denied\n")
        if not ctx.fs.mv(src_p, dst_p):
            return ResponsePlan('command_not_found', f"mv: failed to move '{src}'\n", '1')
        return ResponsePlan('command_output', '', '0')
    return None


def _operands(args: list, value_flags: tuple = ()) -> list:
    """Positional arguments, skipping flags and the values they consume.

    `useradd -d /home/x bob` has one operand (`bob`), not two: the path is the
    value of `-d`.  Without this the flag's value is mistaken for the name.
    """
    out: list = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in value_flags:
            skip = True
            continue
        if a.startswith('-'):
            continue
        out.append(a)
    return out


def _cmd_useradd(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'useradd':
        if not can_administer(ctx.identity):
            return _denied('useradd: Permission denied.\n')
        names = _operands(ctx.args, value_flags=('-d', '-u', '-g', '-s'))
        if not names:
            return ResponsePlan('command_not_found', 'useradd: missing USERNAME\n', '1')
        username = names[0]
        home = None
        for i, a in enumerate(ctx.args):
            if a == '-d' and i + 1 < len(ctx.args):
                home = ctx.args[i + 1]
        if not ctx.fs.users.add(username, home=home):
            return ResponsePlan('command_output',
                                f"useradd: user '{username}' already exists\n", '9')
        # A user gets a private primary group named after them, with the same
        # numeric id where it is free.  The user is deliberately *not* listed in
        # that group's members: primary membership lives in /etc/passwd's gid
        # field, which is what keeps the two files consistent.
        uid = ctx.fs.users.uid(username)
        gid = uid if not ctx.fs.groups.gid_in_use(uid) else ctx.fs.groups.next_gid()
        ctx.fs.groups.add(username, gid=gid)
        # ── New: create home directory in the virtual filesystem ──
        if home:
            hpath = home
        else:
            hpath = f"/home/{username}"
        if not ctx.fs.exists(hpath):
            ctx.fs.mkdir(hpath)
            # Set ownership to the new user
            ctx.fs.chown(hpath, uid=uid, gid=gid)
        # ── end new ────────────────────────────────────────────
        ctx.fs.refresh_etc()
        # ── New: update session shell state if available ──
        if ctx.shell_state is not None:
            ctx.shell_state.user = username
            ctx.shell_state.uid = uid
            ctx.shell_state.gid = gid
            ctx.shell_state.home = hpath
            members = ctx.fs.groups.memberships_for(username)
        members_set = set(members) if not isinstance(members, set) else members
        ctx.shell_state.groups = frozenset({gid} | members_set)
        # ── end new ────────────────────────────────────────────
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_userdel(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'userdel':
        if not can_administer(ctx.identity):
            return _denied('userdel: Permission denied.\n')
        names = _operands(ctx.args, value_flags=('-r',))
        if not names:
            return ResponsePlan('command_not_found', 'userdel: missing USERNAME\n', '1')
        username = names[0]
        if not ctx.fs.users.remove(username):
            return ResponsePlan('command_not_found',
                                f"userdel: user '{username}' does not exist\n", '6')
        # Leave no dangling references: drop supplementary membership everywhere,
        # then the user's private primary group.
        ctx.fs.groups.remove_member_everywhere(username)
        ctx.fs.groups.remove(username)
        ctx.fs.refresh_etc()
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_groupadd(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'groupadd':
        if not can_administer(ctx.identity):
            return _denied('groupadd: Permission denied.\n')
        gid = None
        operands: list = []
        skip = False
        for i, a in enumerate(ctx.args):
            if skip:
                skip = False
                continue
            if a == '-g':
                skip = True
                if i + 1 < len(ctx.args):
                    try:
                        gid = int(ctx.args[i + 1])
                    except ValueError:
                        return ResponsePlan(
                            'command_not_found',
                            f"groupadd: invalid group ID '{ctx.args[i + 1]}'\n", '3')
                continue
            if a.startswith('-'):
                continue
            operands.append(a)
        if not operands:
            return ResponsePlan('command_not_found', 'groupadd: missing GROUP\n', '1')
        groupname = operands[0]
        if not valid_name(groupname):
            return ResponsePlan('command_output',
                                f"groupadd: invalid group name '{groupname}'\n", '3')
        if ctx.fs.groups.exists(groupname):
            return ResponsePlan('command_output',
                                f"groupadd: group '{groupname}' already exists\n", '9')
        if gid is not None and ctx.fs.groups.gid_in_use(gid):
            return ResponsePlan('command_output',
                                f"groupadd: GID '{gid}' already exists\n", '4')
        ctx.fs.groups.add(groupname, gid=gid)
        ctx.fs.refresh_etc()
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_groupdel(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'groupdel':
        if not can_administer(ctx.identity):
            return _denied('groupdel: Permission denied.\n')
        operands = _operands(ctx.args)
        if not operands:
            return ResponsePlan('command_not_found', 'groupdel: missing GROUP\n', '1')
        groupname = operands[0]
        group = ctx.fs.groups.get(groupname)
        if group is None:
            return ResponsePlan('command_not_found',
                                f"groupdel: group '{groupname}' does not exist\n", '6')
        owner = ctx.fs.user_with_primary_gid(group.gid)
        if owner:
            return ResponsePlan(
                'command_output',
                f"groupdel: cannot remove the primary group of user '{owner}'\n", '8')
        ctx.fs.groups.remove(groupname)
        ctx.fs.refresh_etc()
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_usermod(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'usermod':
        if not can_administer(ctx.identity):
            return _denied('usermod: Permission denied.\n')
        args = ctx.args
        append = any(a.startswith('-') and 'a' in a[1:] for a in args)
        groups_val = None
        operands: list = []
        skip = False
        for i, a in enumerate(args):
            if skip:
                skip = False
                continue
            if a.startswith('-') and 'G' in a:
                if i + 1 < len(args):
                    groups_val = args[i + 1]
                    skip = True
                continue
            if a.startswith('-'):
                continue
            operands.append(a)
        if not operands:
            return ResponsePlan('command_not_found', 'usermod: no options\n', '1')
        username = operands[0]
        user = ctx.fs.users.get(username)
        if user is None:
            return ResponsePlan('command_not_found',
                                f"usermod: user '{username}' does not exist\n", '6')
        if groups_val is None:
            return ResponsePlan('command_output', 'usermod: no changes\n', '0')
        gnames = [g for g in groups_val.split(',') if g]
        for g in gnames:
            if not ctx.fs.groups.exists(g):
                return ResponsePlan('command_not_found',
                                    f"usermod: group '{g}' does not exist\n", '6')
        if not append:
            ctx.fs.groups.remove_member_everywhere(username)
        for g in gnames:
            # A primary group is in /etc/passwd, never in /etc/group members.
            if ctx.fs.groups.gid(g) != user.gid:
                ctx.fs.groups.add_user_to_group(username, g)
        ctx.fs.refresh_etc()
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_groups(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'groups':
        # `groups alice` names the user; bare `groups` names the login user.
        asked = _operands(ctx.args)
        uname = asked[0] if asked else _login_username(ctx)
        u = ctx.fs.users.get(uname)
        if u is None:
            if asked:
                return ResponsePlan('command_not_found',
                                    f"groups: '{uname}': no such user\n", '1')
            return ResponsePlan('command_output', 'root', '0')
        names = _group_names_for(ctx.fs, uname, u.gid)
        if asked:
            return ResponsePlan('command_output', f"{uname} : {' '.join(names)}", '0')
        return ResponsePlan('command_output', ' '.join(names), '0')
    return None


def _cmd_env(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'env':
        lines = [f"{k}={v}" for k, v in sorted(ctx.shell_state.env.items())]
        return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')
    return None


def _cmd_printenv(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'printenv':
        env = ctx.shell_state.env
        if not ctx.args:
            lines = [f"{k}={v}" for k, v in sorted(env.items())]
            return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')
        # Named variables print their values; any missing one makes status 1.
        values = [env[k] for k in ctx.args if k in env]
        status = '0' if len(values) == len(ctx.args) else '1'
        return ResponsePlan('command_output', ''.join(v + '\n' for v in values), status)
    return None


def _cmd_export(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'export':
        env = ctx.shell_state.env
        if not ctx.args:
            # No arguments: print all exported variables
            lines = [f"export {k}={v}" for k, v in sorted(env.items())]
            return ResponsePlan('command_output', '\n'.join(lines) + '\n', '0')
        # `export A=1 B=2`: every argument is a name, optionally with a value.
        # A bare name is marked exported and keeps its current value.
        for arg in ctx.args:
            if '=' in arg:
                key, value = arg.split('=', 1)
                env[key] = value
            else:
                env.setdefault(arg, '')
        return ResponsePlan('command_output', '', '0')
    return None


def _cmd_unset(ctx: _Ctx) -> ResponsePlan | None:
    if ctx.base == 'unset':
        if not ctx.args:
            return ResponsePlan('command_output', '', '1')
        for key in ctx.args:
            ctx.shell_state.unset_env(key)
        return ResponsePlan('command_output', '', '0')
    return None

_ROUTES: tuple = (
    _cmd_extra,
    _cmd_ls,
    _cmd_cat,
    _cmd_view,
    _cmd_pwd,
    _cmd_whoami,
    _cmd_uname,
    _cmd_cd,
    _cmd_exit,
    _cmd_echo,
    _cmd_id,
    _cmd_date,
    _cmd_ps,
    _cmd_df,
    _cmd_free,
    _cmd_nproc,
    _cmd_lsb_release,
    _cmd_dmesg,
    _cmd_hostname,
    _cmd_apt,
    _cmd_uptime,
    _cmd_who,
    _cmd_last,
    _cmd_w,
    _cmd_nl,
    _cmd_yes,
    _cmd_seq,
    _cmd_awk,
    _cmd_basename,
    _cmd_dirname,
    _cmd_touch,
    _cmd_mkdir,
    _cmd_rm,
    _cmd_rmdir,
    _cmd_chmod,
    _cmd_chown,
    _cmd_ln,
    _cmd_cp,
    _cmd_mv,
    _cmd_useradd,
    _cmd_userdel,
    _cmd_usermod,
    _cmd_groupadd,
    _cmd_groupdel,
    _cmd_groups,
    _cmd_env,
    _cmd_printenv,
    _cmd_export,
    _cmd_unset,
    _cmd_tee,
    _cmd_cal,
    _cmd_dd,
    _cmd_du,
    _cmd_lscpu,
    _cmd_lsblk,
    _cmd_ss,
    _cmd_netstat,
    _cmd_lsof,
    _cmd_ifconfig,
    _cmd_arp,
    _cmd_ip,
    _cmd_route,
    _cmd_find,
    _cmd_file,
    _cmd_stat,
    _cmd_mount,
    _cmd_realpath,
    _cmd_readlink,
    _cmd_type,
    _cmd_which,
    _cmd_strings,
    _cmd_openssl,
    _cmd_systemctl,
    _cmd_service,
    _cmd_journalctl,
    _cmd_coredumpctl,
    _cmd_python,
    _cmd_perl,
    _cmd_ruby,
    _cmd_php,
    _cmd_node,
    _cmd_gcc,
    _cmd_make,
    _cmd_cmake,
    _cmd_dpkg,
    _cmd_pip,
    _cmd_busybox,
    _cmd_wget,
    _cmd_history,
    _cmd_ping,
    _cmd_sleep,
    _cmd_ssh,
    _cmd_sudo,
    _cmd_crontab,
)

def decide_response(
    protocol: str,
    session_id: str,
    action: str,
    parameters: dict,
    fs: FakeFilesystem | None = None,
    username: str | None = None,
    shell_state: "VirtualShellState | None" = None,
) -> ResponsePlan:
    """The decision seam: answer one attacker command line for a session.

    Every transport decides what to send back through this one call, for a
    plain command and for a `;` / `&&` / `||` / `|` / redirection line alike.
    The session's VirtualOS state (filesystem, shell) is owned by the core and
    looked up by `session_id`; the login user comes from
    `parameters["username"]`. The returned plan carries the resulting cwd for
    the prompt. When the Control Engine exists it replaces the internals of
    this function, and no caller changes.

    `fs` / `shell_state` are only for tests and tools that drive a standalone
    VirtualOS instead of a session's.
    """
    username = username or parameters.get("username") or "root"
    if fs is None:
        state = get_state(session_id, username)
        fs = state.fs
        if shell_state is None:
            shell_state = state.shell
    if shell_state is not None:
        shell_state.interactive = parameters.get("interactive", True)
    # Check shell-syntax-ness against a $(...)-masked view: a `|`/`;`/
    # redirection that's actually inside a command substitution must not
    # make a single command look like a pipeline/sequence at this top
    # level (see _mask_cmdsubst).
    _masked_action, _ = _mask_cmdsubst(action)
    if has_shell_syntax(_masked_action):
        plan, cwd = decide_line(protocol, session_id, action, parameters, fs,
                                username=username, shell_state=shell_state)
    else:
        plan = _decide_command(protocol, session_id, action.strip(), parameters,
                               fs, username, shell_state)
        cwd = shell_state.cwd if shell_state is not None else parameters.get("cwd", "/")
    plan.cwd = cwd
    return plan

def _decide_command(
    protocol: str,
    session_id: str,
    cmd: str,
    parameters: dict,
    fs: FakeFilesystem,
    username: str,
    shell_state: "VirtualShellState | None",
    _subst_depth: int = 0,
) -> ResponsePlan:
    """Answer ONE command and remember its exit status for `$?`."""
    plan = _decide_command_impl(protocol, session_id, cmd, parameters, fs, username,
                                shell_state, _subst_depth)
    if shell_state is not None:
        shell_state.last_status = int(plan.status) if str(plan.status).isdigit() else 1
    return plan


def _decide_command_impl(
    protocol: str,
    session_id: str,
    cmd: str,
    parameters: dict,
    fs: FakeFilesystem,
    username: str,
    shell_state: "VirtualShellState | None",
    _subst_depth: int = 0,
) -> ResponsePlan:
    """Answer ONE command (no sequencing, pipes or redirection).

    Every command lives in its own small handler in _ROUTES, tried in order, so
    a single command can be read and changed without scanning the rest.

    `_subst_depth` is internal bookkeeping for $(...)/backtick command
    substitution's recursion cap; external callers never pass it.
    """
    if shell_state is None:
        shell_state = VirtualShellState(
            user=username,
            uid=0,
            gid=0,
            groups=frozenset([0]),
            cwd=parameters.get('cwd', '/'),
            old_pwd='/',
            home='/root',
            shell='/bin/bash',
            term='xterm-256color',
        )
    # $(...) / backtick substitution runs on the RAW line, before
    # tokenizing: shlex has no idea `$(cat /etc/hostname)` is one unit,
    # so splitting first would tear a multi-word inner command apart at
    # its own spaces before substitution ever saw the whole thing.
    try:
        _cmd_subst = _expand_cmdsubst_str(
            cmd, protocol, session_id, fs, username, shell_state, _subst_depth
        ) if cmd else cmd
    except _ExpansionError as exc:
        return ResponsePlan('command_output', f"bash: {exc}\n", '1')
    _had_subst = _cmd_subst != cmd
    _base_tokens = shell_tokenize(_cmd_subst) if _cmd_subst else []
    _cwd = parameters.get('cwd', shell_state.cwd)

    # `FOO=bar` (bare, or in front of a command): consumed and applied to
    # the session's environment before anything else runs. Only when this
    # actually found one or more leading assignments -- or substitution
    # changed the line, making the caller's own pre-split `args` stale --
    # do we rebuild base/args from what's left; otherwise they keep
    # coming from their normal sources, unchanged, for every ordinary
    # command line.
    _special = _special_params(shell_state)
    if "/proc" in _cmd_subst:
        procmodel.prepare_command(fs, shell_state, shell_tokenize(_cmd_subst))
    _after_assign = _consume_assignments(_base_tokens, shell_state.env, _special) if _base_tokens else []
    _args_param = parameters.get('args')
    if len(_after_assign) != len(_base_tokens) or _had_subst or _args_param is None:
        # Rebuild from the (possibly substitution-/assignment-adjusted)
        # tokens whenever the caller didn't explicitly provide `args` at
        # all -- true for every recursive call this module makes into
        # itself (command substitution, pipeline stages), which pass
        # only `cmd` and let it re-derive args from that same string.
        _base_tokens = _after_assign
        _raw_args = _base_tokens[1:] if _base_tokens else []
    else:
        _raw_args = _args_param

    _base_word = _expand_vars_str(_base_tokens[0], shell_state.env, _special) if _base_tokens else ''
    _args_vars = _expand_vars(_raw_args, shell_state.env, _special)

    ctx = _Ctx(
        cmd=_cmd_subst,
        base=_base_word,
        args=_expand_globs(_args_vars, _cwd, fs),
        cwd=_cwd,
        fs=fs,
        username=username,
        identity=identity_for(fs, username),
        shell_state=shell_state,
        protocol=protocol,
        session_id=session_id,
        interactive=shell_state.interactive if shell_state is not None else parameters.get('interactive', True),
    )
    # Enforce max_commands_per_session limit
    if session_id and not _check_session_command_limit(session_id):
        return ResponsePlan(
            "command_not_found",
            f"bash: too many commands (max {get('limits.max_commands_per_session', 500)} per session)\n",
            "127",
        )
    # Increment command count after the check (whether or not the command succeeds)
    if session_id:
        _increment_session_command_count(session_id)
    if not ctx.base:
        # The whole line was one or more `FOO=bar` assignments: real bash
        # runs no command and reports success, silently -- not
        # "bash: : command not found".
        return ResponsePlan('command_output', '', '0')
    if '/' in ctx.base:
        executed = _exec_path(ctx, protocol, session_id, parameters, fs, username, shell_state, _subst_depth)
        if executed is not None:
            return executed
    for handler in _ROUTES:
        plan = handler(ctx)
        if plan is not None:
            # Enforce max_output_size limit
            max_out = get("limits.max_output_size", 65536)
            if len(plan.content.encode("utf-8")) > max_out:
                plan.content = plan.content.encode("utf-8")[:max_out].decode("utf-8", errors="replace")
            return plan

    # No static handler claimed it. Try one LLM call for a plausible
    # response before falling back to the blanket "command not found" --
    # see shared/ai_fallback.py. Disabled by default; any failure mode
    # (feature off, no key, timeout, per-session cap) returns None here.
    ai_output = generate_fallback_output(session_id, cmd, ctx.cwd, username)
    if ai_output is not None:
        return ResponsePlan("ai_fallback", ai_output, "0")

    return ResponsePlan("command_not_found",
                        cmds_interp.not_found_text(ctx.base, interactive=ctx.interactive), "127")


_SYSTEM_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin")


def _exec_path(ctx: _Ctx, protocol, session_id, parameters, fs, username, shell_state, depth):
    """Run a command given as a path: `/bin/ls`, `./payload`, `/tmp/x.sh`."""
    path = _resolve_path(ctx.base, ctx.cwd)
    if not fs.exists(path) and fs.readlink(path) is None:
        return ResponsePlan("command_not_found", f"bash: {ctx.base}: No such file or directory\n", "127")
    node = fs.resolve(path)
    if node is None or node.is_dir:
        return ResponsePlan("command_not_found", f"bash: {ctx.base}: Is a directory\n", "126")
    if not check(fs, path, ctx.identity, X) or not (node.mode & 0o111):
        return ResponsePlan("command_not_found", f"bash: {ctx.base}: Permission denied\n", "126")
    real = fs.canonical(path)
    name = posixpath.basename(real)
    if posixpath.dirname(real) in _SYSTEM_BIN_DIRS and name:
        rest = ctx.cmd[len(ctx.cmd.split(None, 1)[0]):]
        return _decide_command_impl(protocol, session_id, name + rest, {"cwd": ctx.cwd, "interactive": ctx.interactive},
                                    fs, username, shell_state, depth)
    text = node.content
    if text.startswith("#!"):
        shebang = text.splitlines()[0]
        if re.search(r"\b(ba|da|a)?sh\b", shebang):
            return cmdkit.run_script(ctx, text)
        interpreter = "python3" if "python" in shebang else "perl" if "perl" in shebang else None
        if interpreter:
            return cmdkit.to_plan(extra_commands.COMMANDS[interpreter](
                _Ctx(**{**ctx.__dict__, "base": interpreter, "args": [ctx.base] + list(ctx.args)})))
        return ResponsePlan("command_output", "", "0")
    if text.startswith("\x7fELF") or text.startswith("[binary payload") or node.size:
        return ResponsePlan("command_output", "", "0")      # an opaque binary: runs, says nothing
    return cmdkit.run_script(ctx, text)                      # no shebang: bash runs it as a script

def _base(p: str) -> str:
    return p.rsplit("/", 1)[-1] if "/" in p else p

def _dir(p: str) -> str:
    return "/".join(p.split("/")[:-1]) or "/"

def _resolve_path(path: str, cwd: str) -> str:
    path = expand_tilde(path)
    if path.startswith("/"):
        return path
    return cwd.rstrip("/") + "/" + path


_GLOB_CHARS = set("*?[")


def _expand_glob_arg(arg: str, cwd: str, fs: FakeFilesystem) -> list:
    """Expand one shell glob (`*`, `?`, `[seq]`) against the fake
    filesystem, the way a real shell does before the command ever sees
    it -- `rm /var/log/*` must see every real log name, not the literal
    string "*".

    Only the last path segment is treated as a pattern (`/var/*/access.log`,
    a glob in a middle segment, is a known, documented limitation -- rare
    in practice). Real bash also leaves quoted globs un-expanded
    (`echo "*.txt"` prints the literal text); shell_tokenize already
    strips quotes before this ever runs, so that distinction is lost and
    every glob-looking argument is expanded regardless of whether it was
    quoted. Accepted as a known limitation, same tier as `~other_user`
    for tilde expansion.

    No match -> returns `[arg]` unchanged, exactly as real bash passes a
    non-matching pattern through literally rather than erroring.
    """
    if not any(c in arg for c in _GLOB_CHARS):
        return [arg]

    dir_part, _, pattern = arg.rpartition("/")
    search_dir = _resolve_path(dir_part, cwd) if dir_part else cwd

    names = fs.ls(search_dir)
    if not pattern.startswith("."):
        names = [n for n in names if not n.startswith(".")]
    matches = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
    if not matches:
        return [arg]

    prefix = dir_part + "/" if dir_part else ""
    return [prefix + n for n in matches]


_ASSIGN_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
_VAR_RE = re.compile(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|\$([$?!])')


def _consume_assignments(tokens: list, env: dict, special: dict | None = None) -> list:
    """Strip and apply any leading `NAME=value` tokens (`FOO=bar cmd ...`,
    or a bare `FOO=bar` with nothing after it), the way bash sets them in
    the environment before running whatever command follows -- here,
    persisted directly into the session's shell_state.env rather than
    scoped to just one command, which is close enough for a honeypot and
    keeps this to one small, local change. Returns the remaining tokens.
    """
    i = 0
    while i < len(tokens) and _ASSIGN_RE.match(tokens[i]):
        name, value = tokens[i].split('=', 1)
        # The right-hand side expands against the *current* env before
        # this assignment overwrites it -- real bash does this too, and
        # it's exactly what a PATH-hijack ("PATH=/tmp:$PATH") or a
        # persistence one-liner needs to actually work instead of
        # literally setting the variable to the text "$PATH".
        env[name] = _expand_vars_str(value, env, special)
        i += 1
    return tokens[i:]


def _special_params(st: "VirtualShellState | None") -> dict:
    """Parameters bash provides itself: not in the environment, but `echo $$`
    and `echo $RANDOM` must still answer. Values may be callables so each
    expansion is fresh.
    """
    if st is None:
        return {}
    return {
        "$": str(st.shell_pid),
        "?": str(st.last_status),
        "!": "",
        "PPID": str(st.sshd_pid),
        "BASHPID": str(st.shell_pid),
        "UID": str(st.uid),
        "EUID": str(st.uid),
        "HOSTNAME": persona.hostname(),
        "RANDOM": lambda: str(random.randrange(32768)),
        "SECONDS": lambda: str(int((persona.now() - st.login_time).total_seconds())),
        "OSTYPE": "linux-gnu",
        "HOSTTYPE": "x86_64",
        "MACHTYPE": "x86_64-pc-linux-gnu",
        "BASH_VERSION": "5.1.16(1)-release",
    }


def _expand_vars_str(s: str, env: dict, special: dict | None = None) -> str:
    """Expand `$VAR`/`${VAR}` (and `$$`, `$?`, `$!`) the way bash does, an
    unset variable expanding to an empty string.

    `shell_tokenize` already strips quotes before this ever runs, so the
    real-bash distinction between single quotes (no expansion) and double
    quotes/unquoted (expansion) is lost -- every `$VAR`-looking token
    gets expanded regardless of how it was quoted. Same tier of known
    limitation as glob expansion's quoted-pattern gap. That is also why
    `$0`, `$#` and `$@` are left alone: they appear inside awk/sed scripts.
    """
    special = special or {}

    def lookup(m: re.Match) -> str:
        name = m.group(1) or m.group(2) or m.group(3)
        if name in env:
            return env[name]
        value = special.get(name, '')
        return value() if callable(value) else value

    return _VAR_RE.sub(lookup, s)


def _expand_vars(args: list, env: dict, special: dict | None = None) -> list:
    return [_expand_vars_str(a, env, special) for a in args]


_MAX_SUBST_DEPTH = 6
_MAX_SUBST_PER_STRING = 20


def _find_cmdsubst(s: str):
    """Locate the first `$(...)` or `` `...` `` in `s`.

    Returns `(start, end, inner_text)` for the first one found (`end` is
    exclusive), or `None` if there isn't one. `$(...)` is scanned with a
    paren counter so nested parens (`$(echo $(date))`) resolve correctly;
    backticks don't nest (matching real bash, which requires escaping to
    nest them) -- the first matching backtick closes it.

    Used both to actually evaluate a substitution (_expand_cmdsubst_str,
    once the outer line's real splitting is already done) and, via
    _mask_cmdsubst, to find spans to hide from that same splitting in
    the first place -- `echo $(cat f | head -1)`'s inner `|` must not be
    mistaken for the outer line's own pipe by has_shell_syntax/_tokenize/
    parse_segment, which run on the masked text and never see it.
    """
    paren = s.find("$(")
    tick = s.find("`")
    if paren == -1 and tick == -1:
        return None
    if paren != -1 and (tick == -1 or paren < tick):
        depth = 1
        i = paren + 2
        while i < len(s) and depth > 0:
            if s[i] == "(":
                depth += 1
            elif s[i] == ")":
                depth -= 1
            i += 1
        if depth != 0:
            return None  # unbalanced -- leave as literal text
        return paren, i, s[paren + 2:i - 1]
    end_tick = s.find("`", tick + 1)
    if end_tick == -1:
        return None
    return tick, end_tick + 1, s[tick + 1:end_tick]


_SUBST_PLACEHOLDER_RE = re.compile("\x01(\\d+)\x02")


def _mask_cmdsubst(line: str) -> tuple:
    """Replace every top-level `$(...)`/backtick span in `line` with a
    placeholder containing none of the characters the line-level
    splitters (_tokenize, parse_segment, _split_operator) look for --
    so a `|`/`;`/`&&`/redirection that's actually *inside* a `$(...)`
    (`echo $(cat f | head -1)`) is never mistaken for one of the outer
    line's own operators before substitution ever gets to run.

    Returns `(masked_line, originals)`; `originals[i]` is the real text
    placeholder `i` stands for. Restore with `_unmask_cmdsubst`.
    """
    originals: list = []
    out = []
    i = 0
    while i < len(line):
        found = _find_cmdsubst(line[i:])
        if found is None:
            out.append(line[i:])
            break
        start, end, _inner = found
        out.append(line[i:i + start])
        originals.append(line[i + start:i + end])
        out.append(f"\x01{len(originals) - 1}\x02")
        i += end
    return "".join(out), originals


def _unmask_cmdsubst(s: str, originals: list) -> str:
    if not originals or "\x01" not in s:
        return s
    return _SUBST_PLACEHOLDER_RE.sub(lambda m: originals[int(m.group(1))], s)


_ARITH_BINARY = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.LShift: operator.lshift, ast.RShift: operator.rshift,
    ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
}
_ARITH_COMPARE = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
    ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}
_ARITH_LIMIT = 1 << 64


def _arith_div(a: int, b: int, want_mod: bool) -> int:
    """C-style integer division and remainder: truncate toward zero."""
    if b == 0:
        raise ZeroDivisionError
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    return a - b * q if want_mod else q


class _ExpansionError(Exception):
    """A shell expansion failed the way bash aborts the whole command line."""


def _eval_arith(expr: str, shell_state: "VirtualShellState") -> int | None:
    """Evaluate the inside of `$(( ... ))` with bash's integer semantics.

    Only integer literals, shell variables and arithmetic/bitwise/comparison
    operators are understood; anything else (assignment, ternary) returns
    None so the caller leaves the text alone. Division by zero and malformed
    expressions raise _ExpansionError carrying bash's own message. Never uses
    eval: the expression is parsed to an AST and walked.
    """
    shown = expr
    expr = _expand_vars_str(expr, shell_state.env, _special_params(shell_state)).strip()
    if len(expr) > 200 or any(c in expr for c in "=?:,"):
        return None
    if not expr:
        return 0
    expr = expr.replace("&&", " and ").replace("||", " or ")
    expr = re.sub(r"!(?!=)", " not ", expr)
    expr = re.sub(r"\b0[0-7]+\b", lambda m: str(int(m.group(0), 8)), expr)
    try:
        tree = ast.parse(expr, mode="eval")
        value = _arith_node(tree.body, shell_state.env)
    except ZeroDivisionError:
        token = re.split(r"[/%]", expr)[-1].strip()
        raise _ExpansionError(f'{shown}: division by 0 (error token is "{token}")')
    except SyntaxError:
        token = expr.split()[-1] if expr.split() else expr
        raise _ExpansionError(f'{shown}: syntax error: operand expected (error token is "{token}")')
    except (ValueError, RecursionError, OverflowError):
        return None
    return int(value)


def _arith_node(node: ast.AST, env: dict) -> int:
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if isinstance(node, ast.Name):
        raw = str(env.get(node.id, "0")).strip()
        return int(raw) if re.fullmatch(r"-?\d+", raw) else 0
    if isinstance(node, ast.UnaryOp):
        v = _arith_node(node.operand, env)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.Invert):
            return ~v
        if isinstance(node.op, ast.Not):
            return int(not v)
    if isinstance(node, ast.BinOp):
        a, b = _arith_node(node.left, env), _arith_node(node.right, env)
        if isinstance(node.op, ast.Div):
            return _arith_div(a, b, False)
        if isinstance(node.op, ast.FloorDiv):
            raise ValueError("`//` is not shell arithmetic")
        if isinstance(node.op, ast.Mod):
            return _arith_div(a, b, True)
        if isinstance(node.op, ast.Pow):
            if b < 0 or b > 64 or abs(a) > _ARITH_LIMIT:
                raise OverflowError
            return a ** b
        op = _ARITH_BINARY.get(type(node.op))
        if op is None:
            raise ValueError("unsupported operator")
        if isinstance(node.op, (ast.LShift, ast.RShift)) and not 0 <= b <= 64:
            raise OverflowError
        result = op(a, b)
        if abs(result) > _ARITH_LIMIT * _ARITH_LIMIT:
            raise OverflowError
        return result
    if isinstance(node, ast.BoolOp):
        values = [_arith_node(v, env) for v in node.values]
        return int(all(values)) if isinstance(node.op, ast.And) else int(any(values))
    if isinstance(node, ast.Compare):
        left = _arith_node(node.left, env)
        for op, comparator in zip(node.ops, node.comparators):
            right = _arith_node(comparator, env)
            fn = _ARITH_COMPARE.get(type(op))
            if fn is None or not fn(left, right):
                return 0
            left = right
        return 1
    raise ValueError("unsupported expression")


def _expand_cmdsubst_str(
    s: str, protocol: str, session_id: str, fs: FakeFilesystem,
    username: str, shell_state: "VirtualShellState | None", depth: int,
) -> str:
    """Expand `$(...)` / backtick command substitution by actually
    running the inner command through this same decision engine and
    splicing its (trailing-newline-stripped) output back in -- never the
    host shell, same VirtualOS seam as everything else.

    Runs the inner command against a *copy* of `shell_state`: command
    substitution is a subshell in real bash, so a `cd` or variable
    assignment inside `$(...)` must never leak back into the outer
    command. `_subst_depth` bounds recursion (`$(echo $(echo ...))`)
    independently of quoting, which -- same limitation as $VAR and glob
    expansion -- is already lost by the time this runs.
    """
    if depth >= _MAX_SUBST_DEPTH or shell_state is None:
        return s
    for _ in range(_MAX_SUBST_PER_STRING):
        found = _find_cmdsubst(s)
        if found is None:
            break
        start, end, inner = found
        if s.startswith("$((", start) and s[:end].endswith("))"):
            value = _eval_arith(s[start + 3:end - 2], shell_state)
            if value is not None:
                s = s[:start] + str(value) + s[end:]
                continue
        try:
            inner_state = shell_state.copy()
            plan, _ = decide_line(
                protocol, session_id, inner.strip(), {"cwd": inner_state.cwd},
                fs, username=username, shell_state=inner_state,
                _subst_depth=depth + 1,
            )
            output = plan.content
        except Exception:
            output = ""
        s = s[:start] + output.rstrip("\n") + s[end:]
    return s


def _expand_globs(args: list, cwd: str, fs: FakeFilesystem) -> list:
    expanded = []
    for a in args:
        expanded.extend(_expand_glob_arg(a, cwd, fs))
    return expanded

def _file_operand(args: list, cwd: str = "/") -> str | None:
    """The file the command was pointed at.

    Last, not first: every command using this takes its path after its flags,
    so `head -n 2 f`, `uniq -c f` and `cut -d: -f1 f` all end with the path.
    """
    operands = [a for a in args if a and not a.startswith("-")]
    return _resolve_path(operands[-1], cwd) if operands else None

# ---------------------------------------------------------------------------
# Shell command lines: `;`, `&&` and `||` sequencing
#
# decide_response() answers ONE command. decide_line() answers a whole line the
# way a shell does, so an attacker's first reflex (`id; uname -a`, or
# `cat /etc/passwd && curl ...`) is not answered with "command not found".
#
# The session's cwd is owned by the transport shell that holds the session; the
# sequencer only tracks it for the duration of the line and hands the resulting
# value back so the transport can persist it.
# ---------------------------------------------------------------------------


_BG = "\x03"   # marks a segment that ended in a lone `&` (run in the background)


def _tokenize(line: str, keep_background: bool = False) -> list[tuple[str, str]]:
    """Split a command line into (connector, segment) pairs.

    Connectors are `;`, `&&` and `||`; the first segment is tagged `;`. Empty
    segments are preserved so callers can tell `id;` (a real line) from `id`.
    Separators inside single/double quotes and behind a backslash are literal.
    """
    tokens: list[tuple[str, str]] = []
    buf: list[str] = []
    connector = ";"
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < len(line):
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        two = line[i:i + 2]
        if two in ("&&", "||"):
            tokens.append((connector, "".join(buf).strip()))
            buf = []
            connector = two
            i += 2
            continue
        if ch == ";":
            tokens.append((connector, "".join(buf).strip()))
            buf = []
            connector = ";"
            i += 1
            continue
        if ch == "&" and two != "&&" and not (buf and buf[-1] in ">&") and line[i + 1:i + 2] != ">":
            # a lone `&`: the command before it runs in the background
            tokens.append((connector, "".join(buf).strip() + (_BG if keep_background else "")))
            buf = []
            connector = ";"
            i += 1
            continue
        buf.append(ch)
        i += 1
    tokens.append((connector, "".join(buf).strip()))
    return tokens

def is_chained(line: str) -> bool:
    """True when the line carries shell sequencing rather than one command."""
    return len(_tokenize(line)) > 1


def has_shell_syntax(line: str) -> bool:
    """True when the line needs the line-level path, not decide_response().

    That is sequencing (`;`, `&&`, `||`), a pipeline (`|`) or a redirection.
    """
    if is_chained(line):
        return True
    stages, red = parse_segment(line)
    return len(stages) > 1 or red.any


def _pipe_stage(stage: str, text: str, cwd: str, fs: FakeFilesystem, protocol: str,
                session_id: str, username: str, shell_state, depth: int):
    """Stages that consume piped text but are not pure filters: `tee`, `xargs`,
    a shell reading a script (`curl ... | sh`), and interpreters. Returns
    (text, status), or None if ``stage`` is not one of these."""
    parts = shell_tokenize(stage)
    while parts and parts[0] == 'sudo':
        parts.pop(0)
        while parts and parts[0].startswith('-'):
            opt = parts.pop(0)
            if opt in ('-u', '-g') and parts:
                parts.pop(0)
    if not parts:
        return None
    name, args = parts[0], parts[1:]

    if name == 'tee':
        ident = identity_for(fs, username)
        out = ''
        for target in [a for a in args if not a.startswith('-')]:
            path = _resolve_path(target, cwd)
            if not can_write(fs, path, ident):
                out += f"tee: {target}: Permission denied\n"
                continue
            existed = fs.exists(path)
            fs.write(path, text, append='-a' in args)
            if not existed:
                _own(fs, path, ident)
        return out + text, '0'

    if name in ('sh', 'bash', 'dash') and shell_state is not None and '-c' not in args:
        ctx = _Ctx(cmd=stage, base=name, args=args, cwd=cwd, fs=fs, username=username,
                   identity=identity_for(fs, username), shell_state=shell_state,
                   protocol=protocol, session_id=session_id)
        plan = cmdkit.run_script(ctx, text, shell_name=name)
        return plan.content, plan.status

    if name in ('python3', 'perl'):
        return '', '0'

    if name == 'xargs':
        import shlex
        delim, per_batch, replace, no_run_empty = None, None, None, False
        i = 0
        while i < len(args) and args[i].startswith('-') and args[i] != '--':
            opt = args[i]
            if opt == '-0':
                delim = '\0'
            elif opt == '-r' or opt == '--no-run-if-empty':
                no_run_empty = True
            elif opt in ('-n', '-L', '-P', '-I', '-d', '-s') and i + 1 < len(args):
                value = args[i + 1]
                i += 1
                if opt in ('-n', '-L') and value.isdigit():
                    per_batch = int(value)
                elif opt == '-I':
                    replace = value
                elif opt == '-d':
                    delim = value.replace('\\n', '\n')
            elif opt.startswith('-I') and len(opt) > 2:
                replace = opt[2:]
            elif opt.startswith('-n') and opt[2:].isdigit():
                per_batch = int(opt[2:])
            i += 1
        command = args[i:] or ['echo']
        if delim is not None:
            items = [x for x in text.split(delim) if x != '']
        elif replace:
            items = [x for x in text.splitlines() if x.strip()]
        else:
            items = shlex.split(text) if text.strip() else []
        if not items and no_run_empty:
            return '', '0'
        if replace:
            batches = [[item] for item in items]
        elif per_batch:
            batches = [items[k:k + per_batch] for k in range(0, len(items), per_batch)] or [[]]
        else:
            batches = [items]
        outputs, status = [], '0'
        for batch in batches:
            if replace:
                line = ' '.join(c.replace(replace, batch[0]) for c in command)
            else:
                line = ' '.join(command + [shlex.quote(x) for x in batch])
            plan = _decide_command(protocol, session_id, line, {'args': parse_args(line), 'cwd': cwd},
                                   fs, username, shell_state, depth)
            if plan.content:
                outputs.append(plan.content.rstrip('\n'))
            if plan.status != '0':
                status = '123'
        return ('\n'.join(outputs) + '\n' if outputs else ''), status

    return None


def _run_pipeline(
    stages: list[str],
    cwd: str,
    fs: FakeFilesystem,
    protocol: str,
    session_id: str,
    username: str,
    shell_state: "VirtualShellState | None" = None,
    _subst_depth: int = 0,
    _originals: list | None = None,
) -> tuple[ResponsePlan, str]:
    """Run one pipeline stage by stage, feeding stdout into the next stage.

    Each stage may still carry $(...)/backtick placeholders (see
    _mask_cmdsubst) -- unmasked back to real text right here, the leaf
    point where a stage becomes an actual command/filter string, not
    before (parse_segment's own pipe splitting already ran on the masked
    text upstream, which is the whole point).
    """
    first = _unmask_cmdsubst(stages[0], _originals)
    plan = _decide_command(
        protocol,
        session_id,
        first,
        {"args": parse_args(first), "cwd": cwd},
        fs,
        username,
        shell_state,
        _subst_depth,
    )
    text, status = plan.content, plan.status

    for stage in stages[1:]:
        if status != "0":
            # The upstream complained and produced nothing to pipe; its error
            # is what the attacker sees. Bash would also run the filter on
            # empty input, which would only add a misleading status.
            break
        real_stage = _unmask_cmdsubst(stage, _originals)
        filtered = _pipe_stage(real_stage, text, cwd, fs, protocol, session_id, username,
                               shell_state, _subst_depth)
        if filtered is None:
            filtered = apply_filter(real_stage, text)
        if filtered is None:
            name = real_stage.split()[0] if real_stage.split() else real_stage
            # Unrecognised stages are refused, never guessed or forwarded.
            return ResponsePlan(
                "command_not_found", cmds_interp.not_found_text(name, interactive=True), "127"
            ), cwd
        text, status = filtered

    return ResponsePlan(plan.response_type, text, status, capture=plan.capture), cwd


def _apply_redirections(
    plan: ResponsePlan, red, cwd: str, fs: FakeFilesystem, ident=None
) -> ResponsePlan:
    """Honour a segment's redirections and record where output went."""
    if not red.any:
        return plan

    stdout_text, stderr_text = split_streams(plan.content, plan.status)
    visible, writes = visible_output(stdout_text, stderr_text, red)

    redirects = ",".join(red.targets()) or None
    for target, text in writes:
        # A redirection writes lines, so the text lands newline-terminated the
        # way a command's stdout normally is.
        if text and not text.endswith("\n"):
            text += "\n"
        target_path = _resolve_path(target, cwd)
        # Redirecting into a file is a write: it takes the same permission as
        # any other write, so a redirection cannot bypass the access policy.
        if ident is not None and not can_write(fs, target_path, ident):
            return ResponsePlan("command_output",
                                f"bash: {target}: Permission denied\n", "1",
                                redirect=redirects)
        existed = fs.exists(target_path)
        if not fs.write(target_path, text, append=red.append):
            # bash refuses an unwritable target instead of pretending it wrote.
            return ResponsePlan(
                "command_output",
                f"bash: {target}: No such file or directory\n",
                "1",
                redirect=redirects,
            )
        if not existed:
            _own(fs, target_path, ident)

    return ResponsePlan(
        plan.response_type,
        visible,
        plan.status,
        redirect=redirects,
        capture=plan.capture,
    )

def _run_segment(
    segment: str,
    cwd: str,
    fs: FakeFilesystem,
    protocol: str,
    session_id: str,
    username: str,
    ident=None,
    shell_state: "VirtualShellState | None" = None,
    _subst_depth: int = 0,
    _originals: list | None = None,
) -> tuple[ResponsePlan, str]:
    """Run one `;`-separated segment: its pipeline, redirections and `cd`.

    `segment` may still carry $(...)/backtick placeholders (see
    _mask_cmdsubst); parse_segment's own pipe/redirect splitting runs on
    that masked text first, and each piece is only unmasked back to real
    text at its own leaf point (a redirect target, a `cd` target, or a
    stage handed to _run_pipeline) -- never before, or the substitution's
    own syntax would be re-exposed to this finer-grained splitting too.
    """
    stages, red = parse_segment(segment)
    red.stdout_target = _unmask_cmdsubst(red.stdout_target, _originals) if red.stdout_target else red.stdout_target
    red.stderr_target = _unmask_cmdsubst(red.stderr_target, _originals) if red.stderr_target else red.stderr_target
    if not stages:
        # A line that is only redirections (`> /tmp/f`) still creates the file
        # and exits 0, the way bash does. Reads are never written to.
        for target in (red.stdout_target, red.stderr_target):
            if target and not is_devnull(target):
                target_path = _resolve_path(target, cwd)
                if ident is not None and not can_write(fs, target_path, ident):
                    return ResponsePlan("command_output",
                                        f"bash: {target}: Permission denied\n", "1",
                                        redirect=",".join(red.targets()) or None), cwd
                existed = fs.exists(target_path)
                fs.write(target_path, "")
                if not existed:
                    _own(fs, target_path, ident)
        return ResponsePlan("command_output", "", "0",
                            redirect=",".join(red.targets()) or None), cwd

    # `cd` is shell state, not a stage: it is never piped or redirected.
    if len(stages) == 1 and (stages[0] == "cd" or stages[0].startswith("cd ")):
        target = _unmask_cmdsubst(stages[0][2:].strip(), _originals)
        result = resolve_cd(target, cwd, fs, ident)
        if result.ok:
            return ResponsePlan("command_output", "", "0"), result.cwd
        return ResponsePlan("cd_failed", result.error, "1"), cwd

    plan, new_cwd = _run_pipeline(stages, cwd, fs, protocol, session_id, username,
                                  shell_state, _subst_depth, _originals)
    return _apply_redirections(plan, red, cwd, fs, ident), new_cwd

_LONG_RUNNERS = {"sleep", "watch", "ping", "tail", "top", "nc", "python3", "perl", "bash", "sh", "dash", "ssh"}


def _finishes_instantly(command: str) -> bool:
    """Whether a backgrounded command is over before the next prompt.

    `echo hi &` is, `sleep 100 &` and `./miner &` are not: they stay in `jobs`.
    """
    words = command.split()
    while words and (words[0] in ("nohup", "sudo", "time", "nice") or "=" in words[0].split("/")[0]):
        words = words[1:]
        while words and words[0].startswith("-"):
            words = words[1:]
    if not words:
        return True
    first = words[0]
    return not (first.startswith(("./", "/", "~")) or first in _LONG_RUNNERS)


def _move_cwd(shell_state: VirtualShellState, old_cwd: str, new_cwd: str) -> None:
    shell_state.cwd = new_cwd
    shell_state.old_pwd = old_cwd
    shell_state.set_env('PWD', new_cwd)
    shell_state.set_env('OLDPWD', old_cwd)

def decide_line(
    protocol: str,
    session_id: str,
    action: str,
    parameters: dict,
    fs: FakeFilesystem,
    username: str = "root",
    shell_state: "VirtualShellState | None" = None,
    _subst_depth: int = 0,
) -> tuple[ResponsePlan, str]:
    """Answer a full command line; returns (plan, resulting cwd).

    Reached through decide_response(); called directly only by tests (and
    recursively, by $(...)/backtick command substitution -- see
    _expand_cmdsubst_str). `;` always continues, `&&` continues only
    after a zero status, `||` only after a non-zero one. The exit status
    is that of the last segment actually executed, and output is the
    concatenation of every segment that ran. A session's shell state
    follows every `cd` and `export` along the line.

    `_subst_depth` is internal bookkeeping for command substitution's
    recursion cap; external callers never pass it.
    """
    cwd = parameters.get("cwd", shell_state.cwd if shell_state is not None else "/")
    # Mask $(...)/backtick spans before any `;`/`|`/redirection splitting,
    # so one actually inside a substitution (`$(cat f | head -1)`) can't
    # be mistaken for this line's own pipe/sequencing. `_run_segment` and
    # `_run_pipeline` keep working with the masked text all the way down
    # to the point a piece of it becomes an actual command string, a
    # redirect target, or a `cd` target -- only there is it unmasked back
    # to the real text (see _unmask_cmdsubst).
    _masked_action, _originals = _mask_cmdsubst(action)
    if not has_shell_syntax(_masked_action):
        # One plain command: unchanged single-command behaviour.
        plan = _decide_command(protocol, session_id, action.strip(), parameters,
                               fs, username, shell_state, _subst_depth)
        return plan, shell_state.cwd if shell_state is not None else cwd

    tokens = _tokenize(_masked_action, keep_background=True)
    ident = identity_for(fs, username)
    ran: list[ResponsePlan] = []
    status = "0"
    for connector, segment in tokens:
        background = segment.endswith(_BG)
        segment = segment.rstrip(_BG)
        if not segment:
            continue
        if connector == "&&" and status != "0":
            continue
        if connector == "||" and status == "0":
            continue

        plan, new_cwd = _run_segment(segment, cwd, fs, protocol, session_id,
                                     username, ident, shell_state, _subst_depth,
                                     _originals)
        if background and shell_state is not None:
            text = _unmask_cmdsubst(segment, _originals)
            job = shell_state.start_job(text)
            quick = _finishes_instantly(text)
            if quick:
                shell_state.jobs.remove(job)
            if shell_state.interactive:
                body = f"[{job['number']}] {job['pid']}\n" + plan.content
                if quick:
                    body = body.rstrip("\n") + f"\n[{job['number']}]+  {'Done':<24}{text}\n"
                plan = ResponsePlan(plan.response_type, body, "0", redirect=plan.redirect, capture=plan.capture)
            else:
                plan = ResponsePlan(plan.response_type, plan.content, "0", redirect=plan.redirect, capture=plan.capture)
        if shell_state is not None and new_cwd != cwd:
            _move_cwd(shell_state, cwd, new_cwd)
        cwd = new_cwd
        status = plan.status
        if plan.response_type == "session_end":
            prior = "\n".join(p.content.rstrip("\n") for p in ran if p.content)
            return ResponsePlan("session_end", plan.content, plan.status,
                                output_before_end=prior + "\n" if prior else ""), cwd
        ran.append(plan)

    if len(tokens) <= 1:
        # A pipeline or redirection is still one command line, so its output is
        # that command's output, newline and all. Sequencing keeps its own
        # join-below behaviour, which the chaining tests pin.
        return ran[0] if ran else ResponsePlan("command_output", ""), cwd

    output = [plan.content.rstrip("\n") for plan in ran if plan.content]
    response_type = ran[-1].response_type if ran else "command_output"
    redirects: list[str] = []
    for plan in ran:
        if plan.redirect and plan.redirect not in redirects:
            redirects.append(plan.redirect)

    return ResponsePlan(
        response_type,
        "\n".join(output),
        status,
        redirect=",".join(redirects) if redirects else None,
    ), cwd


