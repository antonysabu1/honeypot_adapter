"""Shell builtins and scripting commands: test, printf, expr, bash -c, source, ulimit..."""

from __future__ import annotations

import random
import re

from shared import persona
from shared.cmdkit import fail, ok, path_of, run_line, run_script, split_args

BASH_VERSION = "5.1.16(1)-release"

_BASH_BANNER = (
    f"GNU bash, version {BASH_VERSION} (x86_64-pc-linux-gnu)\n"
    "Copyright (C) 2020 Free Software Foundation, Inc.\n"
    "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n"
    "This is free software; you are free to change and redistribute it.\n"
    "There is NO WARRANTY, to the extent permitted by law.\n"
)


# ── test / [ ────────────────────────────────────────────────────────────────

def _file_test(ctx, op: str, operand: str) -> bool:
    from shared.permissions import R, W, X, check

    path = path_of(ctx, operand)
    fs = ctx.fs
    if op == "-L" or op == "-h":
        return fs.readlink(path) is not None
    if not fs.exists(path):
        return False
    node = fs.resolve(path)
    if op == "-e":
        return True
    if op == "-f":
        return not node.is_dir and node.rdev is None
    if op == "-d":
        return node.is_dir
    if op == "-s":
        return (node.size if node.size is not None else len(node.content)) > 0 or node.is_dir
    if op == "-r":
        return check(fs, path, ctx.identity, R)
    if op == "-w":
        return check(fs, path, ctx.identity, W)
    if op == "-x":
        return check(fs, path, ctx.identity, X)
    if op == "-c":
        return node.rdev is not None and (node.mode & 0o170000) == 0o020000
    if op == "-b":
        return node.rdev is not None and (node.mode & 0o170000) == 0o060000
    return False


def _number(text: str) -> int:
    try:
        return int(text.strip())
    except ValueError:
        raise ValueError(f"{text}: integer expression expected")


def _eval_test(ctx, args: list[str]) -> bool:
    if not args:
        return False
    for joiner, combine in (("-o", any), ("-a", all)):
        if joiner in args[1:-1]:
            parts, cur = [], []
            for a in args:
                if a == joiner:
                    parts.append(cur)
                    cur = []
                else:
                    cur.append(a)
            parts.append(cur)
            return combine(_eval_test(ctx, p) for p in parts)
    if args[0] == "!":
        return not _eval_test(ctx, args[1:])
    if len(args) == 1:
        return args[0] != ""
    if len(args) == 2:
        op, operand = args
        if op == "-z":
            return operand == ""
        if op == "-n":
            return operand != ""
        if op == "-t":
            return False
        if op in ("-e", "-f", "-d", "-s", "-r", "-w", "-x", "-L", "-h", "-c", "-b"):
            return _file_test(ctx, op, operand)
        raise ValueError(f"{op}: unary operator expected")
    if len(args) == 3:
        a, op, b = args
        if op in ("=", "=="):
            return a == b
        if op == "!=":
            return a != b
        if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            x, y = _number(a), _number(b)
            return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op]
        if op == "<":
            return a < b
        if op == ">":
            return a > b
        raise ValueError(f"{op}: binary operator expected")
    raise ValueError("too many arguments")


def test(ctx):
    args = list(ctx.args)
    name = "["
    if ctx.base == "[":
        if not args or args[-1] != "]":
            return fail("bash: [: missing `]'\n", "2")
        args = args[:-1]
    else:
        name = "test"
    try:
        return ok() if _eval_test(ctx, args) else ("", "1")
    except ValueError as exc:
        return fail(f"bash: {name}: {exc}\n", "2")


# ── printf / expr ───────────────────────────────────────────────────────────

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "\\": "\\", '"': '"', "'": "'"}


def _unescape(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c != "\\" or i + 1 >= len(text):
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in _ESCAPES:
            out.append(_ESCAPES[nxt])
            i += 2
        elif nxt == "x" and re.match(r"[0-9a-fA-F]{1,2}", text[i + 2:i + 4]):
            m = re.match(r"[0-9a-fA-F]{1,2}", text[i + 2:i + 4])
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        elif nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", text[i + 1:i + 4])
            out.append(chr(int(m.group(0), 8)))
            i += 1 + len(m.group(0))
        else:
            out.append(c + nxt)
            i += 2
    return "".join(out)


_SPEC = re.compile(r"%([-+ #0]*)(\d+)?(?:\.(\d+))?([diouxXeEfgGcsb%])")


def _printf(fmt: str, args: list[str]) -> tuple[str, bool]:
    """Expand a printf format, reusing it while arguments remain."""
    out: list[str] = []
    bad = False
    pending = list(args)

    def one_pass() -> bool:
        nonlocal bad
        consumed = False
        pos = 0
        for m in _SPEC.finditer(fmt):
            out.append(_unescape(fmt[pos:m.start()]))
            pos = m.end()
            flags, width, prec, conv = m.groups()
            if conv == "%":
                out.append("%")
                continue
            arg = pending.pop(0) if pending else None
            consumed = consumed or arg is not None
            spec = "%" + flags + (width or "") + (f".{prec}" if prec is not None else "")
            if conv in "diouxX":
                try:
                    value = 0 if arg is None else int(arg, 0)
                except ValueError:
                    value, bad = 0, True
                out.append((spec + ("d" if conv in "iu" else conv)) % value)
            elif conv in "eEfgG":
                try:
                    value = 0.0 if arg is None else float(arg)
                except ValueError:
                    value, bad = 0.0, True
                out.append((spec + conv) % value)
            elif conv == "c":
                out.append((spec + "s") % ("" if not arg else arg[0]))
            elif conv == "b":
                out.append((spec + "s") % _unescape(arg or ""))
            else:
                out.append((spec + "s") % (arg or ""))
        out.append(_unescape(fmt[pos:]))
        return consumed

    one_pass()
    guard = 0
    while pending and guard < 1000:
        guard += 1
        if not one_pass():
            break
    return "".join(out), bad


def printf(ctx):
    if not ctx.args:
        return fail("printf: usage: printf [-v var] format [arguments]\n", "2")
    args = list(ctx.args)
    var = None
    if args[0] == "-v" and len(args) > 2:
        var, args = args[1], args[2:]
    text, bad = _printf(args[0], args[1:])
    if var and ctx.shell_state is not None:
        ctx.shell_state.set_env(var, text)
        return ok()
    return (text, "1" if bad else "0")


def expr(ctx):
    tokens = list(ctx.args)
    if not tokens:
        return fail("expr: missing operand\nTry 'expr --help' for more information.\n", "2")
    try:
        value = _expr_eval(tokens)
    except ZeroDivisionError:
        return fail("expr: division by zero\n", "2")
    except ValueError as exc:
        return fail(f"expr: {exc}\n", "2")
    text = str(value)
    return (text + "\n", "1" if text in ("0", "") else "0")


def _expr_eval(tokens: list[str]):
    if len(tokens) == 2 and tokens[0] == "length":
        return len(tokens[1])
    if len(tokens) == 4 and tokens[0] == "substr":
        s, pos, ln = tokens[1], int(tokens[2]), int(tokens[3])
        return s[max(pos - 1, 0):max(pos - 1, 0) + ln] if pos > 0 and ln > 0 else ""
    if len(tokens) == 3 and tokens[0] == "index":
        return next((i + 1 for i, c in enumerate(tokens[1]) if c in tokens[2]), 0)
    if len(tokens) == 3 and tokens[1] == ":":
        m = re.match(tokens[2], tokens[1 - 1])
        if not m:
            return 0 if "(" not in tokens[2] else ""
        return m.group(1) if m.groups() else m.end()
    if len(tokens) == 1:
        return tokens[0]
    if len(tokens) == 3:
        a, op, b = tokens
        if op in ("|", "&"):
            return a if (op == "|" and a not in ("", "0")) else (b if op == "|" else (a if a not in ("", "0") and b not in ("", "0") else 0))
        if op in ("=", "==", "!=", "<", ">", "<=", ">="):
            try:
                x, y = int(a), int(b)
            except ValueError:
                x, y = a, b
            return int({"=": x == y, "==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op])
        try:
            x, y = int(a), int(b)
        except ValueError:
            raise ValueError("non-integer argument")
        if op == "+":
            return x + y
        if op == "-":
            return x - y
        if op == "*":
            return x * y
        if op == "/":
            return int(x / y) if y else (_ for _ in ()).throw(ZeroDivisionError())
        if op == "%":
            return x - y * int(x / y) if y else (_ for _ in ()).throw(ZeroDivisionError())
    raise ValueError("syntax error")


# ── small builtins ──────────────────────────────────────────────────────────

def true(ctx):
    return ok()


def false(ctx):
    return ("", "1")


def read(ctx):
    # No terminal input is ever pending for a scripted line: read sees end-of-file.
    return ("", "1")


def alias(ctx):
    _flags, operands = split_args(ctx.args)
    for operand in operands:
        if "=" not in operand:
            return fail(f"bash: alias: {operand}: not found\n")
    return ok()


def unalias(ctx):
    flags, operands = split_args(ctx.args)
    if "a" in flags:
        return ok()
    if not operands:
        return fail("unalias: usage: unalias [-a] name [name ...]\n", "2")
    return fail("".join(f"bash: unalias: {o}: not found\n" for o in operands))


_ULIMITS = (
    ("real-time non-blocking time  (microseconds, -R)", "unlimited"),
    ("core file size              (blocks, -c)", "0"),
    ("data seg size               (kbytes, -d)", "unlimited"),
    ("scheduling priority                 (-e)", "0"),
    ("file size                   (blocks, -f)", "unlimited"),
    ("pending signals                     (-i)", "31697"),
    ("max locked memory           (kbytes, -l)", "65536"),
    ("max memory size             (kbytes, -m)", "unlimited"),
    ("open files                          (-n)", "1024"),
    ("pipe size                (512 bytes, -p)", "8"),
    ("POSIX message queues         (bytes, -q)", "819200"),
    ("real-time priority                  (-r)", "0"),
    ("stack size                  (kbytes, -s)", "8192"),
    ("cpu time                   (seconds, -t)", "unlimited"),
    ("max user processes                  (-u)", "31697"),
    ("virtual memory              (kbytes, -v)", "unlimited"),
    ("file locks                          (-x)", "unlimited"),
)
_ULIMIT_BY_FLAG = {"c": "0", "d": "unlimited", "e": "0", "f": "unlimited", "i": "31697", "l": "65536",
                   "m": "unlimited", "n": "1024", "p": "8", "q": "819200", "r": "0", "s": "8192",
                   "t": "unlimited", "u": "31697", "v": "unlimited", "x": "unlimited", "R": "unlimited"}


def ulimit(ctx):
    flags, operands = split_args(ctx.args)
    if "a" in flags:
        return ok("".join(f"{name} {value}\n" for name, value in _ULIMITS))
    if operands:                      # setting a limit: root may, silently
        return ok()
    key = next((f for f in flags if f in _ULIMIT_BY_FLAG), "f")
    return ok(_ULIMIT_BY_FLAG[key] + "\n")


def umask(ctx):
    flags, operands = split_args(ctx.args)
    st = ctx.shell_state
    if operands and operands[0].isdigit():
        if st is not None:
            st.umask = operands[0].lstrip("0") or "0"
        return ok()
    mask = int(st.umask if st else "022", 8)
    if "S" in flags:
        u = "".join(c for c, b in zip("rwx", (0o400, 0o200, 0o100)) if not mask & b)
        g = "".join(c for c, b in zip("rwx", (0o40, 0o20, 0o10)) if not mask & b)
        o = "".join(c for c, b in zip("rwx", (4, 2, 1)) if not mask & b)
        return ok(f"u={u},g={g},o={o}\n")
    return ok(f"{mask:04o}\n")


def jobs(ctx):
    st = ctx.shell_state
    if st is None or not st.jobs:
        return ok()
    lines = []
    for index, job in enumerate(st.jobs):
        mark = "+" if index == len(st.jobs) - 1 else "-" if index == len(st.jobs) - 2 else " "
        lines.append(f"[{job['number']}]{mark}  {'Running':<24}{job['command']} &")
    return ok("\n".join(lines) + "\n")


def _job_for(ctx, spec: str | None):
    st = ctx.shell_state
    if st is None or not st.jobs:
        return None
    if spec in (None, "%", "%%", "%+"):
        return st.jobs[-1]
    number = spec.lstrip("%")
    return next((j for j in st.jobs if str(j["number"]) == number), None)


def fg_bg(ctx):
    spec = ctx.args[0] if ctx.args else None
    job = _job_for(ctx, spec)
    if job is None:
        return fail(f"bash: {ctx.base}: {spec or 'current'}: no such job\n")
    if ctx.base == "fg":
        ctx.shell_state.jobs.remove(job)
        return ok(job["command"] + "\n")
    return ok(f"[{job['number']}]+ {job['command']} &\n")


def wait(ctx):
    return ok()


def disown(ctx):
    job = _job_for(ctx, ctx.args[0] if ctx.args and not ctx.args[0].startswith("-") else None)
    if job is None:
        return fail(f"bash: disown: {ctx.args[0] if ctx.args else 'current'}: no such job\n")
    ctx.shell_state.jobs.remove(job)
    return ok()


def source(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail(f"bash: {ctx.base}: filename argument required\n{ctx.base}: usage: {ctx.base} filename [arguments]\n", "2")
    path = path_of(ctx, operands[0])
    if not ctx.fs.is_file(path):
        return fail(f"bash: {operands[0]}: No such file or directory\n")
    return run_script(ctx, ctx.fs.cat(path))


def exec_(ctx):
    if not ctx.args:
        return ok()
    return run_line(ctx, " ".join(ctx.args))


def eval_(ctx):
    if not ctx.args:
        return ok()
    return run_line(ctx, " ".join(ctx.args))


def builtin(ctx):
    if not ctx.args:
        return ok()
    return run_line(ctx, " ".join(ctx.args))


def command(ctx):
    flags, operands = split_args(ctx.args)
    if not operands:
        return ok()
    if "v" in flags or "V" in flags:
        lines, status = [], "0"
        for name in operands:
            found = next((f"{d}/{name}" for d in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
                          if ctx.fs.exists(f"{d}/{name}")), None)
            builtins = {"cd", "echo", "pwd", "type", "export", "alias", "source", "test", "read", "exit", "set", "unset", "command"}
            if "V" in flags and found:
                lines.append(f"{name} is {found}")
            elif found:
                lines.append(found)
            elif name in builtins:
                lines.append(name if "v" in flags else f"{name} is a shell builtin")
            else:
                status = "1"
                if "V" in flags:
                    lines.append(f"bash: command: {name}: not found")
        return ("\n".join(lines) + "\n" if lines else "", status)
    return run_line(ctx, " ".join(operands))


def hash_(ctx):
    flags, operands = split_args(ctx.args)
    if not ctx.args:
        return ok("hash: hash table empty\n")
    return ok()


def help_(ctx):
    if ctx.args:
        return fail(f"bash: help: no help topics match `{ctx.args[0]}'.  Try `help help' or `man -k {ctx.args[0]}' or `info {ctx.args[0]}'.\n")
    return ok(
        f"GNU bash, version {BASH_VERSION} (x86_64-pc-linux-gnu)\n"
        "These shell commands are defined internally.  Type `help' to see this list.\n"
        "Type `help name' to find out more about the function `name'.\n"
        "Use `info bash' to find out more about the shell in general.\n"
        "Use `man -k' or `info' to find out more about commands not in this list.\n\n"
        "A star (*) next to a name means that the command is disabled.\n")


def silent(ctx):
    return ok()


def compgen(ctx):
    flags, operands = split_args(ctx.args)
    prefix = operands[0] if operands else ""
    if "c" in flags:
        names = set()
        for d in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"):
            names.update(n for n in ctx.fs.ls(d) if n.startswith(prefix))
        names.update(n for n in ("cd", "echo", "exit", "export", "pwd", "set", "source", "type", "unset") if n.startswith(prefix))
        return ok("".join(n + "\n" for n in sorted(names)))
    if "f" in flags:
        return ok("".join(n + "\n" for n in ctx.fs.ls(ctx.cwd) if n.startswith(prefix)))
    return ("", "1")


def _all_variables(ctx) -> str:
    st = ctx.shell_state
    env = dict(st.env) if st else {}
    env.update({"BASH": "/usr/bin/bash", "BASH_VERSION": f"'{BASH_VERSION}'", "HOSTNAME": persona.hostname(),
                "HOSTTYPE": "x86_64", "OSTYPE": "linux-gnu", "UID": "0", "EUID": "0", "IFS": "$' \\t\\n'",
                "SHELLOPTS": "braceexpand:emacs:hashall:histexpand:history:interactive-comments:monitor",
                "PPID": str(st.sshd_pid) if st else "1", "PS1": "'\\u@\\h:\\w\\$ '"})
    return "".join(f"{k}={v}\n" for k, v in sorted(env.items()))


def set_(ctx):
    if not ctx.args:
        return ok(_all_variables(ctx))
    return ok()


def declare(ctx):
    flags, operands = split_args(ctx.args)
    if ctx.base == "local":
        return fail("bash: local: can only be used in a function\n")
    st = ctx.shell_state
    assignments = [o for o in operands if "=" in o]
    if assignments and st is not None:
        for item in assignments:
            name, value = item.split("=", 1)
            st.set_env(name, value)
        return ok()
    if operands:
        return ok()
    if "p" in flags or "x" in flags:
        env = st.env if st else {}
        return ok("".join(f'declare -x {k}="{v}"\n' for k, v in sorted(env.items())))
    return ok(_all_variables(ctx))


def let(ctx):
    from shared.response_engine import _eval_arith

    st = ctx.shell_state
    if not ctx.args:
        return fail("bash: let: expression expected\n", "1")
    value = 0
    for expr_text in ctx.args:
        if "=" in expr_text and st is not None:
            name, right = expr_text.split("=", 1)
            result = _eval_arith(right, st)
            if result is None:
                return fail(f"bash: let: {expr_text}: syntax error: operand expected\n")
            st.set_env(name.strip(), str(result))
            value = result
        else:
            result = _eval_arith(expr_text, st) if st is not None else None
            value = result if result is not None else 0
    return ("", "0" if value else "1")


def getopts(ctx):
    return ("", "1")


_SHOPT = (("autocd", 0), ("assoc_expand_once", 0), ("cdable_vars", 0), ("cdspell", 0), ("checkhash", 0),
          ("checkjobs", 0), ("checkwinsize", 1), ("cmdhist", 1), ("compat31", 0), ("compat32", 0),
          ("compat40", 0), ("compat41", 0), ("compat42", 0), ("compat43", 0), ("compat44", 0),
          ("complete_fullquote", 1), ("direxpand", 0), ("dirspell", 0), ("dotglob", 0), ("execfail", 0),
          ("expand_aliases", 1), ("extdebug", 0), ("extglob", 1), ("extquote", 1), ("failglob", 0),
          ("force_fignore", 1), ("globasciiranges", 1), ("globstar", 0), ("gnu_errfmt", 0),
          ("histappend", 1), ("histreedit", 0), ("histverify", 0), ("hostcomplete", 1), ("huponexit", 0),
          ("inherit_errexit", 0), ("interactive_comments", 1), ("lastpipe", 0), ("lithist", 0),
          ("localvar_inherit", 0), ("localvar_unset", 0), ("login_shell", 1), ("mailwarn", 0),
          ("no_empty_cmd_completion", 0), ("nocaseglob", 0), ("nocasematch", 0), ("nullglob", 0),
          ("progcomp", 1), ("progcomp_alias", 0), ("promptvars", 1), ("restricted_shell", 0),
          ("shift_verbose", 0), ("sourcepath", 1), ("xpg_echo", 0))


def shopt(ctx):
    flags, operands = split_args(ctx.args)
    if "s" in flags or "u" in flags:
        return ok()
    wanted = {n for n in operands}
    rows = [(n, v) for n, v in _SHOPT if not wanted or n in wanted]
    if wanted and len(rows) != len(wanted):
        missing = next(n for n in operands if n not in dict(_SHOPT))
        return fail(f"bash: shopt: {missing}: invalid shell option name\n")
    return ok("".join(f"{n:<24}\t{'on' if v else 'off'}\n" for n, v in rows))


# ── bash / sh ───────────────────────────────────────────────────────────────

def bash(ctx):
    shell = ctx.base
    args = list(ctx.args)
    if "--version" in args or (shell == "bash" and "-version" in args):
        if shell != "bash":
            return fail(f"{shell}: 0: Illegal option --\n", "2")
        return ok(_BASH_BANNER)
    if "-c" in args:
        i = args.index("-c")
        if i + 1 >= len(args):
            return fail(f"{shell}: -c: option requires an argument\n", "2")
        return run_script(ctx, args[i + 1], shell_name=shell)
    operands = [a for a in args if not a.startswith("-")]
    if operands:
        path = path_of(ctx, operands[0])
        if not ctx.fs.is_file(path):
            return fail(f"{shell}: {operands[0]}: No such file or directory\n", "127")
        return run_script(ctx, ctx.fs.cat(path), shell_name=shell)
    return ok()


# ── odds and ends ───────────────────────────────────────────────────────────

def cat_stdin(ctx):
    # `cat` with no file reads standard input; nothing is pending, so it sees EOF.
    return ok()


def clear(ctx):
    return ok("\x1b[H\x1b[2J\x1b[3J")


def tty(ctx):
    return ok("/dev/pts/0\n")


def stty(ctx):
    flags, operands = split_args(ctx.args)
    if "size" in operands:
        return ok("24 80\n")
    if "a" in flags:
        return ok("speed 38400 baud; rows 24; columns 80; line = 0;\n"
                  "intr = ^C; quit = ^\\; erase = ^?; kill = ^U; eof = ^D; eol = <undef>; eol2 = <undef>;\n"
                  "swtch = <undef>; start = ^Q; stop = ^S; susp = ^Z; rprnt = ^R; werase = ^W; lnext = ^V;\n"
                  "discard = ^O; min = 1; time = 0;\n"
                  "-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n"
                  "-ignbrk brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr icrnl ixon -ixoff -iuclc ixany imaxbel iutf8\n"
                  "opost -olcuc -ocrnl onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0 ff0\n"
                  "isig icanon iexten echo echoe echok -echonl -noflsh -xcase -tostop -echoprt echoctl echoke -flusho -extproc\n")
    if not ctx.args:
        return ok("speed 38400 baud; line = 0;\n-brkint -imaxbel\n")
    return ok()


def logout(ctx):
    return ("logout", "0", "session_end")


def mesg(ctx):
    return ok("is y\n") if not ctx.args else ok()


def wall(ctx):
    return ok()


def locale(ctx):
    lang = (ctx.shell_state.env.get("LANG") if ctx.shell_state else None) or "en_US.UTF-8"
    names = ("LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY", "LC_MESSAGES", "LC_PAPER",
             "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION")
    return ok(f"LANG={lang}\nLANGUAGE=\n" + "".join(f'{n}="{lang}"\n' for n in names) + 'LC_ALL=\n')


COMMANDS = {
    "test": test, "[": test, "printf": printf, "expr": expr, "true": true, "false": false, ":": true,
    "read": read, "alias": alias, "unalias": unalias, "ulimit": ulimit, "umask": umask, "jobs": jobs,
    "fg": fg_bg, "bg": fg_bg, "wait": wait, "disown": disown, "source": source, ".": source,
    "exec": exec_, "eval": eval_, "builtin": builtin, "command": command, "hash": hash_, "help": help_,
    "bind": silent, "complete": silent, "trap": silent, "enable": silent, "compgen": compgen,
    "set": set_, "declare": declare, "typeset": declare, "local": declare, "readonly": declare,
    "let": let, "getopts": getopts, "shopt": shopt, "bash": bash, "sh": bash, "dash": bash,
    "clear": clear, "reset": clear, "tty": tty, "stty": stty, "logout": logout, "mesg": mesg,
    "wall": wall, "locale": locale,
}
