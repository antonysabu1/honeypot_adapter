"""Interpreters (python3, perl) and Ubuntu's "command not found" wording.

Attacker code is never executed. Python is parsed to an AST and only the
statements that matter to what the attacker sees are *answered*: `print` of
literals, and `os.system` / `subprocess` calls, whose command line is handed
to the simulated shell. Everything else (sockets, ptys, imports) does nothing.
"""

from __future__ import annotations

import ast
import re

from shared.cmdkit import fail, ok, path_of, run_line

PYTHON_VERSION = "3.10.12"
_PY_BANNER = (f"Python {PYTHON_VERSION} (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\n"
              'Type "help", "copyright", "credits" or "license" for more information.\n>>> ')

# command -> (package, ...) from Ubuntu's command-not-found database
_PACKAGES = {
    "git": ("git",), "vim": ("vim",), "zip": ("zip",), "unzip": ("unzip",), "htop": ("htop",),
    "dig": ("bind9-dnsutils",), "nslookup": ("bind9-dnsutils",), "host": ("bind9-host",),
    "traceroute": ("traceroute",), "nmap": ("nmap",), "tmux": ("tmux",), "screen": ("screen",),
    "docker": ("docker.io",), "node": ("nodejs",), "nodejs": ("nodejs",), "npm": ("npm",),
    "php": ("php-cli",), "ruby": ("ruby",), "java": ("default-jre",), "go": ("golang-go",),
    "cmake": ("cmake",), "telnet": ("telnet",), "ftp": ("ftp",), "rsync": ("rsync",), "jq": ("jq",),
    "tree": ("tree",), "strace": ("strace",), "ltrace": ("ltrace",), "gdb": ("gdb",), "bc": ("bc",),
    "iptables": ("iptables",), "mysql": ("mysql-client-core-8.0",), "psql": ("postgresql-client-14",),
    "redis-cli": ("redis-tools",), "locate": ("plocate",), "nc": ("netcat-openbsd",),
    "ncat": ("ncat",), "netcat": ("netcat-openbsd",), "ssh": ("openssh-client",), "scp": ("openssh-client",),
    "sftp": ("openssh-client",), "iostat": ("sysstat",), "mpstat": ("sysstat",), "sar": ("sysstat",),
    "at": ("at",), "fail2ban-client": ("fail2ban",), "pip": ("python3-pip",), "pip3": ("python3-pip",),
    "make": ("make",), "gcc": ("gcc",), "g++": ("g++",), "cargo": ("cargo",), "rustc": ("rustc",),
    "yarn": ("yarnpkg",), "pnpm": (), "gradle": ("gradle",), "mvn": ("maven",), "maven": ("maven",),
}


def not_found_text(name: str, *, interactive: bool) -> str:
    """What Ubuntu prints for an unknown command (the shell differs by mode)."""
    if not interactive:
        return f"bash: line 1: {name}: command not found\n"
    if name == "python":
        return ("Command 'python' not found, did you mean:\n\n"
                "  command 'python3' from deb python3\n  command 'python' from deb python-is-python3\n\n")
    packages = _PACKAGES.get(name)
    if packages:
        return f"Command '{name}' not found, but can be installed with:\n\napt install {packages[0]}\n"
    return f"{name}: command not found\n"


def missing(ctx):
    return (not_found_text(ctx.base, interactive=getattr(ctx, "interactive", True)), "127", "command_not_found")


# ── python ──────────────────────────────────────────────────────────────────

def _literal(node: ast.AST):
    try:
        return ast.literal_eval(node)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        pass
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        value = _literal(node.operand)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return -value if isinstance(node.op, ast.USub) else value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv,
                                                            ast.Mod, ast.Pow)):
        left, right = _literal(node.left), _literal(node.right)
        numeric = (int, float)
        if isinstance(left, numeric) and isinstance(right, numeric) and not isinstance(left, bool):
            try:
                if isinstance(node.op, ast.Pow) and (abs(right) > 64 or abs(left) > 1 << 32):
                    return None
                return {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
                        ast.Div: lambda a, b: a / b, ast.FloorDiv: lambda a, b: a // b,
                        ast.Mod: lambda a, b: a % b, ast.Pow: lambda a, b: a ** b}[type(node.op)](left, right)
            except Exception:
                return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and len(node.args) == 1 and not node.keywords:
        value = _literal(node.args[0])
        if value is not None:
            try:
                if node.func.id == "len":
                    return len(value)
                if node.func.id == "str":
                    return str(value)
                if node.func.id == "int":
                    return int(value)
                if node.func.id == "abs":
                    return abs(value)
                if node.func.id == "repr":
                    return repr(value)
            except Exception:
                return None
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _literal(node.left), _literal(node.right)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        left, right = _literal(node.left), _literal(node.right)
        try:
            return left % right
        except Exception:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left, right = _literal(node.left), _literal(node.right)
        if isinstance(left, (str, int)) and isinstance(right, (str, int)) and not (isinstance(left, str) and isinstance(right, str)):
            try:
                return left * right if (len(str(left)) * (right if isinstance(right, int) else 1)) < 10000 else None
            except Exception:
                return None
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join"
            and len(node.args) == 1):
        sep, items = _literal(node.func.value), _literal(node.args[0])
        if isinstance(sep, str) and isinstance(items, (list, tuple)) and all(isinstance(i, str) for i in items):
            return sep.join(items)
    return None


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _shell_command(call: ast.Call) -> str | None:
    """The command line a recognised process-spawning call would run."""
    name = _dotted(call.func)
    if name in ("os.system", "os.popen", "subprocess.call", "subprocess.run", "subprocess.check_output",
                "subprocess.check_call", "subprocess.Popen", "commands.getoutput"):
        if not call.args:
            return None
        arg = _literal(call.args[0])
        if isinstance(arg, str):
            return arg
        if isinstance(arg, (list, tuple)) and all(isinstance(a, str) for a in arg):
            return " ".join(arg)
    return None


def _walk(ctx, statements, out: list[str], budget: list[int]) -> None:
    for node in statements:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        if isinstance(node, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
            for attr in ("body", "orelse", "finalbody"):
                _walk(ctx, getattr(node, attr, []) or [], out, budget)
            for handler in getattr(node, "handlers", []):
                _walk(ctx, handler.body, out, budget)
            continue
        call = None
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
        if call is None:
            continue
        command = _shell_command(call)
        if command is not None:
            out.append(run_line(ctx, command).content)
            continue
        if _dotted(call.func) == "print":
            sep, end = " ", "\n"
            for kw in call.keywords:
                if kw.arg == "sep":
                    sep = _literal(kw.value) if isinstance(_literal(kw.value), str) else sep
                if kw.arg == "end":
                    end = _literal(kw.value) if isinstance(_literal(kw.value), str) else end
            values = []
            for arg in call.args:
                nested = arg if isinstance(arg, ast.Call) else None
                if nested is not None:
                    cmd = _shell_command(nested) or (_shell_command(nested.func.value)
                                                      if isinstance(nested.func, ast.Attribute) and isinstance(nested.func.value, ast.Call) else None)
                    if cmd is not None:
                        values.append(run_line(ctx, cmd).content.rstrip("\n"))
                        continue
                value = _literal(arg)
                values.append(str(value) if value is not None else "")
            out.append(sep.join(values) + end)


def _python_run(ctx, code: str):
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        line = (code.splitlines() or [""])[min((exc.lineno or 1) - 1, max(len(code.splitlines()) - 1, 0))]
        caret = " " * max((exc.offset or 1) - 1, 0) + "^"
        return fail(f'  File "<string>", line {exc.lineno or 1}\n    {line}\n    {caret}\nSyntaxError: {exc.msg}\n')
    out: list[str] = []
    _walk(ctx, tree.body, out, [200])
    return ok("".join(out))


def python3(ctx):
    args = list(ctx.args)
    if "--version" in args or "-V" in args:
        return ok(f"Python {PYTHON_VERSION}\n")
    if "-c" in args:
        i = args.index("-c")
        if i + 1 >= len(args):
            return fail("Argument expected for the -c option\nusage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\n"
                        "Try `python -h' for more information.\n", "2")
        return _python_run(ctx, args[i + 1])
    if "-m" in args:
        i = args.index("-m")
        module = args[i + 1] if i + 1 < len(args) else ""
        if module in ("http.server", "SimpleHTTPServer"):
            port = next((a for a in args[i + 2:] if a.isdigit()), "8000")
            return ok(f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n")
        if module in ("pip", "venv", "json.tool", "base64", "this", "ensurepip"):
            return ok()
        return fail(f"/usr/bin/python3: No module named {module}\n")
    operands = [a for a in args if not a.startswith("-")]
    if operands:
        path = path_of(ctx, operands[0])
        if not ctx.fs.is_file(path):
            return fail(f"python3: can't open file '{path}': [Errno 2] No such file or directory\n", "2")
        return _python_run(ctx, ctx.fs.cat(path))
    return ok(_PY_BANNER)


# ── perl ────────────────────────────────────────────────────────────────────

_PERL_VERSION = (
    "\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi\n"
    "(with 60 registered patches, see perl -V for more detail)\n\n"
    "Copyright 1987-2021, Larry Wall\n\n"
    "Perl may be copied only under the terms of either the Artistic License or the\n"
    "GNU General Public License, which may be found in the Perl 5 source kit.\n\n"
    "Complete documentation for Perl, including FAQ lists, should be found on\n"
    "this system using \"man perl\" or \"perldoc perl\".  If you have access to the\n"
    "Internet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")


def _perl_run(ctx, code: str):
    out: list[str] = []
    for m in re.finditer(r"""\b(?:print|say)\s+(["'])(.*?)\1""", code):
        text = m.group(2).replace("\\n", "\n").replace("\\t", "\t")
        out.append(text + ("\n" if m.group(0).startswith("say") else ""))
    for m in re.finditer(r"""\b(?:system|exec)\s*\(?\s*(["'])(.*?)\1""", code):
        out.append(run_line(ctx, m.group(2)).content)
    for m in re.finditer(r"`([^`]+)`", code):
        out.append(run_line(ctx, m.group(1)).content)
    return ok("".join(out))


def perl(ctx):
    args = list(ctx.args)
    if "-v" in args:
        return ok(_PERL_VERSION)
    if "-e" in args or "-E" in args:
        flag = "-e" if "-e" in args else "-E"
        i = args.index(flag)
        return _perl_run(ctx, args[i + 1]) if i + 1 < len(args) else fail("No code specified for -e.\n", "29")
    operands = [a for a in args if not a.startswith("-")]
    if operands:
        path = path_of(ctx, operands[0])
        if not ctx.fs.is_file(path):
            return fail(f'Can\'t open perl script "{operands[0]}": No such file or directory\n', "2")
        return _perl_run(ctx, ctx.fs.cat(path))
    return ok()


COMMANDS = {"python3": python3, "python3.10": python3, "perl": perl}
COMMANDS.update({name: missing for name in (
    "python", "ruby", "php", "node", "nodejs", "npm", "yarn", "pnpm", "go", "java", "cargo", "rustc", "gradle", "mvn",
    "cmake", "git", "vim", "zip", "unzip", "htop", "dig", "nslookup", "host", "traceroute", "tmux", "screen",
    "docker", "telnet", "ftp", "jq", "tree", "strace", "ltrace", "gdb", "bc", "mysql", "psql",
    "redis-cli", "locate", "iostat", "mpstat", "sar", "at", "fail2ban-client")})
