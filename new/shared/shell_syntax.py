"""Shell line syntax: pipelines and redirections.

Pure text handling for one `;`-separated segment. It recognises the shapes
attackers actually type and hands them back to the caller — it knows nothing
about commands, so the engine still runs every stage itself and a pipeline's
filtered output comes from the simulated filesystem rather than being invented.

Redirections are honoured rather than echoed: `cmd > /dev/null` produces no
visible output, `cmd > /tmp/x` writes into the fake filesystem, and
`bogus 2>/dev/null` swallows the error the way bash would. Nothing here can
touch the real filesystem or network; the only writable thing is the fake tree.
"""

import base64 as _base64
import hashlib as _hashlib
import random as _random
import re
from dataclasses import dataclass

DEVNULL = "/dev/null"

# Longest first, so `2>&1` is not read as `2>` followed by `&1`, and `>&`
# (bash's older, csh-compatible spelling of `&>` -- both merge stdout and
# stderr into one target) is checked before plain `>` for the same reason.
_OPERATORS = ("2>&1", "&>>", ">&", "2>>", "1>>", "2>", "1>", "&>", ">>", ">")

# Filters a pipeline may hand text to. Anything else is refused, not guessed.
FILTERS = ("cat", "grep", "egrep", "fgrep", "head", "tail", "cut", "sort", "uniq", "wc", "base64", "sed", "tr",
           "tac", "rev", "column", "fold", "expand", "shuf", "paste", "md5sum", "sha1sum", "sha256sum",
           "sha512sum", "less", "more")


@dataclass
class Redirect:
    """Where a segment's output was sent."""

    stdout_target: str | None = None
    stderr_target: str | None = None
    stdin_target: str | None = None
    append: bool = False
    stderr_to_stdout: bool = False
    # `2>&1 > file` binds stderr to the terminal that is stdout *at that point*,
    # so the error stays visible; `> file 2>&1` hides it. Order matters.
    stderr_merged_early: bool = False

    @property
    def any(self) -> bool:
        return bool(
            self.stdout_target
            or self.stderr_target
            or self.stdin_target
            or self.stderr_to_stdout
        )

    @property
    def hides_stdout(self) -> bool:
        return self.stdout_target is not None

    def targets(self) -> list[str]:
        """Every path this segment pointed I/O at, for intel.

        `/dev/null` included, and reads count too — `wc -l < /etc/shadow` says
        as much about intent as `id > /tmp/out` does.
        """
        out = []
        for target in (self.stdout_target, self.stderr_target, self.stdin_target):
            if target and target not in out:
                out.append(target)
        return out


def _split_tokens(segment: str) -> list[str]:
    """Whitespace-split one segment, keeping quoted runs together."""
    tokens, buf, quote = [], [], ""
    for ch in segment:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _split_operator(token: str) -> tuple[str | None, str]:
    """Split an attached operator from its target: `2>/dev/null` -> op, path."""
    for op in _OPERATORS:
        if token.startswith(op):
            return op, token[len(op):]
    return None, token


def parse_segment(segment: str) -> tuple[list[str], Redirect]:
    """Split one segment into pipeline stages plus the redirections applied.

    `2>&1` binds stderr to wherever stdout points at that moment, so
    `> file 2>&1` hides the error while `2>&1 > file` still shows it.
    """
    stages: list[list[str]] = [[]]
    red = Redirect()
    pending: str | None = None  # operator waiting for its target token

    for token in _split_tokens(segment):
        if pending is not None:
            _set_target(red, pending, token)
            pending = None
            continue

        if token == "<":
            pending = "<"
            continue
        if token.startswith("<") and not token.startswith("<<"):
            red.stdin_target = token[1:].strip("\"'")
            continue

        op, rest = _split_operator(token)
        if op is None:
            if token == "|":
                stages.append([])
            else:
                stages[-1].append(token)
            continue

        if op == "2>&1":
            red.stderr_to_stdout = True
            red.stderr_merged_early = red.stdout_target is None
            continue
        if rest:
            _set_target(red, op, rest)
        else:
            pending = op

    # A trailing operator with no target (`id >`) is simply dropped.
    stage_list = [" ".join(stage) for stage in stages if stage]
    head = stage_list[0].split()[0] if stage_list else ""
    if red.stdin_target and head in FILTERS:
        # `wc -l < f` reads f, which is exactly `cat f | wc -l` — reusing the
        # pipeline keeps one implementation of both the read and the filter.
        # Only filters read stdin this way; `id < f` just runs `id`.
        stage_list.insert(0, f"cat {red.stdin_target}")
    return stage_list, red


def _set_target(red: Redirect, op: str, target: str) -> None:
    target = target.strip("\"'")
    if op == "<":
        red.stdin_target = target
        return
    if op in ("&>", "&>>", ">&"):
        red.stdout_target = red.stderr_target = target
        red.append = op == "&>>"
    elif op in ("2>", "2>>"):
        red.stderr_target = target
        red.append = op == "2>>"
    else:  # >, >>, 1>, 1>>
        red.stdout_target = target
        red.append = op in (">>", "1>>")


def is_devnull(target: str | None) -> bool:
    return bool(target) and target.startswith(DEVNULL)


def split_streams(content: str, status: str) -> tuple[str, str]:
    """Split a command's output into (stdout, stderr).

    A non-zero status means the text is an error message, which bash writes to
    stderr — that is what makes `bogus 2>/dev/null` quiet while
    `bogus > /tmp/x` still shows the complaint.
    """
    if status != "0" and content:
        return "", content
    return content, ""


def visible_output(
    stdout_text: str, stderr_text: str, red: Redirect
) -> tuple[str, list[tuple[str, str]]]:
    """Decide what the attacker still sees and what gets written to a file.

    Returns (visible_text, [(target_path, text), ...]). `/dev/null` targets are
    dropped here and never reach the fake filesystem.
    """
    visible: list[str] = []
    writes: list[tuple[str, str]] = []

    if red.hides_stdout:
        if not is_devnull(red.stdout_target) and stdout_text:
            writes.append((red.stdout_target, stdout_text))
    else:
        visible.append(stdout_text)

    if red.stderr_to_stdout:
        # stderr follows stdout, wherever stdout pointed when they were merged.
        if red.hides_stdout and not red.stderr_merged_early:
            if not is_devnull(red.stdout_target) and stderr_text:
                writes.append((red.stdout_target, stderr_text))
        else:
            visible.append(stderr_text)
    elif red.stderr_target:
        if not is_devnull(red.stderr_target) and stderr_text:
            writes.append((red.stderr_target, stderr_text))
    else:
        visible.append(stderr_text)

    return "".join(visible), writes


def apply_filter(stage: str, text: str) -> tuple[str, str] | None:
    """Run a filter stage over piped text, or None if the stage isn't a filter.

    Status is the filter's own exit status, so `grep missing` reports 1 the way
    grep does.
    """
    parts = _split_tokens(stage)
    if not parts:
        return None
    name, args = parts[0], parts[1:]
    if name not in FILTERS:
        return None

    lines = text.splitlines()

    if name == "cat":
        return text, "0"

    if name in ("grep", "egrep", "fgrep"):
        spec = parse_grep(name, args)
        if spec is None:
            return "", "2"
        kept, shown = [], []
        for number, ln in enumerate(lines, 1):
            hits = spec.search(ln)
            if bool(hits) != spec.invert:
                kept.append(ln)
                if spec.only:
                    shown += [(number, h) for h in hits if h]
                else:
                    shown.append((number, ln))
        status = "0" if kept else "1"
        if spec.count:
            return f"{len(kept)}\n", status
        if spec.quiet:
            return "", status
        return "".join((f"{n}:" if spec.numbers else "") + t + "\n" for n, t in shown), status

    if name in ("head", "tail"):
        count = 10
        for i, a in enumerate(args):
            if a == "-n" and i + 1 < len(args):
                count = _int(args[i + 1], 10)
            elif a.startswith("-n"):
                count = _int(a[2:], 10)
            elif a.startswith("-") and a[1:].isdigit():
                count = _int(a[1:], 10)
        picked = lines[:count] if name == "head" else lines[-count:] if count else lines
        return "".join(ln + "\n" for ln in picked), "0"

    if name == "sort":
        if "-n" in args:
            out = sorted(lines, key=lambda s: float(s) if _isnum(s) else 0.0)
        else:
            out = sorted(lines)
        if "-r" in args:
            out = list(reversed(out))
        if "-u" in args:
            out = list(dict.fromkeys(out))
        return "".join(ln + "\n" for ln in out), "0"

    if name == "uniq":
        out, counts = [], []
        for ln in lines:
            if out and ln == out[-1]:
                counts[-1] += 1
            else:
                out.append(ln)
                counts.append(1)
        if "-c" in args:
            return "".join(f"{c:7d} {ln}\n" for ln, c in zip(out, counts)), "0"
        return "".join(ln + "\n" for ln in out), "0"

    if name == "cut":
        delim = " "
        fields = "1"
        for i, a in enumerate(args):
            if a.startswith("-d") and len(a) > 2:
                delim = _unquote(a[2:])
            elif a == "-d" and i + 1 < len(args):
                delim = _unquote(args[i + 1])
            elif a.startswith("-f") and len(a) > 2:
                fields = _unquote(a[2:])
            elif a == "-f" and i + 1 < len(args):
                fields = _unquote(args[i + 1])
        if len(delim) != 1:
            return "cut: the delimiter must be a single character\n", "1"
        idxs = [int(x) - 1 for x in fields.split(",") if x.strip().isdigit()]
        out = [
            delim.join(parts[i] if i < len(parts) else "" for i in idxs)
            for parts in (ln.split(delim) for ln in lines)
        ]
        return "".join(ln + "\n" for ln in out), "0"

    if name == "base64":
        decode = "-d" in args or "--decode" in args
        try:
            if decode:
                out = _base64.b64decode(text.strip(), validate=False).decode("utf-8", errors="replace")
            else:
                out = _base64.b64encode(text.encode("utf-8")).decode("ascii")
        except Exception:  # malformed base64 input
            return "base64: invalid input\n", "1"
        return out if out.endswith("\n") else out + "\n", "0"

    if name == "wc":
        if "-l" in args:
            return f"{len(lines)}\n", "0"
        if "-w" in args:
            return f"{len(text.split())}\n", "0"
        if "-c" in args:
            return f"{len(text.encode('utf-8'))}\n", "0"
        return (f"{len(lines)} {len(text.split())} "
                f"{len(text.encode('utf-8'))}\n"), "0"

    if name in ("less", "more"):
        return text, "0"

    if name == "tac":
        return "".join(ln + "\n" for ln in reversed(lines)), "0"

    if name == "rev":
        return "".join(ln[::-1] + "\n" for ln in lines), "0"

    if name in ("md5sum", "sha1sum", "sha256sum", "sha512sum"):
        algo = {"md5sum": "md5", "sha1sum": "sha1", "sha256sum": "sha256", "sha512sum": "sha512"}[name]
        return f"{_hashlib.new(algo, text.encode()).hexdigest()}  -\n", "0"

    if name == "column":
        sep = _opt(args, "-s")
        if "-t" not in args:
            return text, "0"
        rows = [ln.split(sep) if sep else ln.split() for ln in lines]
        cols = max((len(r) for r in rows), default=0)
        widths = [max((len(r[i]) for r in rows if i < len(r)), default=0) for i in range(cols)]
        out = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]
        return "".join(ln + "\n" for ln in out), "0"

    if name == "fold":
        width = 80
        for i, a in enumerate(args):
            if a == "-w" and i + 1 < len(args):
                width = _int(args[i + 1], 80)
            elif a.startswith("-w"):
                width = _int(a[2:], 80)
        out = []
        for ln in lines:
            out += [ln[i:i + width] for i in range(0, len(ln), width)] or [""]
        return "".join(ln + "\n" for ln in out), "0"

    if name == "expand":
        return "".join(ln.expandtabs(8) + "\n" for ln in lines), "0"

    if name == "shuf":
        count = next((_int(args[i + 1], len(lines)) for i, a in enumerate(args[:-1]) if a == "-n"), len(lines))
        pool = list(lines)
        _random.shuffle(pool)
        return "".join(ln + "\n" for ln in pool[:count]), "0"

    if name == "paste":
        delim = _opt(args, "-d", "\t")
        if "-s" in args:
            return delim.join(lines) + "\n", "0"
        return text, "0"

    if name == "sed":
        return _sed(args, text)

    if name == "tr":
        return _tr(args, text)

    return None


# ── grep ────────────────────────────────────────────────────────────────────

@dataclass
class GrepSpec:
    patterns: list
    invert: bool = False
    count: bool = False
    numbers: bool = False
    only: bool = False
    quiet: bool = False
    list_files: bool = False
    list_missing: bool = False
    recursive: bool = False
    with_name: bool | None = None
    files: list = None

    def search(self, line: str) -> list[str]:
        """Matched substrings of ``line`` (empty list when nothing matches)."""
        found: list[str] = []
        for rx in self.patterns:
            found += [m.group(0) for m in rx.finditer(line)]
        return found


def parse_grep(name: str, args: list[str]) -> "GrepSpec | None":
    """Parse grep's options; the first operand is the pattern, the rest are files."""
    flags: set[str] = set()
    patterns: list[str] = []
    operands: list[str] = []
    it = iter(range(len(args)))
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-e" and i + 1 < len(args):
            patterns.append(_unquote(args[i + 1]))
            i += 2
            continue
        if a.startswith("--"):
            flags.add({"--ignore-case": "i", "--invert-match": "v", "--count": "c", "--line-number": "n",
                       "--only-matching": "o", "--recursive": "r", "--quiet": "q", "--extended-regexp": "E",
                       "--fixed-strings": "F", "--word-regexp": "w", "--files-with-matches": "l",
                       "--no-filename": "h", "--with-filename": "H"}.get(a.split("=")[0], ""))
        elif a.startswith("-") and len(a) > 1 and not a[1:].isdigit():
            flags.update(a[1:])
        else:
            operands.append(a)
        i += 1
    if not patterns:
        if not operands:
            return None
        patterns = [_unquote(operands.pop(0))]
    extended = "E" in flags or name == "egrep" or "P" in flags
    fixed = "F" in flags or name == "fgrep"
    compiled = []
    for pat in patterns:
        for part in pat.split("\n"):
            try:
                if fixed:
                    body = re.escape(part)
                else:
                    body = _sed_regex(part, extended).pattern
                if "w" in flags:
                    body = rf"\b(?:{body})\b"
                if "x" in flags:
                    body = rf"^(?:{body})$"
                compiled.append(re.compile(body, re.IGNORECASE if "i" in flags else 0))
            except re.error:
                return None
    return GrepSpec(
        patterns=compiled, invert="v" in flags, count="c" in flags, numbers="n" in flags,
        only="o" in flags, quiet="q" in flags, list_files="l" in flags, list_missing="L" in flags,
        recursive=bool({"r", "R"} & flags),
        with_name=True if "H" in flags else False if "h" in flags else None,
        files=operands,
    )


# ── sed ─────────────────────────────────────────────────────────────────────

def _sed_regex(pattern: str, extended: bool, ignore_case: bool = False) -> "re.Pattern[str]":
    """A sed pattern as a Python regex (BRE escapes swapped when not -E)."""
    if not extended:
        out, i = [], 0
        while i < len(pattern):
            c = pattern[i]
            if c == "\\" and i + 1 < len(pattern):
                nxt = pattern[i + 1]
                out.append(nxt if nxt in "(){}+?|" else "\\" + nxt)
                i += 2
                continue
            out.append("\\" + c if c in "(){}+?|" else c)
            i += 1
        pattern = "".join(out)
    return re.compile(pattern, re.IGNORECASE if ignore_case else 0)


def _sed_replacement(repl: str):
    def expand(m: "re.Match[str]") -> str:
        out, i = [], 0
        while i < len(repl):
            c = repl[i]
            if c == "\\" and i + 1 < len(repl):
                nxt = repl[i + 1]
                if nxt.isdigit():
                    out.append(m.group(int(nxt)) or "")
                elif nxt == "n":
                    out.append("\n")
                elif nxt == "t":
                    out.append("\t")
                else:
                    out.append(nxt)
                i += 2
                continue
            out.append(m.group(0) if c == "&" else c)
            i += 1
        return "".join(out)
    return expand


def _split_delimited(text: str, delim: str, count: int) -> list[str] | None:
    """Split `a/b/c` on an unescaped delimiter into ``count`` leading parts."""
    parts, cur, i = [], [], 0
    while i < len(text) and len(parts) < count:
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            cur.append(text[i + 1] if text[i + 1] == delim else c + text[i + 1])
            i += 2
            continue
        if c == delim:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    if len(parts) < count:
        return None
    return parts + ["".join(cur) + text[i:]] if cur or i < len(text) else parts + [""]


def _sed_parse(script: str, extended: bool):
    """Parse a script into [(address, command, argument)]; None on a syntax error."""
    commands = []
    for chunk in re.split(r";|\n", script):
        chunk = chunk.strip()
        if not chunk:
            continue
        m = re.match(r"^(?:(\d+|\$)(?:,(\d+|\$))?|/((?:[^/\\]|\\.)*)/(I?))?\s*([sdpq])(.*)$", chunk)
        if not m:
            return None
        first, last, rx, flag_i, cmd, rest = m.groups()
        if rx is not None:
            address = ("re", _sed_regex(rx, extended, bool(flag_i)))
        elif first is not None:
            address = ("range", first, last)
        else:
            address = None
        arg = None
        if cmd == "s":
            if not rest:
                return None
            parts = _split_delimited(rest[1:], rest[0], 2)
            if parts is None:
                return None
            pattern, repl, flags = parts[0], parts[1], parts[2] if len(parts) > 2 else ""
            try:
                arg = (_sed_regex(pattern, extended, "I" in flags or "i" in flags),
                       _sed_replacement(repl), "g" in flags, "p" in flags)
            except re.error:
                return None
        commands.append((address, cmd, arg))
    return commands


def _sed(args: list[str], text: str) -> tuple[str, str]:
    quiet = extended = False
    scripts: list[str] = []
    rest = []
    it = iter(range(len(args)))
    for i in it:
        a = args[i]
        if a in ("-n", "--quiet", "--silent"):
            quiet = True
        elif a in ("-E", "-r", "--regexp-extended"):
            extended = True
        elif a == "-e" and i + 1 < len(args):
            scripts.append(_unquote(args[i + 1]))
            next(it, None)
        elif a.startswith("-") and len(a) > 1 and a[1:].replace("n", "").replace("E", "").replace("r", "").replace("i", "") == "":
            quiet = quiet or "n" in a
            extended = extended or "E" in a or "r" in a
        elif a.startswith("-i"):
            continue
        else:
            rest.append(a)
    if not scripts:
        if not rest:
            return ("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n", "1")
        scripts.append(_unquote(rest[0]))
    commands = _sed_parse(";".join(scripts), extended)
    if commands is None:
        return (f"sed: -e expression #1, char {len(scripts[0])}: unterminated `s' command\n", "1")
    lines = text.splitlines()
    total = len(lines)

    def matches(address, number: int, line: str) -> bool:
        if address is None:
            return True
        if address[0] == "re":
            return bool(address[1].search(line))
        _kind, first, last = address
        lo = total if first == "$" else int(first)
        if last is None:
            return number == lo
        hi = total if last == "$" else int(last)
        return lo <= number <= hi

    out: list[str] = []
    for number, line in enumerate(lines, 1):
        deleted = printed_by_cmd = False
        for address, cmd, arg in commands:
            if not matches(address, number, line):
                continue
            if cmd == "d":
                deleted = True
                break
            if cmd == "p":
                out.append(line)
            elif cmd == "q":
                if not quiet:
                    out.append(line)
                return "".join(ln + "\n" for ln in out), "0"
            elif cmd == "s":
                regex, repl, global_, print_ = arg
                new = regex.sub(repl, line, count=0 if global_ else 1)
                if new != line and print_:
                    printed_by_cmd = True
                line = new
        if not deleted and not quiet:
            out.append(line)
        elif not deleted and printed_by_cmd:
            out.append(line)
    return "".join(ln + "\n" for ln in out), "0"


# ── tr ──────────────────────────────────────────────────────────────────────

_TR_CLASSES = {
    "lower": "abcdefghijklmnopqrstuvwxyz", "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digit": "0123456789", "alpha": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "alnum": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "space": " \t\n\r\v\f", "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", "blank": " \t",
}


def _tr_set(spec: str) -> str:
    spec = spec.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace("\\\\", "\\")
    out, i = [], 0
    while i < len(spec):
        m = re.match(r"\[:(\w+):\]", spec[i:])
        if m:
            out.append(_TR_CLASSES.get(m.group(1), ""))
            i += m.end()
        elif i + 2 < len(spec) and spec[i + 1] == "-":
            out.append("".join(chr(c) for c in range(ord(spec[i]), ord(spec[i + 2]) + 1)))
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return "".join(out)


def _tr(args: list[str], text: str) -> tuple[str, str]:
    flags = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    sets = [_unquote(a) for a in args if not (a.startswith("-") and len(a) > 1)]
    delete, squeeze, complement = "d" in flags, "s" in flags, "c" in flags or "C" in flags
    if not sets or (not delete and len(sets) < 2 and not squeeze):
        return ("tr: missing operand\nTry 'tr --help' for more information.\n", "1")
    first = _tr_set(sets[0])
    chars = [c for c in dict.fromkeys(text) if c not in first] if complement else list(first)
    out = text
    if delete:
        out = "".join(c for c in out if c not in chars)
    elif len(sets) > 1:
        second = _tr_set(sets[1])
        if second:
            table = {ord(c): second[min(i, len(second) - 1)] for i, c in enumerate(chars)}
            out = out.translate(table)
    if squeeze:
        squeeze_set = _tr_set(sets[-1]) if (len(sets) > 1 or not delete) else ""
        out = re.sub("(" + "|".join(re.escape(c) for c in squeeze_set) + ")+", lambda m: m.group(0)[0], out) if squeeze_set else out
    return out, "0"


def _opt(args: list[str], flag: str, default=None):
    """Value of a short option given as `-s :` or `-s:`."""
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args):
            return _unquote(args[i + 1])
        if a.startswith(flag) and len(a) > len(flag):
            return _unquote(a[len(flag):])
    return default


def _unquote(token: str) -> str:
    """Drop the surrounding quotes a user typed: `-d' '` -> `-d `."""
    return token.strip("\"'")


def _int(value: str, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _isnum(value: str) -> bool:
    try:
        float(value)
        return True
    except ValueError:
        return False
