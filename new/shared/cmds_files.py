"""File, archive, text-dump and account commands."""

from __future__ import annotations

import difflib
import hashlib
import json
import posixpath
import random
import re
import string
from datetime import datetime, timezone

from shared import persona
from shared.cmdkit import fail, ok, path_of, run_line, split_args

_MAGIC = {"gz": "\x1f\x8b\x08\x00", "bz2": "BZh9", "xz": "\xfd7zXZ\x00", "tar": "ustar  \x00"}
_BODY = "\0PYTAR\0"


def _stat_times(node) -> str:
    from shared.filesystem import _stat_time
    return _stat_time(node.mtime, "diff")


# ── archives ────────────────────────────────────────────────────────────────

def _collect(fs, path: str, name: str, members: list, excludes: list[str]) -> None:
    node = fs.resolve(path)
    if node is None or any(re.search(x.replace("*", ".*"), name) for x in excludes):
        return
    base = {"name": name, "mode": node.mode & 0o7777, "uid": node.uid, "gid": node.gid,
            "mtime": node.mtime.isoformat()}
    if node.is_dir:
        members.append({**base, "type": "d", "name": name.rstrip("/") + "/"})
        for child in fs.ls(path):
            _collect(fs, f"{path.rstrip('/')}/{child}", f"{name.rstrip('/')}/{child}", members, excludes)
    else:
        members.append({**base, "type": "f", "content": node.content})


def _pack(kind: str, members: list) -> str:
    return _MAGIC[kind] + _BODY + json.dumps(members)


def _unpack(text: str):
    """(compression kind, members) for archives made here, or (kind, None)."""
    for kind in ("gz", "bz2", "xz", "tar"):
        if text.startswith(_MAGIC[kind]):
            rest = text[len(_MAGIC[kind]):]
            if rest.startswith(_BODY):
                try:
                    return kind, json.loads(rest[len(_BODY):])
                except ValueError:
                    return kind, None
            return kind, None
    return None, None


def tar(ctx):
    tokens = list(ctx.args)
    if tokens and not tokens[0].startswith("-") and re.fullmatch(r"[A-Za-z]+", tokens[0]):
        tokens[0] = "-" + tokens[0]
    flags, archive, chdir, operands, excludes = "", None, None, [], []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("--"):
            key, _eq, val = t.partition("=")
            if key == "--file":
                archive = val or (tokens[i + 1] if i + 1 < len(tokens) else None)
                i += 0 if val else 1
            elif key == "--directory":
                chdir = val or (tokens[i + 1] if i + 1 < len(tokens) else None)
                i += 0 if val else 1
            elif key == "--exclude":
                excludes.append(val)
            else:
                flags += {"--create": "c", "--extract": "x", "--get": "x", "--list": "t", "--verbose": "v",
                          "--gzip": "z", "--bzip2": "j", "--xz": "J"}.get(key, "")
        elif t.startswith("-") and len(t) > 1:
            letters = t[1:]
            for pos, letter in enumerate(letters):
                if letter in "fC":
                    value = letters[pos + 1:] or (tokens[i + 1] if i + 1 < len(tokens) else None)
                    if not letters[pos + 1:]:
                        i += 1
                    if letter == "f":
                        archive = value
                    else:
                        chdir = value
                    break
                flags += letter
        else:
            operands.append(t)
        i += 1
    modes = [m for m in "cxt" if m in flags]
    if len(modes) != 1:
        return fail("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n"
                    "Try 'tar --help' or 'tar --usage' for more information.\n", "2")
    if archive is None:
        return fail("tar: Refusing to read archive contents from terminal (missing -f option?)\n"
                    "tar: Error is not recoverable: exiting now\n", "2")
    mode, verbose = modes[0], "v" in flags
    base_dir = path_of(ctx, chdir) if chdir else ctx.cwd
    kind = "gz" if "z" in flags else "bz2" if "j" in flags else "xz" if "J" in flags else "tar"

    def at(name: str) -> str:
        from shared.response_engine import _resolve_path
        return _resolve_path(name, base_dir)

    if mode == "c":
        if not operands:
            return fail("tar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.\n", "2")
        members: list = []
        errors, names = [], []
        for operand in operands:
            p = at(operand)
            if not ctx.fs.exists(p):
                errors.append(f"tar: {operand}: Cannot stat: No such file or directory\n")
                continue
            if operand.startswith("/"):
                if not any("Removing leading" in e for e in errors):
                    errors.insert(0, "tar: Removing leading `/' from member names\n")
            _collect(ctx.fs, p, operand.lstrip("/"), members, excludes)
        names = [m["name"] for m in members]
        text = _pack(kind, members)
        out = path_of(ctx, archive)
        if archive != "-":
            if not can_write_path(ctx, out):
                return fail(f"tar: {archive}: Cannot open: Permission denied\ntar: Error is not recoverable: exiting now\n", "2")
            ctx.fs.write_file(out, text)
            payload = sum(len(m.get("content", "")) for m in members)
            ctx.fs.set_size(out, max(110, int(payload * (0.4 if kind != "tar" else 1.05)) + 512 * len(members)))
        listing = "".join(n + "\n" for n in names) if verbose else ""
        tail = "tar: Exiting with failure status due to previous errors\n" if any("Cannot stat" in e for e in errors) else ""
        return (listing + "".join(errors) + tail, "2" if tail else "0")

    src = path_of(ctx, archive)
    if not ctx.fs.is_file(src):
        return fail(f"tar: {archive}: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n", "2")
    text = ctx.fs.cat(src)
    found, members = _unpack(text)
    if found is None:
        if text.startswith("[binary payload"):
            return ok()          # a downloaded archive we cannot open: pretend it unpacked
        if kind == "gz":
            return fail("\ngzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n".lstrip("\n"), "2")
        return fail("tar: This does not look like a tar archive\ntar: Skipping to next header\ntar: Exiting with failure status due to previous errors\n", "2")
    if members is None:
        return ok()
    wanted = [o.rstrip("/") for o in operands]
    chosen = [m for m in members if not wanted or any(m["name"].rstrip("/") == w or m["name"].startswith(w + "/") for w in wanted)]
    if mode == "t":
        lines = []
        for m in chosen:
            if verbose:
                size = len(m.get("content", "")) if m["type"] == "f" else 0
                mt = datetime.fromisoformat(m["mtime"])
                perms = ("d" if m["type"] == "d" else "-") + "".join(
                    c if m["mode"] >> s & b else "-" for s in (6, 3, 0) for c, b in zip("rwx", (4, 2, 1)))
                lines.append(f"{perms} root/root {size:>9} {mt:%Y-%m-%d %H:%M} {m['name']}")
            else:
                lines.append(m["name"])
        return ok("\n".join(lines) + ("\n" if lines else ""))
    out = []
    for m in chosen:
        target = at(m["name"])
        if m["type"] == "d":
            ctx.fs.mkdir(target, parents=True)
            ctx.fs.chmod(target, m["mode"])
        else:
            ctx.fs.mkdir(posixpath.dirname(target), parents=True)
            ctx.fs.write_file(target, m["content"], mode=m["mode"])
            node = ctx.fs.resolve(target)
            if node is not None:
                node.mtime = datetime.fromisoformat(m["mtime"])
        if verbose:
            out.append(m["name"])
    return ok("".join(n + "\n" for n in out))


def can_write_path(ctx, path: str) -> bool:
    from shared.permissions import can_write
    return can_write(ctx.fs, path, ctx.identity)


_COMPRESSORS = {"gzip": ("gz", ".gz"), "bzip2": ("bz2", ".bz2"), "xz": ("xz", ".xz")}
_DECOMPRESSORS = {"gunzip": "gzip", "bunzip2": "bzip2", "unxz": "xz"}


def compress(ctx):
    name = ctx.base
    decompress_default = name in _DECOMPRESSORS
    tool = _DECOMPRESSORS.get(name, name)
    kind, suffix = _COMPRESSORS[tool]
    flags, operands = split_args(ctx.args)
    decompress = decompress_default or "d" in flags
    keep, to_stdout = "k" in flags, "c" in flags
    if not operands:
        return fail(f"{tool}: compressed data not written to a terminal. Use -f to force compression.\n"
                    f"For help, type: '{tool} -h'.\n" if not decompress else f"{tool}: stdin: not in {tool} format\n", "1")
    out, status = [], "0"
    for operand in operands:
        path = path_of(ctx, operand)
        if not ctx.fs.exists(path):
            out.append(f"{tool}: {operand}: No such file or directory\n")
            status = "1"
            continue
        if ctx.fs.is_dir(path):
            out.append(f"{tool}: {operand} is a directory -- ignored\n")
            status = "1"
            continue
        text = ctx.fs.cat(path)
        if not decompress:
            if operand.endswith(suffix):
                out.append(f"{tool}: {operand} already has {suffix} suffix -- unchanged\n")
                status = "2"
                continue
            packed = _MAGIC[kind] + _BODY + json.dumps({"raw": text})
            if to_stdout:
                out.append(packed)
                continue
            ctx.fs.write_file(path + suffix, packed)
            ctx.fs.set_size(path + suffix, max(30, int(len(text) * 0.42) + 24))
            if not keep:
                ctx.fs.rm(path)
        else:
            if not operand.endswith(suffix):
                out.append(f"{tool}: {operand}: unknown suffix -- ignored\n")
                status = "2"
                continue
            found, body = _unpack(text)
            if found != kind:
                out.append(f"{tool}: {operand}: not in {tool} format\n")
                status = "1"
                continue
            raw = body.get("raw", "") if isinstance(body, dict) else ""
            if to_stdout:
                out.append(raw)
                continue
            ctx.fs.write_file(path[:-len(suffix)], raw)
            if not keep:
                ctx.fs.rm(path)
    return ("".join(out), status)


def zcat(ctx):
    results = []
    for operand in split_args(ctx.args)[1]:
        path = path_of(ctx, operand)
        if not ctx.fs.is_file(path):
            return fail(f"gzip: {operand}: No such file or directory\n")
        found, body = _unpack(ctx.fs.cat(path))
        if found != "gz":
            return fail(f"gzip: {operand}: not in gzip format\n")
        results.append(body.get("raw", "") if isinstance(body, dict) else "")
    return ok("".join(results))


# ── viewing ─────────────────────────────────────────────────────────────────

def pager(ctx):
    _flags, operands = split_args(ctx.args)
    out = []
    for operand in operands:
        path = path_of(ctx, operand)
        if not ctx.fs.exists(path):
            return fail(f"{operand}: No such file or directory\n" if ctx.base == "less"
                        else f"more: cannot open {operand}: No such file or directory\n")
        if ctx.fs.is_dir(path):
            return fail(f"\n*** {operand}: directory ***\n\n" if ctx.base == "less" else f"\n*** {operand}: directory ***\n\n")
        out.append(ctx.fs.cat(path))
    return ok("".join(out))


def editor(ctx):
    return ok()


def man(ctx):
    if not ctx.args:
        return fail("What manual page do you want?\nFor example, try 'man man'.\n")
    return ok("This system has been minimized by removing packages and content that are\n"
              "not required on a system that users do not log into.\n\n"
              "To restore this content, including manpages, you can run the 'unminimize'\n"
              "command. You will still need to ensure the 'man-db' package is installed.\n")


def cat_stdin(ctx):
    return ok() if not ctx.args else None


_SUMS = {"md5sum": hashlib.md5, "sha1sum": hashlib.sha1, "sha256sum": hashlib.sha256, "sha512sum": hashlib.sha512}


def checksum(ctx):
    _flags, operands = split_args(ctx.args)
    algo = _SUMS[ctx.base]
    if not operands:
        return ok(f"{algo(b'').hexdigest()}  -\n")
    out, status = [], "0"
    for operand in operands:
        path = path_of(ctx, operand)
        if not ctx.fs.exists(path):
            out.append(f"{ctx.base}: {operand}: No such file or directory\n")
            status = "1"
        elif ctx.fs.is_dir(path):
            out.append(f"{ctx.base}: {operand}: Is a directory\n")
            status = "1"
        else:
            out.append(f"{algo(ctx.fs.cat(path).encode()).hexdigest()}  {operand}\n")
    return ("".join(out), status)


# ── grep over files ─────────────────────────────────────────────────────────

def _walk(fs, path: str, display: str, ctx, out: list, errors: list):
    from shared.permissions import R, check

    node = fs.resolve(path)
    if node is None:
        errors.append(f"grep: {display}: No such file or directory\n")
        return
    if not check(fs, path, ctx.identity, R):
        errors.append(f"grep: {display}: Permission denied\n")
        return
    if node.is_dir:
        for child in fs.ls(path):
            if fs.readlink(f"{path.rstrip('/')}/{child}") is not None:
                continue
            _walk(fs, f"{path.rstrip('/')}/{child}", f"{display.rstrip('/')}/{child}", ctx, out, errors)
    elif node.rdev is None:
        out.append((display, node.content))


def grep(ctx):
    from shared.shell_syntax import parse_grep

    spec = parse_grep(ctx.base, ctx.args)
    if spec is None:
        return fail("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", "2")
    files = spec.files or []
    multi = len(files) > 1 or spec.recursive
    if not (multi or spec.list_files or spec.list_missing or spec.with_name) or not files and not spec.recursive:
        return None
    targets: list[tuple[str, str]] = []
    errors: list[str] = []
    for operand in files or ["."]:
        path = path_of(ctx, operand)
        node = ctx.fs.resolve(path)
        if node is not None and node.is_dir and not spec.recursive:
            errors.append(f"grep: {operand}: Is a directory\n")
            continue
        found: list[tuple[str, str]] = []
        _walk(ctx.fs, path, operand if files else ".", ctx, found, errors)
        if not files:
            found = [(name[2:] if name.startswith("./") else name, text) for name, text in found]
        targets += found
    show_names = (spec.with_name is True) or (spec.with_name is None and multi)
    out: list[str] = []
    matched_any = False
    for name, text in targets:
        lines = text.splitlines()
        hits = []
        for number, line in enumerate(lines, 1):
            found = spec.search(line)
            if bool(found) != spec.invert:
                hits.append((number, line, found))
        if hits:
            matched_any = True
        if spec.list_files:
            if hits:
                out.append(name + "\n")
            continue
        if spec.list_missing:
            if not hits:
                out.append(name + "\n")
            continue
        if spec.quiet:
            continue
        prefix = f"{name}:" if show_names else ""
        if spec.count:
            out.append(f"{prefix}{len(hits)}\n")
            continue
        if hits and ("\0" in text or text.startswith("\x7fELF")):
            out.append(f"grep: {name}: binary file matches\n")
            continue
        for number, line, found in hits:
            if spec.only:
                out += [f"{prefix}{str(number) + ':' if spec.numbers else ''}{m}\n" for m in found if m]
            else:
                out.append(f"{prefix}{str(number) + ':' if spec.numbers else ''}{line}\n")
    if spec.quiet:
        return ("", "0" if matched_any else "1")
    err_text = "" if "s" in "".join(a[1:] for a in ctx.args if a.startswith("-") and not a.startswith("--")) else "".join(errors)
    status = "2" if errors and not matched_any else ("0" if matched_any else "1")
    if spec.list_missing:
        status = "0" if out else "1"
    return (err_text + "".join(out), status)


# ── comparing ───────────────────────────────────────────────────────────────

def _two_files(ctx, name: str):
    _flags, operands = split_args(ctx.args)
    if len(operands) < 2:
        return None, fail(f"{name}: missing operand after '{operands[-1] if operands else name}'\n"
                          f"{name}: Try '{name} --help' for more information.\n", "2")
    paths = [path_of(ctx, o) for o in operands[:2]]
    for operand, p in zip(operands[:2], paths):
        if not ctx.fs.exists(p):
            return None, fail(f"{name}: {operand}: No such file or directory\n", "2")
    return (operands[:2], paths), None


def diff(ctx):
    files, error = _two_files(ctx, "diff")
    if error:
        return error
    (n1, n2), (p1, p2) = files
    a, b = ctx.fs.cat(p1).splitlines(), ctx.fs.cat(p2).splitlines()
    flags, _ops = split_args(ctx.args)
    if a == b:
        return ok()
    if "q" in flags:
        return ("Files %s and %s differ\n" % (n1, n2), "1")
    if "u" in flags:
        t1, t2 = _stat_times(ctx.fs.resolve(p1)), _stat_times(ctx.fs.resolve(p2))
        lines = list(difflib.unified_diff(a, b, n1, n2, lineterm="", n=3))
        lines[0], lines[1] = f"--- {n1}\t{t1}", f"+++ {n2}\t{t2}"
        return ("\n".join(lines) + "\n", "1")
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b).get_opcodes():
        if tag == "equal":
            continue
        left = f"{i1 + 1}" if i2 - i1 <= 1 else f"{i1 + 1},{i2}"
        right = f"{j1 + 1}" if j2 - j1 <= 1 else f"{j1 + 1},{j2}"
        if tag == "replace":
            out.append(f"{left}c{right}")
            out += [f"< {l}" for l in a[i1:i2]] + ["---"] + [f"> {l}" for l in b[j1:j2]]
        elif tag == "delete":
            out.append(f"{left}d{j1}")
            out += [f"< {l}" for l in a[i1:i2]]
        else:
            out.append(f"{i1}a{right}")
            out += [f"> {l}" for l in b[j1:j2]]
    return ("\n".join(out) + "\n", "1")


def cmp(ctx):
    files, error = _two_files(ctx, "cmp")
    if error:
        return error
    (n1, n2), (p1, p2) = files
    a, b = ctx.fs.cat(p1), ctx.fs.cat(p2)
    if a == b:
        return ok()
    n = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    if n >= min(len(a), len(b)):
        short = n1 if len(a) < len(b) else n2
        return fail(f"cmp: EOF on {short} after byte {n}, line {a[:n].count(chr(10)) + 1}\n")
    return fail(f"{n1} {n2} differ: byte {n + 1}, line {a[:n].count(chr(10)) + 1}\n")


def comm(ctx):
    files, error = _two_files(ctx, "comm")
    if error:
        return error
    flags, _ops = split_args(ctx.args)
    (n1, n2), (p1, p2) = files
    a, b = sorted(ctx.fs.cat(p1).splitlines()), sorted(ctx.fs.cat(p2).splitlines())
    out = []
    for line in sorted(set(a) | set(b)):
        in_a, in_b = line in a, line in b
        col = 0 if in_a and not in_b else 1 if in_b and not in_a else 2
        if str(col + 1) in flags:
            continue
        shown = [c for c in range(3) if str(c + 1) not in flags]
        out.append("\t" * shown.index(col) + line)
    return ok("".join(l + "\n" for l in out))


# ── dumps ───────────────────────────────────────────────────────────────────

def _bytes_of(ctx, operands):
    if not operands:
        return b"", None
    path = path_of(ctx, operands[0])
    if not ctx.fs.is_file(path):
        return None, f"{ctx.base}: {operands[0]}: No such file or directory\n"
    return ctx.fs.cat(path).encode("utf-8", errors="replace"), None


def xxd(ctx):
    flags, operands = split_args([a for a in ctx.args])
    data, err = _bytes_of(ctx, [o for o in operands if not o.isdigit()])
    if err:
        return fail(err.replace("xxd:", "xxd:"))
    if "p" in flags:
        hexed = data.hex()
        return ok("".join(hexed[i:i + 60] + "\n" for i in range(0, len(hexed), 60)))
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        groups = " ".join(chunk[i:i + 2].hex() for i in range(0, len(chunk), 2))
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}: {groups:<39}  {text}")
    return ok("\n".join(lines) + ("\n" if lines else ""))


def hexdump(ctx):
    flags, operands = split_args(ctx.args)
    data, err = _bytes_of(ctx, operands)
    if err:
        return fail(err.replace("hexdump:", "hexdump:"))
    lines = []
    if "C" in flags:
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16]
            left = " ".join(f"{b:02x}" for b in chunk[:8])
            right = " ".join(f"{b:02x}" for b in chunk[8:])
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:08x}  {left:<23}  {right:<23}  |{text}|")
        lines.append(f"{len(data):08x}")
    else:
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16]
            words = [chunk[i:i + 2].ljust(2, b"\0") for i in range(0, len(chunk), 2)]
            lines.append(f"{off:07x} " + " ".join(f"{w[1]:02x}{w[0]:02x}" for w in words))
        lines.append(f"{len(data):07x}")
    return ok("\n".join(lines) + "\n")


def od(ctx):
    flags, operands = split_args(ctx.args)
    tfmt = next((a[2:] for a in ctx.args if a.startswith("-t")), "")
    data, err = _bytes_of(ctx, [o for o in operands if not o.startswith("x") and not o.startswith("c")] or [])
    if err:
        return fail(err.replace("hexdump", "od"))
    no_addr = "An" in flags or any(a == "-An" for a in ctx.args)
    mode = "c" if "c" in flags else "x1" if ("x1" in tfmt or "tx1" in "".join(ctx.args)) else "x" if "x" in flags else "b" if "b" in flags else "o"
    lines = []
    width = 16 if mode in ("c", "x1", "b") else 16
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        if mode == "c":
            cells = []
            for b in chunk:
                ch = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}.get(b)
                cells.append(f"{ch if ch else (chr(b) if 32 <= b < 127 else f'{b:03o}'):>4}")
            body = "".join(cells)
        elif mode == "x1":
            body = "".join(f" {b:02x}" for b in chunk)
        elif mode == "b":
            body = "".join(f" {b:03o}" for b in chunk)
        else:
            words = [int.from_bytes(chunk[i:i + 2].ljust(2, b"\0"), "little") for i in range(0, len(chunk), 2)]
            body = "".join(f" {w:06o}" if mode == "o" else f" {w:04x}" for w in words)
        lines.append(body if no_addr else f"{off:07o}{body}")
    lines.append(f"{len(data):07o}") if not no_addr else None
    return ok("\n".join(lines) + "\n")


# ── creating things ─────────────────────────────────────────────────────────

def mktemp(ctx):
    flags, operands = split_args(ctx.args)
    template = operands[0] if operands else "/tmp/tmp.XXXXXXXXXX"
    if "p" in flags and "--tmpdir" not in ctx.args and not operands:
        template = "/tmp/tmp.XXXXXXXXXX"
    if not template.startswith("/"):
        template = "/tmp/" + template if "t" in flags else template
    if "XXX" not in template:
        return fail(f"mktemp: too few X's in template ‘{template}’\n", "1")
    name = re.sub(r"X+$", lambda m: "".join(random.choices(string.ascii_letters + string.digits, k=len(m.group(0)))), template)
    path = path_of(ctx, name)
    if "u" not in flags:
        if "d" in flags:
            ctx.fs.mkdir(path, mode=0o700)
        else:
            ctx.fs.write_file(path, "", mode=0o600)
    return ok(name + "\n")


def install(ctx):
    args = list(ctx.args)
    mode, directory, operands = None, False, []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-m", "--mode") and i + 1 < len(args):
            mode = int(args[i + 1], 8)
            i += 2
            continue
        if a.startswith("--mode="):
            mode = int(a.split("=", 1)[1], 8)
        elif a in ("-o", "-g", "--owner", "--group") and i + 1 < len(args):
            i += 2
            continue
        elif a in ("-d", "--directory"):
            directory = True
        elif not a.startswith("-"):
            operands.append(a)
        i += 1
    if directory:
        for d in operands:
            ctx.fs.mkdir(path_of(ctx, d), parents=True)
            if mode is not None:
                ctx.fs.chmod(path_of(ctx, d), mode)
        return ok()
    if len(operands) < 2:
        return fail(f"install: missing destination file operand after '{operands[0] if operands else 'install'}'\n"
                    "Try 'install --help' for more information.\n")
    *sources, dest = operands
    dpath = path_of(ctx, dest)
    for src in sources:
        spath = path_of(ctx, src)
        if not ctx.fs.is_file(spath):
            return fail(f"install: cannot stat '{src}': No such file or directory\n")
        target = f"{dpath.rstrip('/')}/{posixpath.basename(spath)}" if ctx.fs.is_dir(dpath) else dpath
        node = ctx.fs.resolve(spath)
        ctx.fs.write_file(target, node.content, mode=mode if mode is not None else 0o755)
        if node.size is not None:
            ctx.fs.set_size(target, node.size)
    return ok()


def mkfifo(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail("mkfifo: missing operand\nTry 'mkfifo --help' for more information.\n")
    for o in operands:
        p = path_of(ctx, o)
        if ctx.fs.exists(p):
            return fail(f"mkfifo: cannot create fifo '{o}': File exists\n")
        ctx.fs.write_file(p, "", mode=0o010644)
    return ok()


def mknod(ctx):
    _flags, operands = split_args(ctx.args)
    if len(operands) < 2:
        return fail("mknod: missing operand\nTry 'mknod --help' for more information.\n")
    path, kind = path_of(ctx, operands[0]), operands[1]
    if kind == "p":
        ctx.fs.write_file(path, "", mode=0o010644)
    elif kind in ("c", "b", "u") and len(operands) >= 4 and operands[2].isdigit() and operands[3].isdigit():
        ctx.fs.mknod(path, "b" if kind == "b" else "c", int(operands[2]), int(operands[3]), 0o644)
    else:
        return fail(f"mknod: invalid device type ‘{kind}’\nTry 'mknod --help' for more information.\n")
    return ok()


def link(ctx):
    _flags, operands = split_args(ctx.args)
    if len(operands) != 2:
        return fail("link: missing operand\nTry 'link --help' for more information.\n")
    src = path_of(ctx, operands[0])
    if not ctx.fs.is_file(src):
        return fail(f"link: cannot create link '{operands[1]}' to '{operands[0]}': No such file or directory\n")
    ctx.fs.cp(src, path_of(ctx, operands[1]))
    return ok()


def unlink(ctx):
    _flags, operands = split_args(ctx.args)
    if not operands:
        return fail("unlink: missing operand\nTry 'unlink --help' for more information.\n")
    p = path_of(ctx, operands[0])
    if not ctx.fs.exists(p) and ctx.fs.readlink(p) is None:
        return fail(f"unlink: cannot unlink '{operands[0]}': No such file or directory\n")
    if not ctx.fs.rm(p):
        return fail(f"unlink: cannot unlink '{operands[0]}': Is a directory\n")
    return ok()


def truncate(ctx):
    args = list(ctx.args)
    size, operands = None, []
    i = 0
    while i < len(args):
        if args[i] in ("-s", "--size") and i + 1 < len(args):
            size = args[i + 1]
            i += 2
            continue
        if args[i].startswith("--size="):
            size = args[i].split("=", 1)[1]
        elif not args[i].startswith("-"):
            operands.append(args[i])
        i += 1
    if size is None or not operands:
        return fail("truncate: you must specify either '--reference' or '--size'\nTry 'truncate --help' for more information.\n")
    m = re.fullmatch(r"([+-]?)(\d+)([KMGkmg]?)", size)
    if not m:
        return fail(f"truncate: Invalid number: ‘{size}’\n")
    n = int(m.group(2)) * {"": 1, "k": 1024, "m": 1 << 20, "g": 1 << 30}[m.group(3).lower()]
    for o in operands:
        p = path_of(ctx, o)
        current = len(ctx.fs.cat(p)) if ctx.fs.is_file(p) else 0
        target = current + n if m.group(1) == "+" else max(current - n, 0) if m.group(1) == "-" else n
        if not ctx.fs.is_file(p):
            ctx.fs.write_file(p, "")
        if target <= 65536:
            body = ctx.fs.cat(p)
            ctx.fs.write_file(p, (body + "\0" * target)[:target])
        else:
            ctx.fs.write_file(p, "")
            ctx.fs.set_size(p, target)
    return ok()


def shred(ctx):
    flags, operands = split_args(ctx.args)
    for o in operands:
        p = path_of(ctx, o)
        if not ctx.fs.is_file(p):
            return fail(f"shred: {o}: failed to open for writing: No such file or directory\n")
        if "u" in flags:
            ctx.fs.rm(p)
    return ok()


def chgrp(ctx):
    flags, operands = split_args(ctx.args)
    if len(operands) < 2:
        return fail(f"chgrp: missing operand{' after ‘' + operands[0] + '’' if operands else ''}\nTry 'chgrp --help' for more information.\n")
    group, files = operands[0], operands[1:]
    gid = ctx.fs.groups.gid(group) if not group.isdigit() else int(group)
    if gid is None:
        return fail(f"chgrp: invalid group: ‘{group}’\nTry 'chgrp --help' for more information.\n")
    status, out = "0", ""
    for f in files:
        p = path_of(ctx, f)
        if not ctx.fs.exists(p):
            out += f"chgrp: cannot access '{f}': No such file or directory\n"
            status = "1"
        else:
            ctx.fs.chown(p, gid=gid)
    return (out, status)


# ── accounts ────────────────────────────────────────────────────────────────

def su(ctx):
    args = list(ctx.args)
    command, target = None, "root"
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-c", "--command") and i + 1 < len(args):
            command = args[i + 1]
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            i += 1
            continue
        target = a
        i += 1
    if ctx.fs.users.get(target) is None:
        return fail(f"su: user {target} does not exist or the user entry does not contain all the required fields\n")
    if command:
        return run_line(ctx, command)
    return ok()


def passwd(ctx):
    flags, operands = split_args(ctx.args)
    user = operands[0] if operands else "root"
    if ctx.fs.users.get(user) is None:
        return fail(f"passwd: user '{user}' does not exist\n")
    if "S" in flags:
        changed = persona.install_time()
        return ok(f"{user} P {changed:%m/%d/%Y} 0 99999 7 -1\n")
    return ok("New password: \nRetype new password: \npasswd: password updated successfully\n")


def chpasswd(ctx):
    return ok()


def adduser(ctx):
    flags, operands = split_args([a for a in ctx.args if not a.startswith("--")])
    name = operands[-1] if operands else None
    if not name:
        return fail("adduser: Only one or two names allowed.\n", "1")
    if ctx.fs.users.get(name) is not None:
        return fail(f"adduser: The user `{name}' already exists.\n")
    plan = run_line(ctx, f"useradd -m {name}")
    if plan.status != "0":
        return fail("adduser: Specify a login name that contains only letters, digits and dots.\n")
    user = ctx.fs.users.get(name)
    uid = user.uid if user else 1001
    out = (f"Adding user `{name}' ...\nAdding new group `{name}' ({uid}) ...\n"
           f"Adding new user `{name}' ({uid}) with group `{name}' ...\n"
           f"Creating home directory `/home/{name}' ...\nCopying files from `/etc/skel' ...\n")
    if "--disabled-password" not in ctx.args:
        out += "New password: "
    return ok(out)


COMMANDS = {
    "tar": tar, "gzip": compress, "gunzip": compress, "bzip2": compress, "bunzip2": compress,
    "xz": compress, "unxz": compress, "zcat": zcat, "less": pager, "more": pager, "nano": editor,
    "vi": editor, "view": editor, "man": man, "cat": cat_stdin, "md5sum": checksum, "sha1sum": checksum,
    "sha256sum": checksum, "sha512sum": checksum, "diff": diff, "cmp": cmp, "comm": comm, "xxd": xxd,
    "hexdump": hexdump, "od": od, "mktemp": mktemp, "install": install, "mkfifo": mkfifo,
    "mknod": mknod, "link": link, "unlink": unlink, "truncate": truncate, "shred": shred,
    "grep": grep, "egrep": grep, "fgrep": grep, "chgrp": chgrp, "su": su, "passwd": passwd, "chpasswd": chpasswd, "adduser": adduser,
}
