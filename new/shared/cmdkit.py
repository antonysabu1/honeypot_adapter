"""Helpers shared by the everyday-command modules (cmds_shell, cmds_system, cmds_files).

A handler takes the engine's command context and returns ``(text, status)`` or
``(text, status, response_type)``. Nothing here touches the host: commands read
and write the fake filesystem and run other commands through the same engine.
"""

from __future__ import annotations

import threading
from typing import Callable

MAX_NESTING = 4

_local = threading.local()


def depth() -> int:
    return getattr(_local, "depth", 0)


class Nested:
    """Bounds how deep `sh -c 'sh -c ...'` / `eval` / `source` may recurse."""

    def __enter__(self) -> int:
        _local.depth = depth() + 1
        return _local.depth

    def __exit__(self, *_exc) -> None:
        _local.depth = depth() - 1


def ok(text: str = "") -> tuple[str, str]:
    return text, "0"


def fail(text: str, status: str = "1") -> tuple[str, str]:
    return text, status


def split_args(args: list[str]) -> tuple[str, list[str]]:
    """(all short-flag letters joined, operands). `--long` options are dropped."""
    flags, operands = "", []
    for a in args:
        if a == "--":
            continue
        if a.startswith("--"):
            continue
        if a.startswith("-") and len(a) > 1:
            flags += a[1:]
        else:
            operands.append(a)
    return flags, operands


def path_of(ctx, operand: str) -> str:
    from shared.response_engine import _resolve_path
    return _resolve_path(operand, ctx.cwd)


def run_line(ctx, line: str):
    """Run ``line`` through the engine as this session's shell would; returns a plan."""
    from shared.response_engine import ResponsePlan, decide_line

    if depth() >= MAX_NESTING:
        return ResponsePlan("command_output", "bash: maximum nesting level exceeded\n", "1")
    state = ctx.shell_state
    previous = state.interactive if state is not None else True
    if state is not None:
        state.interactive = False          # a script or `bash -c` is not an interactive shell
    try:
        with Nested():
            plan, _cwd = decide_line(
                ctx.protocol, ctx.session_id, line,
                {"cwd": state.cwd if state else ctx.cwd, "interactive": False},
                ctx.fs, username=ctx.username, shell_state=state,
            )
    finally:
        if state is not None:
            state.interactive = previous
    return plan


def run_script(ctx, text: str, *, shell_name: str = "bash"):
    """Run a script's lines in order (a piped dropper, `bash file`, `source file`).

    Every command goes through the simulated shell, so a downloaded installer
    is *answered* line by line and each step is observable, never executed.
    """
    from shared.response_engine import ResponsePlan

    out: list[str] = []
    status = "0"
    for raw in text.splitlines()[:300]:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "exit" or line.startswith("exit "):
            parts = line.split()
            status = parts[1] if len(parts) > 1 and parts[1].isdigit() else status
            break
        plan = run_line(ctx, line)
        if plan.response_type == "session_end":
            return plan
        if plan.content:
            out.append(plan.content.rstrip("\n"))
        status = plan.status
    text_out = "\n".join(out)
    if shell_name in ("sh", "dash"):
        text_out = _dash_wording(text_out)
    return ResponsePlan("command_output", text_out + ("\n" if text_out else ""), status)


def _dash_wording(text: str) -> str:
    """`sh` is dash on Ubuntu: its errors read `sh: 1: foo: not found`."""
    import re
    return re.sub(r"^bash: line \d+: ([^:]+): command not found$", r"sh: 1: \1: not found", text, flags=re.M)


def to_plan(result, default_type: str = "command_output"):
    from shared.response_engine import ResponsePlan

    if isinstance(result, ResponsePlan):
        return result
    if len(result) == 3:
        return ResponsePlan(result[2], result[0], result[1])
    return ResponsePlan(default_type, result[0], result[1])


Handler = Callable[..., object]
