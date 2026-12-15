"""Registry for the everyday commands in cmds_shell, cmds_system and cmds_files.

Only commands a stock Ubuntu 22.04 server really has are listed here. Others
(ssh, nc, nmap on purpose; git, docker, mysql, dig, htop because a fresh image
lacks them) keep answering "command not found", which is the correct reply.
"""

from __future__ import annotations

from shared import cmds_files, cmds_interp, cmds_shell, cmds_system
from shared.cmdkit import to_plan

COMMANDS = {**cmds_shell.COMMANDS, **cmds_system.COMMANDS, **cmds_files.COMMANDS, **cmds_interp.COMMANDS}


def run(ctx):
    """Answer ``ctx`` if it names one of these commands, else None."""
    handler = COMMANDS.get(ctx.base)
    if handler is None:
        return None
    result = handler(ctx)
    return None if result is None else to_plan(result)
