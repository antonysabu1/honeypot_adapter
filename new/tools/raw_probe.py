"""Send a canned set of commands to a running honeypot and print the raw bytes.

    python tools/raw_probe.py HOST PORT [USER] [PASSWORD] [--set NAME]

Sets: basic, persistence, recon, sysinfo (default: basic).
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.ssh_probe import probe_shell

COMMAND_SETS = {
    "basic": ["whoami", "wc -l /etc/passwd", "ps aux", "history", "ifconfig"],
    "persistence": [
        "ps aux | wc -l", "wc -l /etc/passwd", "touch /tmp/marker.txt",
        "ls /tmp", "cat /tmp/marker.txt", "find /tmp -name marker.txt",
    ],
    "recon": [
        "uname -a", "cat /proc/version", "env", "sudo -l", "crontab -l",
        "netstat -tuln", "ss -tuln", "who", "last", "uptime", "df -h", "mount",
        "lscpu", "cat /sys/class/dmi/id/product_name",
        "cat /proc/cpuinfo | grep hypervisor", "dmesg | tail -5",
        "which python3", "which gcc", "arp -a", "route -n", "cat /etc/shadow",
        "sudo whoami",
    ],
    "sysinfo": [
        "cat /etc/machine-id", "free -h", "cat /proc/meminfo", "hostname",
        "groups", "w", "cat /etc/issue", "type ls", "alias",
    ],
}


async def main(args) -> None:
    async with probe_shell(args.host, args.port, args.user, args.password) as sh:
        banner = await sh.drain(0.5)
        print("BANNER:")
        print(repr(banner))
        print("")
        for cmd in COMMAND_SETS[args.set]:
            sh.send((cmd + "\r").encode())
            out = await sh.drain(0.6)
            print("CMD:", cmd)
            print("RAW:", repr(out))
            print("-" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("user", nargs="?", default="root")
    parser.add_argument("password", nargs="?", default="pass")
    parser.add_argument("--set", choices=sorted(COMMAND_SETS), default="basic")
    asyncio.run(main(parser.parse_args()))
