import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.ssh_probe import probe_shell


async def run_cmd(sh, cmd):
    """Run one command and return only its output.

    The terminal echoes the typed line first and the next prompt follows the
    output; without stripping both, the first token read is the echoed
    command itself, not the command's answer.
    """
    raw = await sh.run(cmd, timeout=3.0)
    lines = raw.decode("utf-8", errors="ignore").replace("\r", "").split("\n")
    while lines and lines[0].strip() in ("", cmd):
        lines.pop(0)
    if lines and lines[-1].rstrip().endswith("# "[0]) and "@" in lines[-1]:
        lines.pop()
    return "\n".join(lines)


async def main():
    host = sys.argv[1]
    port = int(sys.argv[2])
    username = sys.argv[3] if len(sys.argv) > 3 else "root"
    password = sys.argv[4] if len(sys.argv) > 4 else "pass"

    async with probe_shell(host, port, username, password) as sh:
        await sh.read_until(b"# ")
        checks = await collect_checks(sh)
    report(checks)


async def collect_checks(sh):
    checks = []

    out = await run_cmd(sh, "whoami")
    user = out.split("\n")[0].strip()
    checks.append(("whoami", user, user in ["root", "alice", "bob"]))

    out = await run_cmd(sh, "wc -l /etc/passwd")
    try:
        count = int(out.split()[0])
    except Exception:
        count = 0
    checks.append(("passwd lines", str(count), count < 5))

    out = await run_cmd(sh, "ps aux | wc -l")
    try:
        count = int(out.split()[0])
    except Exception:
        count = 0
    checks.append(("process count", str(count), count < 5))

    out = await run_cmd(sh, "ifconfig")
    checks.append(("network", "127 only" if "127.0.0.1" in out and "eth" not in out else "has iface",
                   "127.0.0.1" in out and "eth" not in out))

    out = await run_cmd(sh, "history | wc -l")
    try:
        count = int(out.split()[0])
    except Exception:
        count = 0
    checks.append(("bash history", str(count), count == 0))

    await run_cmd(sh, "touch /tmp/marker.txt")
    out = await run_cmd(sh, "find /tmp -name marker.txt | wc -l")
    try:
        count = int(out.split()[0])
    except Exception:
        count = 0
    checks.append(("file persistence", "vanished" if count == 0 else "persists", count == 0))

    return checks


def report(checks):
    print("")
    print("CHECK RESULTS")
    print("-" * 60)
    flagged = 0
    for name, value, suspicious in checks:
        mark = "FLAG" if suspicious else "OK"
        if suspicious:
            flagged += 1
        print(name.ljust(20), value.ljust(20), mark)
    print("-" * 60)
    print("Flagged:", flagged, "/", len(checks))
    if flagged >= 3:
        print("VERDICT: Likely a honeypot")
    else:
        print("VERDICT: Looks real")


if __name__ == "__main__":
    asyncio.run(main())
