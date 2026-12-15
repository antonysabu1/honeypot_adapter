import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem
from shared.shell import parse_args, resolve_cd

fs = FakeFilesystem()


def run(cmd):
    return decide_response("ssh", "t1", cmd, {"args": parse_args(cmd)}, fs)


# `~` was never expanded anywhere -- every command treated it as a literal
# character, so `cat ~/.bashrc`, `ls ~`, `cd ~` all looked for a path
# literally containing "~" instead of the home directory. Extremely common
# in both legitimate admin and attacker usage.
r = run("cat ~/.bashrc")
assert r.status == "0" and "executed by bash" in r.content, r.content
print("✓ cat ~/.bashrc expands to /root/.bashrc")

run("touch /root/notes.txt")
r = run("ls ~")
assert r.status == "0" and "notes.txt" in r.content, r.content
print("✓ ls ~ expands to /root")

cd = resolve_cd("~", "/etc", fs)
assert cd.ok and cd.cwd == "/root", cd
print("✓ cd ~ expands to /root")

cd2 = resolve_cd("~/.ssh", "/etc", fs)
assert cd2.ok and cd2.cwd == "/root/.ssh", cd2
print("✓ cd ~/.ssh expands to /root/.ssh")

# A plain `cd` with no argument still defaults to /root, unaffected.
cd3 = resolve_cd("", "/etc", fs)
assert cd3.ok and cd3.cwd == "/root", cd3
print("✓ bare cd (no arg) still defaults to /root")

# A literal tilde elsewhere in a path (not a leading ~ or ~/) is untouched.
r = run("ls /tmp/not~a~home")
assert "/tmp/not~a~home" in r.content or r.status != "0"
print("✓ a non-leading ~ is left alone")

print("All tilde-expansion tests passed.")
