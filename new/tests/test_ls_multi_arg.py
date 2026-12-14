import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem
from shared.shell import parse_args

fs = FakeFilesystem()


def run(cmd):
    return decide_response("ssh", "t1", cmd, {"args": parse_args(cmd)}, fs)


# `ls` previously only ever looked at its first path argument. Noticed
# right after glob expansion shipped: `ls /bin/b*` resolved the glob
# correctly but then only showed one of several real matches.
r = run("ls /bin/bash /bin/base64")
assert r.status == "0"
assert r.content == "/bin/bash\n/bin/base64\n", r.content
print("✓ multiple file operands are all listed, in the order given")

r = run("ls /bin/b*")
assert r.status == "0"
for name in ("bash", "base64", "bash-completion", "busybox"):
    assert name in r.content, r.content
print("✓ a glob that expands to several files shows all of them")

# Mixing files and a directory: bash lists files first, then each
# directory under its own "name:" header.
r = run("ls /etc/hostname /root")
assert r.status == "0"
assert r.content.startswith("/etc/hostname\n\nroot:\n") or r.content.startswith("/etc/hostname\n\n/root:\n")
print("✓ mixed files + directory get the files-then-headers layout")

# A missing operand among several others doesn't abort the whole
# command -- bash reports it and keeps listing the rest.
r = run("ls /etc/hostname /nope/missing")
assert r.status == "2"
assert "/etc/hostname" in r.content
assert "cannot access '/nope/missing'" in r.content
print("✓ one missing operand among several reports an error but keeps going")

# Single-operand behavior (the original implementation) must be exactly
# unchanged.
r = run("ls /etc/hostname")
assert r.content == "/etc/hostname\n"
print("✓ single-operand ls is byte-for-byte unchanged")

print("All ls multi-arg tests passed.")
