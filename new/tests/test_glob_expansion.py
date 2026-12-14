import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem
from shared.shell import parse_args

fs = FakeFilesystem()


def run(cmd):
    return decide_response("ssh", "t1", cmd, {"args": parse_args(cmd)}, fs)


# `*`/`?`/`[...]` were never expanded anywhere -- found live during a
# red-team pass: `rm -rf /var/log/*` "succeeded" but deleted nothing,
# because the shell never turned `*` into the directory's real contents.
assert set(fs.ls("/var/log")) == {"auth.log", "dmesg", "syslog"}
r = run("rm -rf /var/log/*")
assert r.status == "0"
assert fs.ls("/var/log") == [], fs.ls("/var/log")
print("✓ rm -rf /var/log/* actually clears the directory now")

# `?` matches exactly one character.
r = run("cat /etc/pass?d")
assert r.status == "0" and "root:x:0:0" in r.content, r.content
print("✓ ? wildcard works (/etc/pass?d -> /etc/passwd)")

# `[...]` bracket expressions.
r = run("ls /etc/hos[tx]*")
assert "hosts" in r.content or "hostname" in r.content, r.content
print("✓ [seq] bracket expressions work")

# A pattern that matches nothing passes through literally, exactly like
# real bash (no error, no silent swallow -- the command sees the literal
# pattern and fails its own normal way).
r = run("cat /tmp/nope-*-xyz")
assert "/tmp/nope-*-xyz" in r.content
print("✓ a non-matching glob passes through literally, not silently dropped")

# A plain '*' does not pick up dotfiles, matching real bash's default
# (no -dotglob).
run("echo marker > /root/.secret_dotfile")
r = run("ls /root/*")
assert ".secret_dotfile" not in r.content
print("✓ bare * does not match dotfiles")

# An argument with no glob characters at all is passed through untouched.
r = run("cat /etc/hostname")
assert r.status == "0" and "honeypot" in r.content
print("✓ non-glob arguments are unaffected")

print("All glob-expansion tests passed.")
