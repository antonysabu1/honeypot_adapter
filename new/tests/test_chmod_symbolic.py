import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem
from shared.shell import parse_args

fs = FakeFilesystem()
fs.write_file("/root/README", "fixture\n")


def run(cmd, session="t1"):
    return decide_response("ssh", session, cmd, {"args": parse_args(cmd)}, fs)


def mode_of(path):
    return fs._resolve(path).mode


# `chmod +x file` is the single most common real-world invocation -- the
# step every "wget payload; chmod +x payload; ./payload" attack chain
# relies on. It used to fail outright: only octal mode was accepted.
r = run("chmod +x /root/README")
assert r.status == "0", r.content
assert mode_of("/root/README") & 0o111 == 0o111
print("✓ chmod +x (the wget-then-run chain) now works")

r = run("chmod -x /root/README")
assert r.status == "0"
assert mode_of("/root/README") & 0o111 == 0
print("✓ chmod -x removes execute")

# `chmod u+s` / `+s` -- the classic SUID-backdoor privesc probe.
run("chmod 755 /root/README")
r = run("chmod u+s /root/README")
assert r.status == "0"
assert mode_of("/root/README") & 0o4000
print("✓ chmod u+s sets the setuid bit")

# The bit must actually be visible in `ls -la`, the way an attacker
# checking "did my SUID backdoor take" would look for it.
r = run("ls -la /root/README")
assert "-rws" in r.content, r.content
print("✓ ls -la displays the setuid bit (rws), not a plain rwx")

r = run("chmod go-w /root/README")
assert r.status == "0"
assert mode_of("/root/README") & 0o022 == 0
print("✓ chmod go-w clears group/other write")

r = run("chmod a+rwx /root/README")
assert r.status == "0"
assert mode_of("/root/README") & 0o777 == 0o777
print("✓ chmod a+rwx sets rwx for everyone")

# Numeric mode must still work exactly as before.
r = run("chmod 644 /root/README")
assert r.status == "0"
assert mode_of("/root/README") & 0o777 == 0o644
print("✓ numeric mode unaffected")

# Genuinely invalid syntax is still rejected, not silently accepted.
r = run("chmod +q /root/README")
assert r.status == "1" and "invalid mode" in r.content
print("✓ invalid symbolic mode still rejected")

print("All chmod symbolic-mode tests passed.")
