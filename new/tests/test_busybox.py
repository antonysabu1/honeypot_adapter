import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem

fs = FakeFilesystem()

# The Mirai-family loader's probe: `/bin/busybox ECCHI` (ECCHI is not a real
# applet). A real BusyBox answers with its own "applet not found" wording,
# not a shell-level "command not found" -- getting this wrong is a known
# honeypot tell that makes bots disconnect before dropping a payload.
r = decide_response("telnet", "bb-1", "/bin/busybox ECCHI", {"args": ["ECCHI"]}, fs)
assert r.response_type != "command_not_found"
assert r.content == "ECCHI: applet not found\n"
assert r.status == "1"
print("✓ /bin/busybox ECCHI answered as real BusyBox would, not command_not_found")

# Same probe via the bare name (some loaders use $PATH instead of the
# absolute path).
r = decide_response("telnet", "bb-2", "busybox ECCHI", {"args": ["ECCHI"]}, fs)
assert r.content == "ECCHI: applet not found\n"
print("✓ bare `busybox ECCHI` matches too")

# A recognised applet is answered by the same handler that already
# emulates it as a bare command -- `busybox ls` behaves like `ls`.
r_direct = decide_response("telnet", "bb-3a", "ls", {"args": []}, fs)
r_busybox = decide_response("telnet", "bb-3b", "/bin/busybox ls", {"args": ["ls"]}, fs)
assert r_busybox.response_type == r_direct.response_type == "directory_listing"
assert r_busybox.content == r_direct.content
print("✓ /bin/busybox ls delegates to the real ls handler")

# Bare `busybox` (no args) prints a plausible version/usage banner, not
# command_not_found -- part of the same fingerprint surface.
r = decide_response("telnet", "bb-4", "/bin/busybox", {"args": []}, fs)
assert r.status == "0"
assert "BusyBox" in r.content
print("✓ bare busybox shows a version/usage banner")

# which/ls see the binary that now backs all of this.
r = decide_response("telnet", "bb-5", "which busybox", {"args": ["busybox"]}, fs)
assert r.content.strip() == "/usr/bin/busybox"
print("✓ which busybox finds /usr/bin/busybox")

print("All busybox/Mirai-handshake tests passed.")
