import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response
from shared.session_state import get_state, drop_state
from shared.shell import parse_args

SID = "var-expansion-test"


def run(cmd):
    state = get_state(SID, "root")
    return decide_response(
        "ssh", SID, cmd, {"args": parse_args(cmd)}, state.fs,
        username="root", shell_state=state.shell,
    )


# Bare `VAR=value` (no command) used to be treated as an unknown command
# ("bash: VAR=hello: command not found"). Real bash just sets it, silently.
r = run("VAR=hello")
assert r.status == "0" and r.content == "", (r.status, r.content)
print("✓ bare VAR=value assignment succeeds silently")

# `$VAR`/`${VAR}` used to be printed back literally everywhere.
r = run("echo $VAR")
assert r.content == "hello", r.content
print("✓ $VAR expands to the value just assigned")

r = run("echo ${VAR}")
assert r.content == "hello", r.content
print("✓ ${VAR} (braced form) also expands")

# `FOO=bar some_command args` -- the assignment is consumed and the
# command still runs normally.
r = run("X=world echo hi")
assert r.content == "hi", r.content
r2 = run("echo $X")
assert r2.content == "world", r2.content
print("✓ a leading assignment in front of a command still runs the command, and persists")

# The right-hand side of an assignment must expand against the CURRENT
# env before overwriting it -- otherwise a PATH-hijack/persistence
# one-liner ("PATH=/tmp:$PATH") would literally set the variable to the
# text "$PATH" instead of prepending to the real old value.
r = run("echo $PATH")
old_path = r.content
r = run("PATH=/tmp:$PATH")
assert r.status == "0" and r.content == "", r
r2 = run("echo $PATH")
assert r2.content == f"/tmp:{old_path}", r2.content
print("✓ PATH=/tmp:$PATH expands the old value instead of setting it to literal text")

# An unset variable expands to an empty string, not left as literal text.
r = run("echo [$DOES_NOT_EXIST]")
assert r.content == "[]", r.content
print("✓ an unset variable expands to empty, not to literal $NAME")

# export integrates with the same session environment.
run("export FOO=bar")
r = run("echo $FOO")
assert r.content == "bar", r.content
print("✓ export'd variables are visible to $VAR expansion")

# Persists across a `;`-chained line within the same session.
r = run("VAR2=chained; echo $VAR2")
assert r.content == "chained", r.content
print("✓ assignment persists across a ; within the same line")

# $(...) / backticks were a separate feature, not yet implemented when
# this test was first written -- now covered by test_command_substitution.py.
r = run("echo $(whoami)")
assert r.content == "root", r.content
print("✓ $(...) command substitution now actually runs (see test_command_substitution.py)")

drop_state(SID)
print("All variable-expansion tests passed.")
