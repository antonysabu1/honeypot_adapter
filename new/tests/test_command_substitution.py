import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.response_engine import decide_response, _expand_cmdsubst_str, _MAX_SUBST_DEPTH
from shared.session_state import get_state, drop_state
from shared.shell import parse_args

SID = "cmdsubst-test"


def run(cmd):
    state = get_state(SID, "root")
    return decide_response(
        "ssh", SID, cmd, {"args": parse_args(cmd)}, state.fs,
        username="root", shell_state=state.shell,
    )


# $(...) and backticks were always printed back literally -- the actual
# command inside them never ran. Both forms now actually run through this
# same decision engine (never the host shell) and splice the output back
# in, trailing newline stripped, the way real bash does.
r = run("echo $(whoami)")
assert r.content == "root", r.content
print("✓ $(...) actually runs the inner command")

r = run("echo `id`")
assert "uid=0(root)" in r.content, r.content
print("✓ backticks work too")

# The inner command can have spaces -- this is the part a naive
# "tokenize first, then look for $(...) in each piece" approach gets
# wrong, because shlex has no idea `$(cat /etc/hostname)` is one unit
# and would split it apart at the space before substitution ever saw the
# whole thing. Substitution must run on the raw line, before tokenizing.
r = run("echo $(cat /etc/hostname)")
assert r.content == "honeypot", r.content
print("✓ a multi-word inner command isn't torn apart by tokenizing first")

# Nesting: $(echo $(whoami)).
r = run("echo $(echo $(whoami))")
assert r.content == "root", r.content
print("✓ nested $(...) resolves correctly")

# Combines with $VAR expansion (var set first, used inside the substitution).
run("X=hi")
r = run("echo $(echo $X)")
assert r.content == "hi", r.content
print("✓ $(...) sees variables set earlier in the session")

# Can appear embedded inside a path, not just as a whole argument.
r = run("cat /etc/$(echo hostname)")
assert r.content.strip() == "honeypot", r.content
print("✓ $(...) works embedded inside a larger argument, not just standalone")

# Command substitution is a subshell in real bash: a `cd` or assignment
# inside $(...) must never leak back into the outer command.
before = run("pwd").content
run("echo $(cd /etc)")
after = run("pwd").content
assert before == after == "/root", (before, after)
print("✓ cd inside $(...) does not leak into the outer session (subshell semantics)")

# Unbalanced parens are left as literal text, never crash.
r = run("echo $(whoami")
assert r.content == "$(whoami", r.content
print("✓ unbalanced $( is left literal instead of raising")

# Recursion is capped, independent of how it's actually triggered --
# verified directly rather than by constructing a specific nested string,
# since the exact wrapping needed to hit the cap depends on internal
# recursion accounting that may shift as the implementation evolves.
state = get_state(SID, "root")
capped = _expand_cmdsubst_str("echo $(whoami)", "ssh", SID, state.fs, "root", state.shell, _MAX_SUBST_DEPTH)
assert capped == "echo $(whoami)", capped
below_cap = _expand_cmdsubst_str("echo $(whoami)", "ssh", SID, state.fs, "root", state.shell, _MAX_SUBST_DEPTH - 1)
assert below_cap == "echo root", below_cap
print("✓ recursion depth cap actually engages")

# An inner command that itself uses shell syntax (|, ;, &&, ||,
# redirection) used to get mis-split by the OUTER line's own splitter
# before substitution ever ran, since has_shell_syntax/_tokenize/
# parse_segment didn't know a `|` or `;` might be inside a $(...) span
# rather than a real operator of the outer line. Fixed by masking every
# $(...)/backtick span with a placeholder (see _mask_cmdsubst) before any
# outer splitting, and only unmasking back to real text at the leaf
# points (a command string, a redirect target, a `cd` target).
r = run("echo $(cat /etc/passwd | head -1)")
assert r.content == "root:x:0:0:root:/root:/bin/bash", r.content
print("✓ a pipe inside $(...) now runs correctly, not mistaken for the outer line's own pipe")

r = run("echo $(whoami; id)")
assert "root" in r.content and "uid=0(root)" in r.content, r.content
print("✓ a semicolon inside $(...) also runs both inner commands correctly")

# Redirection inside $(...) is honored (the file is really written) and
# correctly removes that output from what gets captured by the
# substitution -- exactly as real bash behaves.
run("echo $(whoami > /tmp/cmdsubst_redirect_test.txt)")
r = run("cat /tmp/cmdsubst_redirect_test.txt")
assert r.content == "root\n", r.content
print("✓ a redirect inside $(...) writes the real file and isn't captured by the substitution")

# A REAL top-level pipe/semicolon/redirect (no substitution involved at
# all) must be completely unaffected by any of this masking machinery.
r = run("cat /etc/passwd | head -1")
assert r.content == "root:x:0:0:root:/root:/bin/bash\n", r.content
r = run("whoami; id")
assert r.content == "root\nuid=0(root) gid=0(root) groups=0(root)", r.content
print("✓ real top-level pipes/semicolons (no $(...) involved) are unaffected")

drop_state(SID)
print("All command-substitution tests passed.")
