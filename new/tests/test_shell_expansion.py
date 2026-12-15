"""$$, $?, $RANDOM and $((...)) must behave like bash, not fall through to 'command not found'."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared.response_engine import decide_response
from shared.session_state import get_state
from shared.shell import parse_args


def run(session, line):
    return decide_response("ssh", session, line, {"args": parse_args(line)})


def out(session, line):
    return run(session, line).content


def test_arithmetic_expansion():
    assert out("ex-1", "echo $((6*7*305))") == "12810"
    assert out("ex-1", "echo $((2**10)) $((7/2)) $((-7/2)) $((-7%3)) $((1<<4)) $((5>3)) $((010))") == "1024 3 -3 -1 16 1 8"
    assert out("ex-1", "echo $(( (1+2) * 3 ))") == "9"


def test_arithmetic_uses_shell_variables():
    assert out("ex-2", "x=5; echo $((x*2+1)) $(( $x + 1 ))") == "11 6"
    assert out("ex-2", "echo $((unset_var + 4))") == "4"


def test_arithmetic_errors_look_like_bash():
    plan = run("ex-3", "echo $((1/0))")
    assert plan.content == 'bash: 1/0: division by 0 (error token is "0")\n' and plan.status == "1"
    assert "syntax error" in out("ex-3", "echo $((1+))")


def test_arithmetic_is_not_eval():
    # Anything that is not plain integer arithmetic must not execute.
    assert "uid=" not in out("ex-4", "echo $((__import__('os').system('id')))")
    # A huge exponent is refused rather than computed.
    assert "command not found" in out("ex-4", "echo $((9**9**9))")


def test_pid_is_numeric_stable_and_matches_the_shell_state():
    state = get_state("ex-5").shell
    first = out("ex-5", "echo $$")
    assert first == str(state.shell_pid) == out("ex-5", "echo $$")
    assert int(out("ex-5", "echo $PPID")) == state.sshd_pid < state.shell_pid


def test_exit_status_variable():
    assert out("ex-7", "echo $?") == "0"
    run("ex-7", "nosuchcommand")
    assert out("ex-7", "echo $?") == "127"
    assert out("ex-7", "echo $?") == "0"


def test_random_and_hostname_variables():
    values = {int(out("ex-8", "echo $RANDOM")) for _ in range(8)}
    assert len(values) > 1 and all(0 <= v < 32768 for v in values)
    assert out("ex-8", "echo $HOSTNAME") == "web01"
    assert out("ex-8", "echo $UID $EUID") == "0 0"


def test_awk_field_references_are_left_alone():
    # `$0`, `$1`, `$#` and `$@` appear inside awk/sed programs and must not be expanded.
    assert out("ex-9", "echo $0 $1 $#") == "$0 $1 $#"
