"""The fake host's timeline must agree with itself (uptime, logins, logs, files)."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared import persona
from shared.filesystem import FakeFilesystem
from shared.response_engine import decide_response
from shared.session_state import get_state


def run(session, line):
    return decide_response("ssh", session, line, {"args": line.split()[1:]}).content


def test_last_login_is_after_boot_and_before_now():
    login = persona.last_login()
    assert persona.boot_time() < login.start < persona.now()
    assert persona.install_time() < persona.previous_boot_time() < persona.boot_time()


def test_banner_last_login_matches_last_output():
    from shared.shell import POST_LOGIN_BANNER

    stamp = persona.ctime_stamp(persona.last_login().start)
    assert f"Last login: {stamp} from {persona.last_login().ip}" in POST_LOGIN_BANNER
    last = run("tl-1", "last")
    day = persona.last_login().start
    assert f"{day:%a %b} {day.day:2d} {day:%H:%M}" in last


def test_uptime_matches_boot_time():
    line = run("tl-2", "uptime")
    assert re.match(r"^ \d\d:\d\d:\d\d up 11 days, +\d+:\d\d,  1 user,  load average: ", line)
    assert "still running" in run("tl-2", "last")


def test_who_w_last_show_the_connecting_client():
    state = get_state("tl-3")
    state.shell.login_ip = "203.0.113.9"
    assert "(203.0.113.9)" in run("tl-3", "who")
    assert "203.0.113.9" in run("tl-3", "w")
    assert run("tl-3", "last").splitlines()[0].startswith("root")
    assert "203.0.113.9" in run("tl-3", "last").splitlines()[0]


def test_own_login_is_recorded_in_auth_log():
    tail = run("tl-4", "tail -n 3 /var/log/auth.log")
    assert "Accepted password for root" in tail and persona.hostname() in tail


def test_stat_has_device_inode_birth_and_distinct_nanoseconds():
    out = FakeFilesystem().stat("/etc/passwd")
    assert "Device:" in out and "Inode:" in out and "Links:" in out
    assert " Birth: -" not in out
    nanos = re.findall(r"\.(\d{9}) \+0000", out)
    assert len(nanos) == 4 and len(set(nanos)) == 4
    stamps = dict(re.findall(r"^(Access|Modify|Change| Birth): (.*)$", out, re.M))
    assert stamps[" Birth"] <= stamps["Modify"] <= stamps["Change"]


def test_ls_long_alignment_and_dates():
    out = FakeFilesystem().ls_long("/etc", show_all=True)
    lines = out.splitlines()
    assert lines[0].startswith("total ") and lines[1].endswith(" .") and lines[2].endswith(" ..")
    assert all("root root" in line for line in lines[1:])      # no padded owner columns
    assert re.search(r" [A-Z][a-z]{2}  \d ", out) or re.search(r" [A-Z][a-z]{2} \d\d ", out)
    assert any(re.search(r" [A-Z][a-z]{2} [ \d]\d  20\d\d ", line) for line in lines)  # old files show a year


def test_ls_orders_like_en_us_locale():
    names = FakeFilesystem().ls("/root")
    assert names == sorted(names, key=lambda n: (n.lstrip(".").lower(), n))
    assert names.index(".bashrc") < names.index(".profile")
