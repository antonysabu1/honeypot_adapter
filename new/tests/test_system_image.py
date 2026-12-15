"""Files and processes that every real Linux box has (each was a one-command honeypot tell)."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared import hostkeys, persona
from shared.filesystem import FakeFilesystem
from shared.response_engine import decide_response
from shared.session_state import get_state
from shared.shell import parse_args


def run(session, line):
    return decide_response("ssh", session, line, {"args": parse_args(line)})


def out(session, line):
    return run(session, line).content


def test_proc_files_the_report_probed_exist():
    for path in ("/proc/self/exe", "/proc/1/cmdline", "/proc/self/cgroup", "/proc/self/status"):
        plan = run("si-1", f"ls -l {path}")
        assert plan.status == "0", (path, plan.content)
    assert out("si-1", "cat /proc/1/cmdline").strip("\0 \n") == "/sbin/init"
    assert out("si-1", "cat /proc/self/cgroup").startswith("0::/")


def test_proc_self_is_the_running_command_not_the_shell():
    assert out("si-2", "cat /proc/self/cmdline").replace("\0", " ").split()[0] == "cat"
    shell_pid = out("si-2", "echo $$")
    assert out("si-2", "readlink /proc/self") != shell_pid
    assert out("si-2", "readlink /proc/self/exe").strip().endswith("/readlink")


def test_ps_and_proc_agree():
    get_state("si-3")
    table = out("si-3", "ps -e").splitlines()[1:]
    pids = {line.split()[0] for line in table}
    ps_itself = table[-1].split()[0]          # the process ps shows for itself exits with it
    listed = set(out("si-3", "ls /proc").split())
    assert pids - {ps_itself} <= listed
    assert ps_itself not in listed
    shell_pid = out("si-3", "echo $$")
    assert shell_pid in pids and shell_pid in listed
    assert out("si-3", f"cat /proc/{shell_pid}/cmdline").strip("\0") == "-bash"


def test_ps_aux_matches_a_real_server():
    text = out("si-4", "ps aux")
    lines = text.splitlines()
    assert lines[0].startswith("USER         PID %CPU %MEM")
    assert any("/sbin/init" in l for l in lines) and any("[kthreadd]" in l for l in lines)
    assert any("sshd: root@pts/0" in l for l in lines)
    assert not any("splash" in l for l in lines)
    assert out("si-4", "ps").splitlines()[1].split()[-1] == "bash"


def test_dev_has_the_standard_nodes():
    listing = out("si-5", "ls -l /dev/null /dev/zero /dev/urandom /dev/tty")
    assert listing.count("crw-rw-rw-") == 4
    assert out("si-5", "ls -ld /dev/shm").startswith("drwxrwxrwt")
    assert out("si-5", "ls /dev/pts").split() == ["0", "ptmx"]


def test_ssh_host_keys_exist_and_match_the_real_ones():
    fs = FakeFilesystem()
    for kind in ("rsa", "ecdsa", "ed25519"):
        assert fs.exists(f"/etc/ssh/ssh_host_{kind}_key")
        assert fs.exists(f"/etc/ssh/ssh_host_{kind}_key.pub")
    assert fs.stat("/etc/ssh/ssh_host_rsa_key").count("0600/-rw-------")
    for kind, line in hostkeys.real_public_keys().items():
        assert fs.cat(f"/etc/ssh/ssh_host_{kind}_key.pub").startswith(line)
    assert "FakeHoneypot" not in fs.cat("/etc/ssh/ssh_host_rsa_key.pub")


def test_bait_files_are_gone():
    fs = FakeFilesystem()
    assert not fs.exists("/root/flag.txt") and not fs.exists("/root/README")
    everything = out("si-6", "cat /root/.bashrc /etc/hostname")
    assert "honeypot" not in everything.lower()


def test_usr_bin_is_populated_and_bin_is_a_link():
    assert len(out("si-7", "ls /usr/bin").split()) > 50
    assert out("si-7", "readlink /bin") == "usr/bin\n"
    size = int(out("si-7", "ls -l /bin/ls").split()[4])
    assert size > 100_000
    assert out("si-7", "cat /bin/ls").startswith("\x7fELF")
    assert out("si-7", "which python3").strip() == "/usr/bin/python3"


def test_writes_through_a_symlinked_directory_land_in_usr_bin():
    run("si-8", "touch /bin/payload")
    assert "payload" in out("si-8", "ls /usr/bin")


def test_dot_and_dotdot_resolve():
    run("si-9", "cd /var/log")
    assert out("si-9", "ls .") == out("si-9", "ls /var/log")
    assert "log" in out("si-9", "ls ..").split()
    assert out("si-9", "cat ../../etc/hostname") == f"{persona.hostname()}\n"
    assert out("si-9", "cat /../../etc/hostname") == f"{persona.hostname()}\n"


def test_file_command_tells_text_from_binaries():
    assert out("si-10", "file /etc/passwd").endswith("ASCII text\n")
    assert out("si-10", "file /etc").endswith("directory\n")
    assert "ELF 64-bit LSB pie executable" in out("si-10", "file /bin/ls")
    assert "No such file or directory" in out("si-10", "file /nope")


def test_ls_dash_d_and_operand_names():
    assert out("si-11", "ls -l /etc/passwd").rstrip().endswith(" /etc/passwd")
    assert out("si-11", "ls -ld /tmp").rstrip().endswith(" /tmp")
    assert re.match(r"^l.* /bin -> usr/bin$", out("si-11", "ls -l /bin").strip())


def test_mkdir_does_not_replace_an_existing_directory():
    fs = FakeFilesystem()
    assert fs.mkdir("/etc") is False
    assert fs.exists("/etc/passwd")
    state = get_state("si-12")
    assert state.fs.exists("/var/www/html/index.html")
    assert state.fs.stat("/root/.ssh").count("0700/drwx------")
