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


# ── hardware: every command must agree with every other ─────────────────────

def test_cpu_story_is_consistent():
    from shared import hardware

    cpuinfo = out("hw-1", "cat /proc/cpuinfo")
    assert cpuinfo.count("processor\t:") == hardware.VCPUS == int(out("hw-1", "nproc"))
    lscpu = out("hw-1", "lscpu")
    assert re.search(rf"^CPU\(s\): +{hardware.VCPUS}$", lscpu, re.M)
    sockets = int(re.search(r"^Socket\(s\): +(\d+)$", lscpu, re.M).group(1))
    cores = int(re.search(r"^Core\(s\) per socket: +(\d+)$", lscpu, re.M).group(1))
    threads = int(re.search(r"^Thread\(s\) per core: +(\d+)$", lscpu, re.M).group(1))
    assert sockets * cores * threads == hardware.VCPUS
    # siblings/cpu cores per physical package match lscpu's topology
    assert set(re.findall(r"^siblings\t: (\d+)$", cpuinfo, re.M)) == {str(cores * threads)}
    assert set(re.findall(r"^cpu cores\t: (\d+)$", cpuinfo, re.M)) == {str(cores)}
    assert len(set(re.findall(r"^physical id\t: (\d+)$", cpuinfo, re.M))) == sockets
    assert hardware.CPU_MODEL in cpuinfo and hardware.CPU_MODEL in lscpu


def test_disk_story_is_consistent():
    lsblk = out("hw-2", "lsblk")
    assert "sda" in lsblk and " 40G " in lsblk
    df = out("hw-2", "df -h /")
    assert "/dev/sda1" in df and df.split()[-2].endswith("%")
    assert "/dev/sda1 on / type ext4" in out("hw-2", "mount")
    assert "/dev/sda1 / ext4" in out("hw-2", "cat /proc/mounts")
    mounts = {line.split()[-1] for line in out("hw-2", "df").splitlines()[1:]}
    assert {"/", "/run", "/dev", "/dev/shm", "/boot/efi"} <= mounts
    for point in mounts:
        assert f" on {point} type " in out("hw-2", "mount")


def test_memory_story_is_consistent():
    from shared import hardware

    free = out("hw-3", "free").splitlines()[1].split()
    assert int(free[1]) == hardware.MEM_TOTAL_KB
    assert out("hw-3", "head -1 /proc/meminfo").split()[1] == str(hardware.MEM_TOTAL_KB)
    assert int(free[2]) + int(free[3]) + int(free[5]) <= int(free[1]) * 1.01
    assert "Swap:" in out("hw-3", "free") and out("hw-3", "free").splitlines()[2].split()[1] == "0"
    meminfo = out("hw-3", "cat /proc/meminfo")
    assert "SwapTotal:" in meminfo and len(meminfo.splitlines()) > 40


def test_network_identity_is_consistent():
    from shared import hardware

    assert hardware.MAC in out("hw-4", "ifconfig")
    assert hardware.MAC in out("hw-4", "ip link")
    assert not hardware.MAC.startswith("08:00:27")
    assert hardware.link_local_ipv6() in out("hw-4", "ifconfig")


def test_os_identity_agrees_everywhere():
    for text in (out("hw-5", "lsb_release -a"), out("hw-5", "cat /etc/os-release"),
                 out("hw-5", "cat /etc/lsb-release"), out("hw-5", "cat /etc/issue")):
        assert persona.OS_VERSION.split()[0] in text
    assert out("hw-5", "lsb_release -sc").strip() == "jammy"
    assert persona.KERNEL_RELEASE in out("hw-5", "cat /proc/version")
    assert persona.KERNEL_RELEASE in out("hw-5", "uname -r")
    assert out("hw-5", "cat /proc/sys/kernel/hostname").strip() == out("hw-5", "hostname").strip()


# ── sockets agree with processes and with the connecting client ────────────

def test_listening_sockets_belong_to_processes_in_ps():
    ps_pids = {line.split()[0] for line in out("so-1", "ps -e").splitlines()[1:]}
    for pid in re.findall(r"pid=(\d+)", out("so-1", "ss -tlnp")):
        assert pid in ps_pids, pid
    for pid in re.findall(r"\s(\d+)/", out("so-1", "netstat -tlnp")):
        assert pid in ps_pids, pid


def test_established_connection_is_the_attackers_own():
    state = get_state("so-2")
    state.shell.login_ip, state.shell.login_port = "203.0.113.9", 40022
    assert "203.0.113.9:40022" in out("so-2", "ss -tn")
    assert "203.0.113.9:40022" in out("so-2", "netstat -tn")
    assert "203.0.113.9" in out("so-2", "lsof -i") and "ESTABLISHED" in out("so-2", "lsof -i")
    assert "192.168.1.100" not in out("so-2", "ss") + out("so-2", "netstat")


def test_ssh_is_listening_on_22_and_apache_on_80():
    listeners = out("so-3", "ss -tln")
    assert ":22" in listeners and ":80" in listeners
    assert ":631" not in listeners          # a CUPS port on a headless server was a tell
    assert "tcp6       0      0 :::80" in out("so-3", "netstat -tln")


# ── pipeline filters every shell has ────────────────────────────────────────

def test_sed_common_forms():
    assert out("sd-1", "sed -n 1,2p /etc/passwd").splitlines() == out("sd-1", "head -2 /etc/passwd").splitlines()
    assert out("sd-1", "sed -n '$p' /etc/hostname") == "web01\n"
    assert out("sd-1", "cat /etc/hostname | sed 's/web/db/'").strip() == "db01"
    assert out("sd-1", "cat /etc/passwd | sed '/nologin/d' | wc -l").strip().isdigit()
    assert "ROOT" in out("sd-1", "cat /etc/passwd | sed 's/root/ROOT/g' | head -1")
    assert run("sd-1", "sed -n 1,2p /etc/passwd").status == "0"


def test_sed_in_place_edits_the_fake_file():
    run("sd-2", "echo 'PermitRootLogin no' > /tmp/sshd_test")
    assert run("sd-2", "sed -i 's/no/yes/' /tmp/sshd_test").content == ""
    assert out("sd-2", "cat /tmp/sshd_test") == "PermitRootLogin yes\n"


def test_tr_translates_deletes_and_squeezes():
    assert out("sd-3", "echo hello | tr a-z A-Z").strip() == "HELLO"
    assert out("sd-3", "echo a:b:c | tr -d ':'").strip() == "abc"
    assert out("sd-3", "echo 'a   b' | tr -s ' '").strip() == "a b"
    assert out("sd-3", "echo 'a:b' | tr ':' ' '").strip() == "a b"


def test_root_shadow_hash_is_real_and_unlocked():
    shadow = out("sd-4", "grep ^root /etc/shadow")
    assert shadow.startswith("root:$6$") and "root:*" not in shadow


def test_stat_nanoseconds_do_not_repeat():
    for line in FakeFilesystem().stat("/etc/passwd").splitlines():
        m = re.search(r"\.(\d{9}) \+0000", line)
        if m:
            digits = m.group(1)
            assert digits[:3] != digits[3:6] or digits[3:6] != digits[6:], digits
