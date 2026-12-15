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


# ── execution layer, interpreters and Ubuntu's "not found" wording ──────────

def test_commands_run_by_absolute_path():
    assert out("ex-1", "/bin/ls /etc/ssh").split()[0] == "moduli"
    assert out("ex-1", "/usr/bin/whoami") == "root"
    assert out("ex-1", "/bin/nothing") == "bash: /bin/nothing: No such file or directory\n"
    assert out("ex-1", "/etc") == "bash: /etc: Is a directory\n"


def test_downloaded_scripts_run_only_when_executable():
    run("ex-2", "cd /tmp")
    run("ex-2", "printf '#!/bin/sh\\necho from-script\\nid\\n' > s.sh")
    denied = run("ex-2", "./s.sh")
    assert denied.status == "126" and "Permission denied" in denied.content
    run("ex-2", "chmod +x s.sh")
    ran = run("ex-2", "./s.sh")
    assert ran.status == "0" and ran.content.startswith("from-script") and "uid=0(root)" in ran.content
    assert out("ex-2", "./missing") == "bash: ./missing: No such file or directory\n"


def test_piped_scripts_are_answered_not_refused():
    assert out("ex-3", "echo 'echo one; hostname' | sh").split() == ["one", "web01"]
    assert out("ex-3", "echo 'whoami' | bash").strip() == "root"
    assert "command not found" not in out("ex-3", "echo 'id' | sh")


def test_python_and_perl_never_print_a_repl_banner_for_code():
    assert out("ex-4", "python3 -c 'print(1+1)'") == "2\n"
    assert out("ex-4", "python3 --version") == "Python 3.10.12\n"
    assert "uid=0(root)" in out("ex-4", "python3 -c 'import os; os.system(\"id\")'")
    assert out("ex-4", "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'") == ""
    assert out("ex-4", "perl -e 'print \"hello\\n\"'") == "hello\n"
    assert "SyntaxError" in out("ex-4", "python3 -c 'print(('")


def test_ubuntu_command_not_found_wording():
    assert out("ex-5", "frobnicate") == "frobnicate: command not found\n"
    assert out("ex-5", "git status").startswith("Command 'git' not found, but can be installed with:")
    assert "apt install git" in out("ex-5", "git status")
    assert out("ex-5", "python").startswith("Command 'python' not found, did you mean:")
    plan = decide_response("ssh", "ex-5", "frobnicate", {"args": [], "interactive": False})
    assert plan.content == "bash: line 1: frobnicate: command not found\n"


def test_background_jobs():
    assert re.match(r"^\[1\] \d+\nbg\n\[1\]\+  Done +echo bg$", out("ex-6", "echo bg &"))
    assert re.match(r"^\[1\] \d+$", out("ex-6", "sleep 100 &"))       # the finished echo freed job 1
    assert re.match(r"^\[2\] \d+$", out("ex-6", "sleep 200 &"))
    assert "sleep 100 &" in out("ex-6", "jobs") and "echo bg" not in out("ex-6", "jobs")
    exec_plan = decide_response("ssh", "ex-7", "sleep 100 &", {"args": [], "interactive": False})
    assert exec_plan.content == ""            # a non-interactive shell prints no [1] PID line


def test_kill_removes_processes_everywhere():
    assert "apache2" in out("ex-8", "ps -e")
    run("ex-8", "pkill apache2")
    assert "apache2" not in out("ex-8", "ps -e") and "apache2" not in out("ex-8", "pstree")
    assert "845" not in out("ex-8", "ls /proc").split()
    assert run("ex-8", "kill 99999").status == "1"
    assert run("ex-8", f"kill -9 $$").response_type == "session_end"


def test_tar_and_gzip_round_trip():
    run("ex-9", "mkdir /tmp/src")
    run("ex-9", "echo hello > /tmp/src/a.txt")
    assert out("ex-9", "tar czf /tmp/a.tgz -C /tmp src") == ""
    assert out("ex-9", "tar tzf /tmp/a.tgz").split() == ["src/", "src/a.txt"]
    run("ex-9", "mkdir /tmp/dst")
    run("ex-9", "tar xzf /tmp/a.tgz -C /tmp/dst")
    assert out("ex-9", "cat /tmp/dst/src/a.txt").strip() == "hello"
    run("ex-9", "gzip /tmp/dst/src/a.txt")
    assert out("ex-9", "ls /tmp/dst/src") .split() == ["a.txt.gz"]
    run("ex-9", "gunzip /tmp/dst/src/a.txt.gz")
    assert out("ex-9", "cat /tmp/dst/src/a.txt").strip() == "hello"
    assert "No such file" in out("ex-9", "tar xf /nope.tar")


def test_test_builtin_and_friends():
    assert out("ex-10", "[ -f /etc/passwd ] && echo yes || echo no") == "yes"
    assert out("ex-10", "[ -d /nope ] || echo missing") == "missing"
    assert out("ex-10", "test 5 -gt 3 && echo gt") == "gt"
    assert out("ex-10", "false; echo $?") == "1"
    assert out("ex-10", "true; echo $?") == "0"
    assert out("ex-10", "printf '%s-%d\\n' a 5") == "a-5\n"
    assert out("ex-10", "expr 2 + 3") == "5\n"
    assert out("ex-10", "bash -c 'whoami; id'").splitlines()[0] == "root"
    assert out("ex-10", "bash --version").startswith("GNU bash, version 5.1.16")


def test_xargs_tee_and_grep_r():
    assert out("ex-11", "echo /etc/hostname | xargs cat").strip() == "web01"
    assert out("ex-11", "echo a b c | xargs -n1 echo").split() == ["a", "b", "c"]
    run("ex-11", "echo hi | tee /tmp/t.txt")
    assert out("ex-11", "cat /tmp/t.txt").strip() == "hi"
    assert "/etc/passwd:root:x:0:0" in out("ex-11", "grep root /etc/passwd /etc/group")
    assert "/etc/ssh/sshd_config" in out("ex-11", "grep -rl PermitRootLogin /etc/ssh")


def test_system_information_commands_exist():
    for line, needle in (("hostnamectl", "Static hostname: web01"), ("timedatectl", "Time zone: Etc/UTC"),
                         ("lsmod", "Module"), ("lspci", "Host bridge"), ("users", "root"),
                         ("sysctl kernel.hostname", "kernel.hostname = web01"), ("getent passwd root", "root:x:0:0"),
                         ("fdisk -l", "Disk /dev/sda: 40 GiB"), ("blkid", "cloudimg-rootfs"),
                         ("xxd /etc/hostname", "7765 6230 310a"), ("ldd /bin/ls", "libc.so.6"),
                         ("man ls", "unminimize"), ("top -bn1", "MiB Mem"), ("vmstat", "procs"),
                         ("mktemp", "/tmp/tmp."), ("umask", "0022"), ("ulimit -n", "1024")):
        assert needle in out("ex-12", line), (line, out("ex-12", line))


def test_non_interactive_lines_use_the_non_interactive_wording_throughout():
    line = "echo ok; foo; echo bg &"
    inter = decide_response("ssh", "ni-1", line, {"args": [], "interactive": True}).content
    batch = decide_response("ssh", "ni-2", line, {"args": [], "interactive": False}).content
    assert "foo: command not found" in inter and "bash: line 1:" not in inter and re.search(r"\[1\] \d+", inter)
    assert "bash: line 1: foo: command not found" in batch and "[1]" not in batch


def test_output_before_a_session_ending_command_is_kept():
    plan = decide_response("ssh", "ni-3", "echo before; kill -9 $$; echo never", {"args": []})
    assert plan.response_type == "session_end" and plan.output_before_end == "before\n"
    exit_plan = decide_response("ssh", "ni-4", "hostname; exit", {"args": []})
    assert exit_plan.response_type == "session_end" and exit_plan.output_before_end == "web01\n"


def test_standard_server_tools_exist():
    assert out("ni-5", "ufw status") == "Status: inactive\n"
    assert out("ni-5", "snap list").startswith("Name")
    assert "Chain INPUT (policy ACCEPT)" in out("ni-5", "iptables -L")
    assert "1 sessions listed." in out("ni-5", "loginctl")
