"""The static skeleton of the fake Ubuntu 22.04 server image.

`ls /usr/bin` listing nothing, `/bin/ls` being a 15-byte "fake ls stub", no
`/dev/null`, no `/etc/ssh/ssh_host_*_key`: each is something a real box always
has. This builds those parts through the filesystem's public API; per-session
parts (/proc, the live tty) live in shared/procmodel.py.
"""

from __future__ import annotations

from shared import hostkeys, persona

_ELF = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00>\x00\x01\x00\x00\x00"

# Real Ubuntu 22.04 sizes for the binaries people `ls -l` most.
_SIZES = {
    "bash": 1396520, "ls": 142088, "cat": 35280, "cp": 153976, "mv": 149784,
    "rm": 68656, "mkdir": 88600, "chmod": 64448, "chown": 72704, "grep": 211224,
    "find": 320160, "curl": 260032, "wget": 500744, "sudo": 232416, "ps": 137688,
    "ss": 126576, "python3.10": 5904520, "perl": 3724744, "gcc": 1285504,
    "make": 223856, "systemctl": 288688, "journalctl": 80504, "sort": 126816,
    "head": 51240, "tail": 76448, "dd": 80784, "df": 92784, "du": 125976,
    "stat": 95888, "touch": 109552, "ln": 80784, "date": 112944, "id": 39664,
    "env": 43856, "uname": 35280, "who": 55496, "last": 76480, "w": 31464,
    "openssl": 1015184, "dpkg": 295280, "apt": 18616, "busybox": 2181432,
    "ip": 667112, "ping": 78016, "mount": 55528, "lsblk": 133464, "lscpu": 103560,
    "crontab": 39136, "sshd": 1226224, "cron": 55528, "wc": 47456, "tee": 35280,
}

_SCRIPTS = {
    "which": "#!/bin/sh\n\nset -ef\n\nprogram=\"$1\"\n",
    "lsb_release": "#!/usr/bin/python3 -Es\n# lsb_release command for Debian\n",
    "pip3": "#!/usr/bin/python3\n# -*- coding: utf-8 -*-\nimport re\nimport sys\n",
    "pip": "#!/usr/bin/python3\n# -*- coding: utf-8 -*-\nimport re\nimport sys\n",
}

# Everything below has a handler in the response engine, so `which x`,
# `ls /usr/bin` and actually running x all agree.
_USR_BIN = (
    "[", "apt", "apt-cache", "apt-get", "base64", "basename", "bash", "busybox",
    "cat", "chmod", "chown", "cp", "crontab", "curl", "cut", "date", "dd", "df",
    "dirname", "dpkg", "du", "echo", "env", "false", "file", "find", "free",
    "g++", "gcc", "grep", "groups", "head", "hostname", "id", "journalctl",
    "last", "ln", "ls", "lsb_release", "lsblk", "lscpu", "lsof", "make", "mkdir",
    "mount", "mv", "netstat", "nl", "nproc", "openssl", "perl", "pip", "pip3",
    "ping", "printenv", "ps", "pwd", "python3", "python3.10", "readlink", "realpath", "rm",
    "rmdir", "seq", "sleep", "sort", "ss", "stat", "strings", "sudo", "systemctl",
    "tail", "tee", "touch", "true", "type", "uname", "uniq", "uptime", "w", "wc",
    "wget", "which", "who", "whoami", "yes",
)
_USR_SBIN = (
    "arp", "cron", "groupadd", "groupdel", "ifconfig", "ip", "route", "service",
    "sshd", "useradd", "userdel", "usermod", "agetty", "rsyslogd", "apache2",
)
_DEV_CHAR = (
    ("null", 1, 3, 0o666, 0), ("zero", 1, 5, 0o666, 0), ("full", 1, 7, 0o666, 0),
    ("random", 1, 8, 0o666, 0), ("urandom", 1, 9, 0o666, 0), ("tty", 5, 0, 0o666, 5),
    ("console", 5, 1, 0o600, 5), ("ptmx", 5, 2, 0o666, 5), ("kmsg", 1, 11, 0o644, 0),
    ("mem", 1, 1, 0o640, 15), ("port", 1, 4, 0o640, 15), ("rtc0", 249, 0, 0o660, 0),
    ("hwrng", 10, 183, 0o600, 0), ("cpu_dma_latency", 10, 62, 0o600, 0),
    ("fuse", 10, 229, 0o666, 0), ("vga_arbiter", 10, 63, 0o600, 0),
    ("tty0", 4, 0, 0o620, 5), ("tty1", 4, 1, 0o620, 5), ("tty2", 4, 2, 0o620, 5),
    ("ttyS0", 4, 64, 0o660, 20), ("ttyS1", 4, 65, 0o660, 20),
)
_DEV_BLOCK = (
    ("sda", 8, 0), ("sda1", 8, 1), ("sda14", 8, 14), ("sda15", 8, 15),
)


def _elf(fs, path: str, size: int | None = None) -> None:
    fs.write_file(path, _ELF, mode=0o755)
    fs.set_size(path, size or 14000 + persona.jitter(path, 90000))


def populate(fs) -> None:
    mk = fs.mkdir
    for path in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/lib/x86_64-linux-gnu",
                 "/usr/lib/openssh", "/usr/lib/systemd", "/usr/share", "/usr/share/doc",
                 "/usr/share/zoneinfo/Etc", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib",
                 "/usr/local/etc", "/usr/local/share", "/usr/local/games", "/usr/games",
                 "/usr/include", "/usr/src", "/boot/grub", "/boot/efi", "/lost+found",
                 "/opt", "/srv", "/mnt", "/media", "/snap", "/sys/class", "/sys/kernel",
                 "/var/cache/apt", "/var/lib/dpkg", "/var/lib/apt", "/var/lib/systemd",
                 "/var/spool/cron/crontabs", "/var/backups", "/var/mail", "/var/opt",
                 "/var/tmp", "/var/local", "/run/lock", "/run/user/0", "/run/systemd",
                 "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
                 "/etc/cron.monthly", "/etc/apt", "/etc/ssh/sshd_config.d", "/etc/alternatives",
                 "/etc/systemd/system", "/etc/default", "/etc/network", "/etc/profile.d",
                 "/dev/shm", "/dev/pts", "/dev/mqueue", "/dev/hugepages"):
        mk(path, parents=True)
    fs.chmod("/dev/shm", 0o1777)
    fs.chmod("/dev/mqueue", 0o1777)
    fs.chmod("/var/tmp", 0o1777)
    fs.chmod("/run/lock", 0o1777)
    fs.chmod("/var/spool/cron/crontabs", 0o1730)
    fs.chmod("/lost+found", 0o700)
    fs.chmod("/etc/ssh/sshd_config.d", 0o755)

    # Merged /usr: the traditional directories are links, as on 22.04.
    for link, target in (("/bin", "usr/bin"), ("/sbin", "usr/sbin"), ("/lib", "usr/lib"),
                         ("/lib64", "usr/lib64")):
        fs.symlink(target, link)
    fs.symlink("../run", "/var/run")
    fs.symlink("/run/lock", "/var/lock")

    for name in _USR_BIN:
        path = f"/usr/bin/{name}"
        if name in _SCRIPTS:
            fs.write_file(path, _SCRIPTS[name], mode=0o755)
            fs.set_size(path, 946 if name == "which" else 3200)
        else:
            _elf(fs, path, _SIZES.get(name))
    for name in _USR_SBIN:
        _elf(fs, f"/usr/sbin/{name}", _SIZES.get(name))
    fs.symlink("python3.10", "/usr/bin/python3")
    _elf(fs, "/usr/bin/mawk", 133352)
    fs.symlink("/etc/alternatives/awk", "/usr/bin/awk")
    fs.symlink("/usr/bin/mawk", "/etc/alternatives/awk")
    fs.chmod("/usr/bin/sudo", 0o4755)
    fs.write_file("/usr/lib64/ld-linux-x86-64.so.2", _ELF, mode=0o755)
    fs.set_size("/usr/lib64/ld-linux-x86-64.so.2", 240936)
    fs.write_file("/usr/lib/openssh/sftp-server", _ELF, mode=0o755)
    fs.set_size("/usr/lib/openssh/sftp-server", 129744)
    fs.write_file("/usr/lib/systemd/systemd", _ELF, mode=0o755)
    fs.set_size("/usr/lib/systemd/systemd", 1967800)
    fs.symlink("/usr/lib/systemd/systemd", "/sbin/init")

    # /dev
    for name, major, minor, mode, gid in _DEV_CHAR:
        fs.mknod(f"/dev/{name}", "c", major, minor, mode, gid)
    for name, major, minor in _DEV_BLOCK:
        fs.mknod(f"/dev/{name}", "b", major, minor, 0o660, 6)
    for name, target in (("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"),
                         ("stderr", "/proc/self/fd/2"), ("fd", "/proc/self/fd"),
                         ("rtc", "rtc0"), ("core", "/proc/kcore")):
        fs.symlink(target, f"/dev/{name}")
    fs.mknod("/dev/pts/ptmx", "c", 5, 2, 0o666, 5)

    # /boot
    kernel = persona.KERNEL_RELEASE
    for name, size in ((f"vmlinuz-{kernel}", 11395592), (f"initrd.img-{kernel}", 62403126),
                       (f"System.map-{kernel}", 6296579), (f"config-{kernel}", 262228)):
        fs.write_file(f"/boot/{name}", _ELF, mode=0o600 if name.startswith("System") else 0o644)
        fs.set_size(f"/boot/{name}", size)
    fs.symlink(f"boot/vmlinuz-{kernel}", "/vmlinuz")
    fs.symlink(f"boot/initrd.img-{kernel}", "/initrd.img")
    fs.write_file("/boot/grub/grub.cfg", "#\n# DO NOT EDIT THIS FILE\n#\n# It is automatically generated by grub-mkconfig\n#\n")

    # /etc
    host = persona.hostname()
    fs.write_file("/etc/lsb-release", (
        "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\n"
        f'DISTRIB_DESCRIPTION="{persona.OS_PRETTY}"\n'))
    fs.write_file("/etc/timezone", "Etc/UTC\n")
    fs.symlink("/usr/share/zoneinfo/Etc/UTC", "/etc/localtime")
    fs.write_file("/etc/fstab", (
        "# /etc/fstab: static file system information.\n"
        "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\n"
        "LABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n"))
    fs.write_file("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n")
    fs.write_file("/etc/environment", 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"\n')
    fs.write_file("/etc/resolv.conf", (
        "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n"
        "nameserver 127.0.0.53\noptions edns0 trust-ad\n"
        f"search {persona.domain()}\n"))
    fs.write_file("/etc/apt/sources.list", (
        "deb http://archive.ubuntu.com/ubuntu jammy main restricted\n"
        "deb http://archive.ubuntu.com/ubuntu jammy-updates main restricted\n"
        "deb http://archive.ubuntu.com/ubuntu jammy universe\n"
        "deb http://security.ubuntu.com/ubuntu jammy-security main restricted\n"))

    # /etc/ssh: host keys are the real ones when we can read them, so
    # `ssh-keygen -lf` agrees with the fingerprint the client was shown.
    real = hostkeys.real_public_keys()
    pubs = {
        "ed25519": real.get("ed25519") or hostkeys.fake_ed25519_public(f"{host}:ed25519"),
        "rsa": real.get("rsa") or hostkeys.fake_rsa_public(f"{host}:rsa"),
        "ecdsa": hostkeys.fake_ecdsa_public(f"{host}:ecdsa"),
    }
    privs = {
        "ed25519": hostkeys.fake_openssh_private(f"{host}:ed25519:priv", 399),
        "rsa": hostkeys.fake_openssh_private(f"{host}:rsa:priv", 2602),
        "ecdsa": hostkeys.fake_openssh_private(f"{host}:ecdsa:priv", 505),
    }
    for kind in ("ecdsa", "ed25519", "rsa"):
        fs.write_file(f"/etc/ssh/ssh_host_{kind}_key", privs[kind], mode=0o600)
        fs.write_file(f"/etc/ssh/ssh_host_{kind}_key.pub", f"{pubs[kind]} root@{host}\n", mode=0o644)
    fs.write_file("/etc/ssh/moduli", "# Time Type Tests Tries Size Generator Modulus\n")
    fs.set_size("/etc/ssh/moduli", 573722)
    fs.write_file("/etc/ssh/ssh_config", (
        "\nHost *\n    SendEnv LANG LC_*\n    HashKnownHosts yes\n"
        "    GSSAPIAuthentication yes\n"))
    fs.write_file("/etc/ssh/sshd_config", (
        "# This is the sshd server system-wide configuration file.  See\n"
        "# sshd_config(5) for more information.\n\n"
        "Include /etc/ssh/sshd_config.d/*.conf\n\n"
        "#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n#ListenAddress ::\n\n"
        "#HostKey /etc/ssh/ssh_host_rsa_key\n#HostKey /etc/ssh/ssh_host_ecdsa_key\n"
        "#HostKey /etc/ssh/ssh_host_ed25519_key\n\n"
        "#LoginGraceTime 2m\nPermitRootLogin yes\n#StrictModes yes\nMaxAuthTries 3\n"
        "#MaxSessions 10\n\n#PubkeyAuthentication yes\n\nPasswordAuthentication yes\n"
        "#PermitEmptyPasswords no\n\nKbdInteractiveAuthentication no\n\nUsePAM yes\n\n"
        "X11Forwarding yes\nPrintMotd no\n\nAcceptEnv LANG LC_*\n\n"
        "# override default of no subsystems\nSubsystem\tsftp\t/usr/lib/openssh/sftp-server\n"))
