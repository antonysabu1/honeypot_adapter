"""The machine's hardware, defined once.

`/proc/cpuinfo` said "siblings: 1, cpu cores: 1" for an 8-core i7, `lsblk` said
64G while `df` said 20G, `mount` and `df` disagreed on /run. All of that comes
from each command carrying its own canned numbers. Here the host is a small
QEMU/KVM guest (2 vCPU, 8 GiB, one 40 GiB disk) and every command renders from
these constants.
"""

from __future__ import annotations

import math
from datetime import datetime

from shared import persona

# ── CPU ─────────────────────────────────────────────────────────────────────
CPU_MODEL = "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"
CPU_FAMILY = 6
CPU_MODEL_ID = 79
CPU_STEPPING = 1
CPU_MHZ = "2399.998"
BOGOMIPS = "4799.99"
VCPUS = 2          # QEMU's default topology: each vCPU is its own socket
CACHE_KB = 16384   # per-socket L3 as the guest sees it
CPU_FLAGS = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse "
    "sse2 ss syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid tsc_known_freq "
    "pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes "
    "xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault invpcid_single pti ssbd "
    "ibrs ibpb stibp fsgsbase tsc_adjust bmi1 hle avx2 smep bmi2 erms invpcid rtm rdseed adx smap "
    "xsaveopt arat md_clear"
)
CPU_BUGS = ("cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs taa itlb_multihit "
            "mmio_stale_data")

# ── memory and disk ─────────────────────────────────────────────────────────
MEM_TOTAL_KB = 8166116
DISK_BYTES = 42949672960          # 40 GiB
ROOT_KB = 40470732
ROOT_USED_KB = 11544176
EFI_KB = 106858
EFI_USED_KB = 6182

# ── network ─────────────────────────────────────────────────────────────────
MAC = "52:54:00:8c:4e:17"
GATEWAY = "10.0.2.2"


def link_local_ipv6(mac: str = MAC) -> str:
    """The EUI-64 link-local address the kernel derives from the MAC."""
    b = [int(x, 16) for x in mac.split(":")]
    b[0] ^= 0x02
    groups = [(b[0] << 8) | b[1], (b[2] << 8) | 0xFF, (0xFE << 8) | b[3], (b[4] << 8) | b[5]]
    return "fe80::" + ":".join(f"{g:x}" for g in groups)


_NET_BASE = {"rx_bytes": 982_611_402, "rx_packets": 1_127_603, "tx_bytes": 417_280_911, "tx_packets": 821_914}


def net_counters(at: datetime | None = None) -> dict[str, int]:
    """eth0 traffic totals; they keep growing while the machine stays up."""
    seconds = int(((at or persona.now()) - persona.now().replace(hour=0, minute=0, second=0, microsecond=0)).total_seconds())
    seconds += persona.jitter("netbase", 86400)
    return {
        "rx_bytes": _NET_BASE["rx_bytes"] + seconds * 1_870,
        "rx_packets": _NET_BASE["rx_packets"] + seconds * 3,
        "tx_bytes": _NET_BASE["tx_bytes"] + seconds * 910,
        "tx_packets": _NET_BASE["tx_packets"] + seconds * 2,
    }


def proc_net_dev() -> str:
    n = net_counters()
    return (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo:  1049870    9818    0    0    0     0          0         0  1049870    9818    0    0    0     0       0          0\n"
        f"  eth0: {n['rx_bytes']:>8} {n['rx_packets']:>7}    0    0    0     0          0         0 "
        f"{n['tx_bytes']:>8} {n['tx_packets']:>7}    0    0    0     0       0          0\n")


def ifconfig_text() -> str:
    n = net_counters()

    def mb(b: int) -> str:
        return f"{b / 1e6:.1f} MB" if b >= 1e6 else f"{b / 1e3:.1f} KB"

    return (
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n"
        f"        inet6 {link_local_ipv6()}  prefixlen 64  scopeid 0x20<link>\n"
        f"        ether {MAC}  txqueuelen 1000  (Ethernet)\n"
        f"        RX packets {n['rx_packets']}  bytes {n['rx_bytes']} ({mb(n['rx_bytes'])})\n"
        "        RX errors 0  dropped 0  overruns 0  frame 0\n"
        f"        TX packets {n['tx_packets']}  bytes {n['tx_bytes']} ({mb(n['tx_bytes'])})\n"
        "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n"
        "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n"
        "        loop  txqueuelen 1000  (Local Loopback)\n"
        "        RX packets 9818  bytes 1049870 (1.0 MB)\n"
        "        RX errors 0  dropped 0  overruns 0  frame 0\n"
        "        TX packets 9818  bytes 1049870 (1.0 MB)\n"
        "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n")


# ── mounts: the single source for /proc/mounts, `mount` and `df` ─────────────
# device, mountpoint, fstype, options, size_kb, used_kb (None: pseudo fs, hidden from df)
MOUNTS = (
    ("sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime", None, None),
    ("proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime", None, None),
    ("udev", "/dev", "devtmpfs", "rw,nosuid,relatime,size=4015212k,nr_inodes=1003803,mode=755", 4015212, 0),
    ("devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000", None, None),
    ("tmpfs", "/run", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=816612k,mode=755", 816612, 1084),
    ("/dev/sda1", "/", "ext4", "rw,relatime,discard,errors=remount-ro", ROOT_KB, ROOT_USED_KB),
    ("securityfs", "/sys/kernel/security", "securityfs", "rw,nosuid,nodev,noexec,relatime", None, None),
    ("tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev", 4083056, 0),
    ("tmpfs", "/run/lock", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=5120k", 5120, 0),
    ("cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot", None, None),
    ("/dev/sda15", "/boot/efi", "vfat",
     "rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro",
     EFI_KB, EFI_USED_KB),
    ("tmpfs", "/run/user/0", "tmpfs", "rw,nosuid,nodev,relatime,size=816608k,nr_inodes=204152,mode=700", 816608, 4),
)


def proc_mounts() -> str:
    return "".join(f"{dev} {mnt} {fs} {opts} 0 0\n" for dev, mnt, fs, opts, _s, _u in MOUNTS)


def mount_text() -> str:
    return "".join(f"{dev} on {mnt} type {fs} ({opts})\n" for dev, mnt, fs, opts, _s, _u in MOUNTS)


def _df_human(kb: int) -> str:
    """df -h rounds up, one decimal below 10 and none above."""
    if kb == 0:
        return "0"
    value, unit = float(kb), "K"
    for unit in ("K", "M", "G", "T"):
        if value < 1024 or unit == "T":
            break
        value /= 1024
    if value < 10:
        return f"{math.ceil(value * 10) / 10:.1f}{unit}"
    return f"{math.ceil(value)}{unit}"


def df_text(args: list[str], path: str | None = None) -> str:
    human = any(a in ("-h", "--human-readable") or (a.startswith("-") and not a.startswith("--") and "h" in a)
                for a in args)
    with_type = any(a == "-T" or (a.startswith("-") and not a.startswith("--") and "T" in a) for a in args)
    rows = []
    for dev, mnt, fs, _opts, size, used in MOUNTS:
        if size is None:
            continue
        if path is not None:
            best = max((m for m in MOUNTS if m[4] is not None and (path == m[1] or path.startswith(m[1].rstrip("/") + "/")
                                                                   or m[1] == "/")), key=lambda m: len(m[1]))
            if mnt != best[1]:
                continue
        avail = size - used if fs == "tmpfs" or fs == "devtmpfs" else max(0, size - used - size // 20)
        pct = f"{math.ceil(100 * used / (used + avail)) if used + avail else 0}%"
        if human:
            cells = [_df_human(size), _df_human(used), _df_human(avail)]
        else:
            cells = [str(size), str(used), str(avail)]
        rows.append([dev] + ([fs] if with_type else []) + cells + [pct, mnt])
    head = ["Filesystem"] + (["Type"] if with_type else []) + (
        ["Size", "Used", "Avail"] if human else ["1K-blocks", "Used", "Available"]) + ["Use%", "Mounted on"]
    table = [head] + rows
    widths = [max(len(r[i]) for r in table) for i in range(len(head))]
    widths[0] = max(widths[0], 14)           # df never narrows the device column below 14
    if human:
        first_num = 2 if with_type else 1
        for i in range(first_num, first_num + 3):
            widths[i] = max(widths[i], 5)
    left = {0, 1} if with_type else {0}
    last = len(head) - 1
    lines = []
    for r in table:
        cells = []
        for i, cell in enumerate(r):
            if i == last:
                cells.append(cell)
            elif i in left:
                cells.append(cell.ljust(widths[i]))
            else:
                cells.append(cell.rjust(widths[i]))
        lines.append(" ".join(cells))
    return "\n".join(lines) + "\n"


def lsblk_text() -> str:
    return (
        "NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
        "sda       8:0    0   40G  0 disk \n"
        "├─sda1    8:1    0 39.9G  0 part /\n"
        "├─sda14   8:14   0    4M  0 part \n"
        "└─sda15   8:15   0  106M  0 part /boot/efi\n"
    )


# ── /proc/cpuinfo and lscpu ─────────────────────────────────────────────────

def cpuinfo_text() -> str:
    blocks = []
    for cpu in range(VCPUS):
        blocks.append(
            f"processor\t: {cpu}\nvendor_id\t: GenuineIntel\ncpu family\t: {CPU_FAMILY}\n"
            f"model\t\t: {CPU_MODEL_ID}\nmodel name\t: {CPU_MODEL}\nstepping\t: {CPU_STEPPING}\n"
            f"microcode\t: 0x1\ncpu MHz\t\t: {CPU_MHZ}\ncache size\t: {CACHE_KB} KB\n"
            f"physical id\t: {cpu}\nsiblings\t: 1\ncore id\t\t: 0\ncpu cores\t: 1\napicid\t\t: {cpu}\n"
            f"initial apicid\t: {cpu}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n"
            f"flags\t\t: {CPU_FLAGS}\nbugs\t\t: {CPU_BUGS}\nbogomips\t: {BOGOMIPS}\n"
            "clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 40 bits physical, 48 bits virtual\n"
            "power management:\n")
    return "\n".join(blocks) + "\n"


def lscpu_text() -> str:
    rows = [
        ("Architecture:", "x86_64"), ("CPU op-mode(s):", "32-bit, 64-bit"),
        ("Address sizes:", "40 bits physical, 48 bits virtual"), ("Byte Order:", "Little Endian"),
        ("CPU(s):", str(VCPUS)), ("On-line CPU(s) list:", f"0-{VCPUS - 1}"),
        ("Vendor ID:", "GenuineIntel"), ("Model name:", CPU_MODEL), ("CPU family:", str(CPU_FAMILY)),
        ("Model:", str(CPU_MODEL_ID)), ("Thread(s) per core:", "1"), ("Core(s) per socket:", "1"),
        ("Socket(s):", str(VCPUS)), ("Stepping:", str(CPU_STEPPING)), ("BogoMIPS:", BOGOMIPS),
        ("Flags:", CPU_FLAGS), ("Hypervisor vendor:", "KVM"), ("Virtualization type:", "full"),
        ("L1d cache:", f"{32 * VCPUS} KiB ({VCPUS} instances)"),
        ("L1i cache:", f"{32 * VCPUS} KiB ({VCPUS} instances)"),
        ("L2 cache:", f"{4 * VCPUS} MiB ({VCPUS} instances)"),
        ("L3 cache:", f"{CACHE_KB * VCPUS // 1024} MiB ({VCPUS} instances)"),
        ("NUMA node(s):", "1"), ("NUMA node0 CPU(s):", f"0-{VCPUS - 1}"),
        ("Vulnerability Itlb multihit:", "KVM: Vulnerable"),
        ("Vulnerability L1tf:", "Mitigation; PTE Inversion"),
        ("Vulnerability Mds:", "Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown"),
        ("Vulnerability Meltdown:", "Mitigation; PTI"),
        ("Vulnerability Spec store bypass:", "Mitigation; Speculative Store Bypass disabled via prctl and seccomp"),
        ("Vulnerability Spectre v1:", "Mitigation; usercopy/swapgs barriers and __user pointer sanitization"),
        ("Vulnerability Spectre v2:", "Mitigation; Retpolines, IBPB conditional, IBRS_FW, STIBP disabled, RSB filling"),
        ("Vulnerability Srbds:", "Not affected"), ("Vulnerability Tsx async abort:", "Mitigation; Clear CPU buffers; SMT Host state unknown"),
    ]
    return "".join(f"{k:<33}{v}\n" for k, v in rows)


# ── memory ──────────────────────────────────────────────────────────────────

def meminfo_fields(at: datetime | None = None) -> dict[str, int]:
    """/proc/meminfo values: stable identities, slowly drifting numbers."""
    minute = int((at or persona.now()).timestamp() // 60)
    free = 2_310_000 + persona.jitter(f"memfree:{minute}", 120_000)
    buffers = 214_000 + persona.jitter(f"buffers:{minute // 10}", 8_000)
    cached = 3_870_000 + persona.jitter(f"cached:{minute // 5}", 20_000)
    srecl = 312_000 + persona.jitter(f"srecl:{minute // 30}", 4_000)
    sunrecl = 98_000 + persona.jitter(f"sunrecl:{minute // 30}", 2_000)
    anon = 1_121_000 + persona.jitter(f"anon:{minute // 3}", 30_000)
    shmem = 1_448 + persona.jitter(f"shmem:{minute // 20}", 64)
    available = free + int(0.85 * (cached + srecl)) - 120_000
    active_file = cached // 2
    return {
        "MemTotal": MEM_TOTAL_KB, "MemFree": free, "MemAvailable": available,
        "Buffers": buffers, "Cached": cached, "SwapCached": 0,
        "Active": anon // 2 + active_file, "Inactive": anon // 2 + cached - active_file + buffers,
        "Active(anon)": 14_000, "Inactive(anon)": anon - 14_000,
        "Active(file)": active_file, "Inactive(file)": cached - active_file + buffers,
        "Unevictable": 27_000, "Mlocked": 27_000, "SwapTotal": 0, "SwapFree": 0,
        "Dirty": 40 + persona.jitter(f"dirty:{minute}", 400), "Writeback": 0,
        "AnonPages": anon, "Mapped": 412_880, "Shmem": shmem,
        "KReclaimable": srecl + 6_000, "Slab": srecl + sunrecl,
        "SReclaimable": srecl, "SUnreclaim": sunrecl,
        "KernelStack": 4_300, "PageTables": 12_700, "NFS_Unstable": 0, "Bounce": 0,
        "WritebackTmp": 0, "CommitLimit": MEM_TOTAL_KB // 2, "Committed_AS": 2_904_000,
        "VmallocTotal": 34359738367, "VmallocUsed": 28_000, "VmallocChunk": 0, "Percpu": 3_040,
        "HardwareCorrupted": 0, "AnonHugePages": 0, "ShmemHugePages": 0, "ShmemPmdMapped": 0,
        "FileHugePages": 0, "FilePmdMapped": 0, "HugePages_Total": 0, "HugePages_Free": 0,
        "HugePages_Rsvd": 0, "HugePages_Surp": 0, "Hugepagesize": 2048, "Hugetlb": 0,
        "DirectMap4k": 163_704, "DirectMap2M": 6_125_568, "DirectMap1G": 2_097_152,
    }


def meminfo_text() -> str:
    fields = meminfo_fields()
    out = []
    for name, value in fields.items():
        unit = "" if name.startswith("HugePages_") else " kB"
        out.append(f"{name + ':':<16}{value:>8}{unit}\n")
    return "".join(out)


def _human(kb: int) -> str:
    value, unit = kb * 1024.0, "B"
    for unit in ("B", "Ki", "Mi", "Gi", "Ti"):
        if value < 1024 or unit == "Ti":
            break
        value /= 1024
    if unit == "B":
        return f"{int(value)}B"
    return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"


def free_text(args: list[str]) -> str:
    f = meminfo_fields()
    buff_cache = f["Buffers"] + f["Cached"] + f["SReclaimable"]
    used = f["MemTotal"] - f["MemFree"] - buff_cache
    values = [f["MemTotal"], used, f["MemFree"], f["Shmem"], buff_cache, f["MemAvailable"]]
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if "h" in flags or "--human" in args:
        cells = [_human(v) for v in values]
        swap = ["0B", "0B", "0B"]
    else:
        divisor = 1024 if "m" in flags else 1024 * 1024 if "g" in flags else 1
        mult = 1024 if "b" in flags else 1
        cells = [str(v * mult // divisor) for v in values]
        swap = ["0", "0", "0"]
    head = f"{'':<8}" + "".join(f"{h:>12}" for h in ("total", "used", "free", "shared", "buff/cache", "available"))
    mem = f"{'Mem:':<8}" + "".join(f"{c:>12}" for c in cells)
    sw = f"{'Swap:':<8}" + "".join(f"{c:>12}" for c in swap)
    return "\n".join([head, mem, sw]) + "\n"


# ── kernel ring buffer ──────────────────────────────────────────────────────

def dmesg_text() -> str:
    kernel = persona.KERNEL_RELEASE
    lines = [
        (0.000000, persona.proc_version().strip().replace("Linux version ", "Linux version ", 1) + " (Ubuntu 5.15.0-105.115-generic 5.15.143)"),
        (0.000000, f"Command line: BOOT_IMAGE=/boot/vmlinuz-{kernel} root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0"),
        (0.000000, "KERNEL supported cpus:"), (0.000000, "  Intel GenuineIntel"), (0.000000, "  AMD AuthenticAMD"),
        (0.000000, "BIOS-provided physical RAM map:"),
        (0.000000, "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable"),
        (0.000000, "BIOS-e820: [mem 0x0000000000100000-0x00000000bffdbfff] usable"),
        (0.000000, "BIOS-e820: [mem 0x0000000100000000-0x000000023fffffff] usable"),
        (0.000000, "SMBIOS 2.8 present."),
        (0.000000, "DMI: QEMU Standard PC (i440FX + PIIX, 1996), BIOS rel-1.15.0-0-g2dd4b9b3f840-prebuilt.qemu.org 04/01/2014"),
        (0.000000, "Hypervisor detected: KVM"),
        (0.000000, f"tsc: Detected {CPU_MHZ} MHz processor"),
        (0.034172, "Memory: 7864004K/8388088K available (14339K kernel code, 3400K rwdata, 8892K rodata, 2736K init, 17316K bss, 524084K reserved, 0K cma-reserved)"),
        (0.068741, f"smpboot: CPU0: {CPU_MODEL} (family: 0x{CPU_FAMILY:x}, model: 0x{CPU_MODEL_ID:x}, stepping: 0x{CPU_STEPPING:x})"),
        (0.101203, "smpboot: Total of 2 processors activated (9599.98 BogoMIPS)"),
        (1.204819, f"e1000 0000:00:03.0 eth0: (PCI:33MHz:32-bit) {MAC}"),
        (1.842315, "sd 0:0:0:0: [sda] 83886080 512-byte logical blocks: (42.9 GB/40.0 GiB)"),
        (1.842501, "sd 0:0:0:0: [sda] Write cache: enabled, read cache: enabled, doesn't support DPO or FUA"),
        (1.851122, " sda: sda1 sda14 sda15"),
        (2.402671, "EXT4-fs (sda1): mounted filesystem with ordered data mode. Opts: (null). Quota mode: none."),
        (3.118452, "systemd[1]: Inserted module 'autofs4'"),
        (3.401772, f"systemd[1]: systemd 249.11-0ubuntu3.12 running in system mode"),
        (3.402186, f"systemd[1]: Detected virtualization kvm."),
        (3.402241, f"systemd[1]: Detected architecture x86-64."),
        (3.402301, f"systemd[1]: Hostname set to <{persona.hostname()}>."),
        (6.912307, "EXT4-fs (sda1): re-mounted. Opts: discard,errors=remount-ro. Quota mode: none."),
        (7.044166, "IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready"),
    ]
    return "".join(f"[{t:>12.6f}] {m}\n" for t, m in lines)
