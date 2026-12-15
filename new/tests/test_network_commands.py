import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared import hardware
from shared.response_engine import decide_response
from shared.filesystem import FakeFilesystem
from shared.shell import parse_args

fs = FakeFilesystem()


def run(cmd):
    return decide_response("ssh", "net-test", cmd, {"args": parse_args(cmd)}, fs)


# `ip` and `route` used to be "command not found" while ifconfig/netstat
# worked -- an obvious tell on a Linux box.
r = run("ip a")
assert r.status == "0", r
assert "2: eth0:" in r.content and "inet 10.0.2.15/24 brd 10.0.2.255 scope global" in r.content, r.content
assert f"link/ether {hardware.MAC}" in r.content and "inet 127.0.0.1/8 scope host lo" in r.content
print("✓ ip a shows lo and eth0 with the same address ifconfig reports")

for alias in ("ip addr", "ip address", "ip address show", "ip addr show eth0"):
    assert run(alias).status == "0", alias
r = run("ip -4 addr show eth0")
assert "inet 10.0.2.15/24" in r.content and "inet6" not in r.content and "lo:" not in r.content, r.content
r = run("ip -6 addr")
assert "inet6 ::1/128" in r.content and "inet 10.0.2.15" not in r.content, r.content
print("✓ ip addr aliases, device filter, -4 and -6")

r = run("ip -br a")
assert r.content.splitlines()[1].split()[:3] == ["eth0", "UP", "10.0.2.15/24"], r.content
print("✓ ip -br a is one line per interface")

r = run("ip link")
assert f"link/ether {hardware.MAC} brd ff:ff:ff:ff:ff:ff" in r.content and "inet " not in r.content, r.content
print("✓ ip link lists links without addresses")

r = run("ip r")
assert r.content.splitlines()[0].startswith("default via 10.0.2.2 dev eth0"), r.content
assert "10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15" in r.content
r = run("ip route get 8.8.8.8")
assert r.content.startswith("8.8.8.8 via 10.0.2.2 dev eth0 src 10.0.2.15"), r.content
assert run("ip route get 127.0.0.1").content.startswith("local 127.0.0.1 dev lo")
assert run("ip route get nonsense").status == "1"
print("✓ ip route and ip route get")

r = run("ip neigh")
assert r.content.startswith("10.0.2.2 dev eth0 lladdr"), r.content
print("✓ ip neigh")

r = run("ip addr show nope")
assert r.status == "1" and 'Device "nope" does not exist.' in r.content, r
r = run("ip bogus")
assert r.status == "1" and 'Object "bogus" is unknown' in r.content, r
assert run("ip").status == "255" and run("ip help").status == "0"
print("✓ ip error cases and usage")

r = run("ip addr add 192.168.9.9/24 dev eth0")
assert r.status == "0" and r.content == "", r
print("✓ a change to the network succeeds silently for root")

r = run("route -n")
lines = r.content.splitlines()
assert lines[0] == "Kernel IP routing table" and lines[1].startswith("Destination"), r.content
assert lines[2].split()[:4] == ["0.0.0.0", "10.0.2.2", "0.0.0.0", "UG"], lines[2]
assert lines[3].split()[:4] == ["10.0.2.0", "0.0.0.0", "255.255.255.0", "U"], lines[3]
r = run("route")
assert "default" in r.content and "_gateway" in r.content, r.content
assert run("route add default gw 10.0.2.2").status == "0"
print("✓ route and route -n")

# All the network commands must tell the same story.
arp = run("arp -a").content
assert "52:54:00:12:35:02" in arp and "10.10.10." not in arp, arp
assert "10.0.2.15" in run("ifconfig").content
print("✓ arp, ifconfig, ip and route agree on the network")

print("All network-command tests passed.")
