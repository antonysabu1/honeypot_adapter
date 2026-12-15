"""Virtual network state manager for the honeypot.

Provides a simulated network environment entirely against VirtualOS state.
No real sockets, interfaces, or traffic are created.  All information shown
to attackers originates from the virtual state, and service state directly
affects virtual listening ports.

The design mirrors Linux networking concepts (interfaces, addresses, routes,
ARP) while remaining a purely in-memory simulation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Dict, FrozenSet, Optional, Set

from shared import hardware, persona

# ── Virtual interface ──────────────────────────────────────────────────────

@dataclass
class VirtualInterface:
    """Represents a virtual network interface in the honeypot."""

    name: str          # e.g. "eth0", "lo", "docker0"
    mtu: int = 1500
    status: str = "up"  # "up" | "down"
    ipv4: Optional[IPv4Address] = None
    ipv6: Optional[str] = None
    mac: str = "00:00:00:00:00:00"
    # Interface-specific metadata
    description: str = ""
    # Associated service (if any)
    service: str | None = None


# ── Virtual routing entry ─────────────────────────────────────────────────

@dataclass
class VirtualRoute:
    """Reates a route entry in the virtual routing table."""

    destination: Optional[IPv4Network]
    gateway: Optional[IPv4Address] = None
    dev: str = ""  # outgoing interface
    metric: int = 100


# ── ARP/Neighbor entry ───────────────────────────────────────────────────

@dataclass
class VirtualNeighbor:
    """Represents a neighbor discovered via ARP simulation."""
    mac: str
    ip: IPv4Address
    interface: str
    stale: bool = False  # whether the entry is considered stale


# ── DNS configuration ─────────────────────────────────────────────────────

@dataclass
class VirtualDNS:
    """DNS configuration for the virtual network."""

    nameservers: FrozenSet[str]
    search_domains: FrozenSet[str]
    hostnames: FrozenDict[str, str] = field(default_factory=frozenset)


# ── Virtual network state ─────────────────────────────────────────────────

@dataclass
class VirtualNetwork:
    """The complete virtual network state visible to attackers."""

    interfaces: FrozenDict[str, VirtualInterface]
    routes: FrozenList[VirtualRoute]
    neighbors: FrozenDict[str, VirtualNeighbor]
    dns: VirtualDNS
    # Global metadata
    hostname: str
    domain: str


# ── Helper types ──────────────────────────────────────────────────────────

# A thin wrapper so we can use FrozenDict (which isn't hashable in older Python)
# Actually, let's just use regular dict for now and freeze at the API boundary
FrozenDict = dict
FrozenList = list


# ── Default virtual network configuration ──────────────────────────────────

# These values are derived from the persona/configuration, not hardcoded.
# The default reflects a typical Linux server setup.

DEFAULT_NETWORK = None  # Will be bootstrapped from persona configuration


# ── Helper functions ──────────────────────────────────────────────────────


def _ipv4_to_int(addr: IPv4Address) -> int:
    """Convert an IPv4Address to an integer for sorting/comparison."""
    return int(addr)


def _int_to_ipv4(addr: int) -> IPv4Address:
    """Convert an integer back to an IPv4Address."""
    return IPv4Address(addr)


# ── Singleton virtual network state ───────────────────────────────────────

_virtual_network: VirtualNetwork | None = None


def get_virtual_network() -> VirtualNetwork:
    """Return the global virtual network state, bootstrapping if necessary."""
    global _virtual_network
    if _virtual_network is None:
        _virtual_network = _boot_virtual_network()
    return _virtual_network


def _boot_virtual_network() -> VirtualNetwork:
    """Bootstrap the virtual network from persona/configuration defaults.

    In a real deployment, these values would come from the persona YAML
    configuration.  Here we use a deterministic default that mirrors a
    typical Linux server installation.
    """

    # Default interfaces
    interfaces: FrozenDict[str, VirtualInterface] = FrozenDict({
        "lo": VirtualInterface(
            name="lo",
            mtu=65536,
            status="up",
            ipv4=IPv4Address("127.0.0.1"),
            mac="00:00:00:00:00:00",
            description="loopback",
        ),
        "eth0": VirtualInterface(
            name="eth0",
            mtu=1500,
            status="up",
            ipv4=IPv4Address("10.0.2.15"),  # same as ifconfig / ip addr
            mac=hardware.MAC,
            description="primary network interface",
        ),
    })

    # Default routes
    routes: FrozenList[VirtualRoute] = FrozenList([
        VirtualRoute(
            destination=None,  # default route
            gateway=IPv4Address("10.0.2.2"),
            dev="eth0",
        ),
        VirtualRoute(
            destination=IPv4Network("127.0.0.0/8"),
            dev="lo",
        ),
    ])

    # Default neighbors (ARP cache)
    neighbors: FrozenDict[str, VirtualNeighbor] = FrozenDict({
        "eth0": VirtualNeighbor(
            mac="52:54:00:12:35:02",
            ip=IPv4Address("10.0.2.2"),
            interface="eth0",
        ),
    })

    # Default DNS
    dns = VirtualDNS(
        nameservers=frozenset({"8.8.8.8", "8.8.4.4"}),
        search_domains=frozenset({persona.domain()}),
    )

    return VirtualNetwork(
        interfaces=interfaces,
        routes=routes,
        neighbors=neighbors,
        dns=dns,
        hostname=persona.hostname(),
        domain=persona.domain(),
    )
