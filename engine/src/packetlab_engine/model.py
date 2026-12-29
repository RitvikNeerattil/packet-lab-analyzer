"""Shared types: the contract between decoding, statistics and detectors.

Times are integer nanoseconds inside the engine so that window arithmetic is exact.
They become float seconds only when a result is serialised.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

# Concrete containers on purpose: bytes is a Sequence[int], so a Sequence type here
# would let a detector put raw payload into a finding.
type EvidenceValue = (
    str
    | int
    | float
    | bool
    | list[str]
    | list[int]
    | tuple[str, ...]
    | tuple[int, ...]
    | dict[str, int]
    | None
)


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingType(StrEnum):
    TCP_RETRANSMISSION = "tcp_retransmission"
    TCP_ZERO_WINDOW = "tcp_zero_window"
    TCP_RST_STORM = "tcp_rst_storm"
    ARP_DUPLICATE_IP = "arp_duplicate_ip"
    ARP_GRATUITOUS = "arp_gratuitous"
    ARP_SPOOFING = "arp_spoofing"
    VLAN_DOUBLE_TAG = "vlan_double_tag"
    VLAN_MISMATCH = "vlan_mismatch"
    VLAN_RESERVED_ID = "vlan_reserved_id"
    SNMP_TRAP = "snmp_trap"
    DNS_FAILURE = "dns_failure"


@dataclass(frozen=True, slots=True)
class Limits:
    """Bounds on work and memory (SPEC 7.2). Tables keyed by capture contents obey one."""

    max_packets: int = 1_000_000
    max_frame_bytes: int = 262_144
    max_tcp_connections: int = 50_000
    """Both directions together, so a tracked flow always has its peer."""
    max_seq_intervals_per_flow: int = 128
    max_seq_intervals_total: int = 500_000
    max_conversations: int = 100_000
    max_hosts: int = 50_000
    max_tracked_keys: int = 50_000
    max_arp_requests: int = 50_000
    max_set_members: int = 200_000
    max_window_events: int = 200_000
    max_findings_per_detector: int = 10_000
    max_name_bytes: int = 255
    max_oid_arcs: int = 64


@dataclass(frozen=True, slots=True)
class VlanTag:
    tpid: int
    vid: int


@dataclass(frozen=True, slots=True)
class Arp:
    """Ethernet/IPv4 ARP. MACs are lowercase colon-separated, IPs canonical."""

    opcode: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass(frozen=True, slots=True)
class Tcp:
    seq: int
    ack: int
    flags: int
    window: int
    checksum: int
    payload_len: int
    """From the IP length field, never from the captured length."""

    @property
    def fin(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def syn(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def rst(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def ack_set(self) -> bool:
        return bool(self.flags & 0x10)


@dataclass(frozen=True, slots=True)
class Dns:
    txid: int
    is_response: bool
    rcode: int
    question_count: int
    qname: str | None
    """First question, lowercase, no trailing dot. None without a question section."""
    qtype: int | None


@dataclass(frozen=True, slots=True)
class SnmpTrap:
    """Deliberately has no community field: community strings are credentials."""

    version: str
    pdu_type: str
    trap_id: str
    uses_default_community: bool


@dataclass(slots=True)
class Packet:
    """One decoded frame. A layer that was absent, truncated or malformed is None."""

    index: int
    ts_ns: int
    """Effective timestamp: never decreases (SPEC 6.1.4)."""
    wire_len: int
    eth_src: str | None = None
    eth_dst: str | None = None
    vlan_tags: tuple[VlanTag, ...] = ()
    arp: Arp | None = None
    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_id: int | None = None
    ttl: int | None = None
    is_fragment: bool = False
    src_port: int | None = None
    dst_port: int | None = None
    tcp: Tcp | None = None
    is_udp: bool = False
    dns: tuple[Dns, ...] = ()
    """Usually one message; a TCP segment can carry several."""
    snmp_trap: SnmpTrap | None = None
    protocols: tuple[tuple[str, str], ...] = ()
    """(layer, name) pairs, one per decoded layer (SPEC 7.1)."""
    is_mirror_duplicate: bool = False
    """Set by the TCP duplicate guard before detectors run (SPEC 6.1.6)."""

    @property
    def vlan_context(self) -> str:
        """Path of non-zero VLAN ids, such as "10" or "10.20" (SPEC 6.1.6a)."""
        return ".".join(str(tag.vid) for tag in self.vlan_tags if tag.vid) or "untagged"


@dataclass(frozen=True, slots=True)
class Finding:
    type: FindingType
    key: str
    severity: Severity
    title: str
    first_ts_ns: int
    last_ts_ns: int
    count: int
    evidence: Mapping[str, EvidenceValue] = field(default_factory=dict)
    evidence_truncated: bool = False


@dataclass(frozen=True, slots=True)
class CaptureWindow:
    start_ns: int
    end_ns: int


class Detector(Protocol):
    """Sees every packet once, in file order, then reports.

    Implementations must bound their own state using Limits, must not raise on odd
    input, and add DETECTOR_INCOMPLETE:<type> to `warnings` when a table fills.
    """

    warnings: set[str]

    def on_packet(self, pkt: Packet) -> None: ...

    def finish(self, window: CaptureWindow) -> list[Finding]: ...


def format_endpoint(ip: str, port: int) -> str:
    """Return ip:port, with IPv6 addresses in brackets."""
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def flow_key(pkt: Packet) -> str | None:
    """Directional flow key "src:sport>dst:dport", or None without ports."""
    if pkt.src_ip is None or pkt.dst_ip is None or pkt.src_port is None or pkt.dst_port is None:
        return None
    src = format_endpoint(pkt.src_ip, pkt.src_port)
    return f"{src}>{format_endpoint(pkt.dst_ip, pkt.dst_port)}"
