"""The analysis result as the backend accepts it. The parser that sends it is not trusted.

Unknown fields are refused, every list and string has a limit, and a finding's key has to
agree with its evidence. SPEC sections 6.2, 7 and 8.2 define the content.
"""

import re
from ipaddress import ip_address
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator


def _canonical_ip(value: str) -> str:
    if "%" in value or str(ip_address(value)) != value:
        raise ValueError("not a canonical address")
    return value


def endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def split_endpoint(value: str) -> tuple[str, int]:
    ip, _, port = value.rpartition(":")
    ip = ip.removeprefix("[").removesuffix("]")
    if not port.isascii() or not port.isdigit() or len(port) > 5 or int(port) > 65535:
        raise ValueError("not a port")
    if endpoint(_canonical_ip(ip), int(port)) != value:
        raise ValueError("not a canonical endpoint")
    return ip, int(port)


def _canonical_endpoint(value: str) -> str:
    split_endpoint(value)
    return value


def _vlan_path(value: str) -> str:
    """ "untagged", or one or two non-zero VLAN ids as the engine writes them."""
    if value != "untagged":
        vids = value.split(".")
        if len(vids) > 2 or not all(re.fullmatch("[1-9][0-9]{0,3}", vid) for vid in vids):
            raise ValueError("not a VLAN path")
        if any(int(vid) > 4095 for vid in vids):
            raise ValueError("not a VLAN id")
    return value


type Ip = Annotated[str, Field(max_length=45), AfterValidator(_canonical_ip)]
type Endpoint = Annotated[str, Field(max_length=53), AfterValidator(_canonical_endpoint)]
type Mac = Annotated[str, Field(pattern=r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")]
type Name = Annotated[str, Field(max_length=1024, pattern=r"^[!-~]*$")]
type Vlans = Annotated[str, Field(max_length=9), AfterValidator(_vlan_path)]
type Tpid = Literal["0x8100", "0x88a8"]
type Port = Annotated[int, Field(ge=0, le=65535)]
type Vid = Annotated[int, Field(ge=0, le=4095)]
type Count = Annotated[int, Field(ge=0, le=2**53)]
# A pcapng interface may shift its 64-bit tick count by any signed 64-bit number of seconds.
type Timestamp = Annotated[float, Field(ge=-(2**63), le=2**65, allow_inf_nan=False)]
type Seconds = Annotated[float, Field(ge=0, le=2**65, allow_inf_nan=False)]
type Text = Annotated[str, Field(max_length=2048, pattern=r"^[ -~]*$")]
type UpTo5[T] = Annotated[list[T], Field(max_length=5)]
type UpTo10[T] = Annotated[list[T], Field(max_length=10)]
type Tally[K] = Annotated[dict[K, Count], Field(max_length=10)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class Retransmission(Strict):
    retransmitted_segments: Count
    total_data_segments: Count
    retransmission_rate: Annotated[float, Field(ge=0, le=1)]
    retransmitted_bytes: Count
    first_retrans_ts: Timestamp
    last_retrans_ts: Timestamp
    sample_seqs: UpTo5[Annotated[int, Field(ge=0, lt=2**32)]]


class ZeroWindow(Strict):
    zero_window_count: Count
    episodes: Count
    total_duration_s: Seconds
    max_duration_s: Seconds
    unrecovered_at_end: bool
    first_ts: Timestamp
    last_ts: Timestamp


class RstStorm(Strict):
    total_rst_count: Count
    peak_10s_count: Count
    peak_window_start_ts: Timestamp
    peak_window_end_ts: Timestamp
    distinct_dst_ips: Count
    distinct_dst_ports: Count
    sample_dsts: UpTo5[Endpoint]


class DuplicateIp(Strict):
    ip: Ip
    macs: UpTo10[Mac]
    alternation_count: Count
    claim_counts_by_mac: Tally[Mac]
    vlan_contexts: UpTo10[Vlans]
    first_ts: Timestamp
    last_ts: Timestamp


class ArpOpcodes(Strict):
    request: Count
    reply: Count


class GratuitousArp(Strict):
    mac: Mac
    total_garp_count: Count
    peak_10s_count: Count
    peak_window_start_ts: Timestamp
    peak_window_end_ts: Timestamp
    ips_announced: UpTo10[Ip]
    opcodes: ArpOpcodes


class Spoofing(Strict):
    attacker_mac: Mac
    contested_ips: UpTo10[Ip]
    legitimate_peer_macs: UpTo10[Mac]
    unsolicited_reply_count: Count
    total_claims_by_mac: Count
    vlan_contexts: UpTo10[Vlans]
    first_ts: Timestamp
    last_ts: Timestamp


class DoubleTag(Strict):
    outer_vid: Vid
    inner_vid: Vid
    outer_tpid: Tpid
    inner_tpid: Tpid
    frame_count: Count
    src_macs: UpTo10[Mac]
    first_ts: Timestamp
    last_ts: Timestamp


class VlanMismatch(Strict):
    mac: Mac
    vlan_contexts: UpTo10[Vlans]
    overlapping_ips: UpTo10[Ip]
    arp_overlap: bool
    packet_counts_by_vlan: Tally[Vlans]
    first_ts: Timestamp
    last_ts: Timestamp


class ReservedVlan(Strict):
    vlan_id: Literal[4095]
    frame_count: Count
    src_macs: UpTo10[Mac]
    tpids: UpTo10[Tpid]
    first_ts: Timestamp
    last_ts: Timestamp


type StandardTrap = Literal[
    "coldStart",
    "warmStart",
    "linkDown",
    "linkUp",
    "authenticationFailure",
    "egpNeighborLoss",
    "unknown",
]
type Oid = Annotated[str, Field(max_length=1024, pattern=r"^[0-9]+(\.[0-9]+)+$")]


class SnmpTrap(Strict):
    agent_ip: Ip
    trap_id: StandardTrap | Oid
    snmp_versions: UpTo5[Literal["v1", "v2c"]]
    pdu_types: UpTo5[Literal["Trap-PDU", "SNMPv2-Trap", "InformRequest"]]
    trap_count: Count
    uses_default_community: bool
    first_ts: Timestamp
    last_ts: Timestamp


type QueryType = Annotated[str, Field(pattern=r"^([A-Z]{1,10}|TYPE[0-9]{1,5})$")]


class DnsFailure(Strict):
    client_ip: Ip
    qname: Name
    rcode: Literal["NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"]
    qtypes: UpTo10[QueryType]
    server_ips: UpTo5[Ip]
    failure_count: Count
    raw_query_count: Count
    first_ts: Timestamp
    last_ts: Timestamp


class _Finding(Strict):
    key: Annotated[str, Field(max_length=2048)]
    severity: Literal["high", "medium", "low"]
    title: Text
    first_ts: Timestamp
    last_ts: Timestamp
    count: Count
    evidence_truncated: bool

    def subject(self) -> str:
        """The key that the evidence implies."""
        raise NotImplementedError

    @model_validator(mode="after")
    def _key_matches(self) -> _Finding:
        if self.subject() != self.key:
            raise ValueError("key does not match the evidence")
        return self


class _Flow(_Finding):
    """The key is the only place that names both ends."""

    def ends(self) -> tuple[tuple[str, int], tuple[str, int]]:
        source, _, target = self.key.partition(">")
        return split_endpoint(source), split_endpoint(target)

    def subject(self) -> str:
        source, target = self.ends()
        return f"{endpoint(*source)}>{endpoint(*target)}"


class RetransmissionFinding(_Flow):
    type: Literal["tcp_retransmission"]
    evidence: Retransmission


class ZeroWindowFinding(_Flow):
    type: Literal["tcp_zero_window"]
    evidence: ZeroWindow


class RstStormFinding(_Finding):
    type: Literal["tcp_rst_storm"]
    evidence: RstStorm

    def subject(self) -> str:
        return _canonical_ip(self.key)


class DuplicateIpFinding(_Finding):
    type: Literal["arp_duplicate_ip"]
    evidence: DuplicateIp

    def subject(self) -> str:
        return self.evidence.ip


class GratuitousArpFinding(_Finding):
    type: Literal["arp_gratuitous"]
    evidence: GratuitousArp

    def subject(self) -> str:
        return self.evidence.mac


class SpoofingFinding(_Finding):
    type: Literal["arp_spoofing"]
    evidence: Spoofing

    def subject(self) -> str:
        return self.evidence.attacker_mac


class DoubleTagFinding(_Finding):
    type: Literal["vlan_double_tag"]
    evidence: DoubleTag

    def subject(self) -> str:
        return f"{self.evidence.outer_vid}>{self.evidence.inner_vid}"


class VlanMismatchFinding(_Finding):
    type: Literal["vlan_mismatch"]
    evidence: VlanMismatch

    def subject(self) -> str:
        return self.evidence.mac


class ReservedVlanFinding(_Finding):
    type: Literal["vlan_reserved_id"]
    evidence: ReservedVlan

    def subject(self) -> str:
        return str(self.evidence.vlan_id)


class SnmpTrapFinding(_Finding):
    type: Literal["snmp_trap"]
    evidence: SnmpTrap

    def subject(self) -> str:
        return f"{self.evidence.agent_ip}|{self.evidence.trap_id}"


class DnsFailureFinding(_Finding):
    type: Literal["dns_failure"]
    evidence: DnsFailure

    def subject(self) -> str:
        return f"{self.evidence.client_ip}|{self.evidence.qname}|{self.evidence.rcode}"


type Finding = Annotated[
    RetransmissionFinding
    | ZeroWindowFinding
    | RstStormFinding
    | DuplicateIpFinding
    | GratuitousArpFinding
    | SpoofingFinding
    | DoubleTagFinding
    | VlanMismatchFinding
    | ReservedVlanFinding
    | SnmpTrapFinding
    | DnsFailureFinding,
    Field(discriminator="type"),
]


class SeverityCounts(Strict):
    high: Count
    medium: Count
    low: Count


class Summary(Strict):
    packets_parsed: Count
    total_wire_bytes: Count
    duration_s: Seconds
    first_ts: Timestamp
    last_ts: Timestamp
    link_types: Annotated[list[Literal["Ethernet"]], Field(max_length=1)]
    out_of_order_timestamps: Count
    finding_counts_by_severity: SeverityCounts
    packets_truncated: bool


class Truncation(Strict):
    packets_truncated: bool
    protocols_truncated: bool
    total_protocols: Count
    talkers_truncated: bool
    total_talkers: Count
    conversations_truncated: bool
    total_conversations: Count
    findings_truncated: bool
    total_findings: Count


class ProtocolShare(Strict):
    name: Annotated[str, Field(pattern=r"^[A-Za-z0-9 ._/-]{1,32}$")]
    layer: Literal["L2", "L3", "L4", "L7"]
    packets: Count
    bytes: Count
    percent_packets: Annotated[float, Field(ge=0, le=100)]


class Talker(Strict):
    ip: Ip
    tx_packets: Count
    rx_packets: Count
    tx_bytes: Count
    rx_bytes: Count
    total_packets: Count
    total_bytes: Count


class Conversation(Strict):
    protocol: Literal["TCP", "UDP"]
    src_ip: Ip
    src_port: Port
    dst_ip: Ip
    dst_port: Port
    packets_a_to_b: Count
    packets_b_to_a: Count
    bytes_a_to_b: Count
    bytes_b_to_a: Count
    total_bytes: Count
    start_ts: Timestamp
    end_ts: Timestamp


class Bucket(Strict):
    index: Annotated[int, Field(ge=0, lt=120)]
    start_ts: Timestamp
    end_ts: Timestamp
    packets: Count
    bytes: Count
    anomaly_events: Count


class Result(Strict):
    summary: Summary
    truncation: Truncation
    protocols: Annotated[list[ProtocolShare], Field(max_length=25)]
    talkers: Annotated[list[Talker], Field(max_length=50)]
    conversations: Annotated[list[Conversation], Field(max_length=100)]
    timeline_buckets: Annotated[list[Bucket], Field(max_length=120)]
    findings: Annotated[list[Finding], Field(max_length=200)]
    warnings: Annotated[
        list[Annotated[str, Field(pattern=r"^[A-Z_]{1,32}(:[a-z_0-9]{1,32})?$")]],
        Field(max_length=32),
    ]
