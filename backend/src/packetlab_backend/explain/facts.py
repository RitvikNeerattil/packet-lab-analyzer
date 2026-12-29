"""What an LLM may know about a finding: enumerations, bounded numbers and pseudonyms.

Everything a capture's author could choose freely (addresses, names, vendor trap ids) becomes
a token such as HOST_1. Timestamps are left out. SPEC section 7.3.
"""

from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Literal, get_args

from ..result import (
    DnsFailureFinding,
    DoubleTagFinding,
    DuplicateIpFinding,
    Finding,
    GratuitousArpFinding,
    ReservedVlanFinding,
    RetransmissionFinding,
    RstStormFinding,
    SnmpTrapFinding,
    SpoofingFinding,
    StandardTrap,
    VlanMismatchFinding,
    ZeroWindowFinding,
    split_endpoint,
)

type Fact = str | float | bool | Sequence[str] | Sequence[Facts]
type Facts = dict[str, Fact]

STANDARD_TRAPS = frozenset(get_args(StandardTrap.__value__))
QUERY_TYPES = frozenset(
    (
        "A",
        "NS",
        "CNAME",
        "SOA",
        "PTR",
        "MX",
        "TXT",
        "AAAA",
        "SRV",
        "DS",
        "RRSIG",
        "DNSKEY",
        "SVCB",
        "HTTPS",
        "ANY",
        "CAA",
    )
)


class Tokens:
    """Numbers each distinct value in order of appearance and remembers what it stands for."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self._tokens: dict[tuple[str, str], str] = {}
        self._used: Counter[str] = Counter()

    def _of(self, kind: Literal["HOST", "MAC", "NAME", "OID"], value: str) -> str:
        token = self._tokens.get((kind, value))
        if token is None:
            self._used[kind] += 1
            token = self._tokens[kind, value] = f"{kind}_{self._used[kind]}"
            self.values[token] = value
        return token

    def host(self, value: str) -> str:
        return self._of("HOST", value)

    def mac(self, value: str) -> str:
        return self._of("MAC", value)

    def name(self, value: str) -> str:
        return self._of("NAME", value)

    def oid(self, value: str) -> str:
        return self._of("OID", value)

    def hosts(self, values: Iterable[str]) -> list[str]:
        return [self.host(v) for v in values]

    def macs(self, values: Iterable[str]) -> list[str]:
        return [self.mac(v) for v in values]


def _describe(finding: Finding, t: Tokens) -> Facts:
    match finding:
        case RetransmissionFinding(evidence=e):
            (source, sport), (target, dport) = finding.ends()
            return {
                "sender": t.host(source),
                "sender_port": sport,
                "receiver": t.host(target),
                "receiver_port": dport,
                "retransmitted_segments": e.retransmitted_segments,
                "data_segments": e.total_data_segments,
                "retransmitted_percent": round(100 * e.retransmission_rate, 2),
            }
        case ZeroWindowFinding(evidence=e):
            (source, sport), (target, dport) = finding.ends()
            return {
                "stalled_receiver": t.host(source),
                "stalled_receiver_port": sport,
                "waiting_sender": t.host(target),
                "waiting_sender_port": dport,
                "zero_window_segments": e.zero_window_count,
                "episodes": e.episodes,
                "total_stall_seconds": round(e.total_duration_s, 3),
                "longest_stall_seconds": round(e.max_duration_s, 3),
                "still_stalled_at_end_of_capture": e.unrecovered_at_end,
            }
        case RstStormFinding(evidence=e):
            samples: list[Facts] = []
            for value in e.sample_dsts:
                ip, port = split_endpoint(value)
                samples.append({"host": t.host(ip), "port": port})
            return {
                "sender_of_resets": t.host(finding.key),
                "resets_total": e.total_rst_count,
                "resets_in_busiest_10_seconds": e.peak_10s_count,
                "distinct_target_hosts": e.distinct_dst_ips,
                "distinct_target_ports": e.distinct_dst_ports,
                "sample_targets": samples,
            }
        case DuplicateIpFinding(evidence=e):
            return {
                "address": t.host(e.ip),
                "claimed_by": t.macs(e.macs),
                "changes_of_owner": e.alternation_count,
                "vlans": e.vlan_contexts,
            }
        case GratuitousArpFinding(evidence=e):
            return {
                "sender": t.mac(e.mac),
                "announcements_total": e.total_garp_count,
                "announcements_in_busiest_10_seconds": e.peak_10s_count,
                "announced_addresses": t.hosts(e.ips_announced),
                "sent_as_requests": e.opcodes.request,
                "sent_as_replies": e.opcodes.reply,
            }
        case SpoofingFinding(evidence=e):
            return {
                "suspect": t.mac(e.attacker_mac),
                "contested_addresses": t.hosts(e.contested_ips),
                "other_claimants": t.macs(e.legitimate_peer_macs),
                "unsolicited_replies": e.unsolicited_reply_count,
                "claims_by_suspect": e.total_claims_by_mac,
                "vlans": e.vlan_contexts,
            }
        case DoubleTagFinding(evidence=e):
            return {
                "outer_vlan": e.outer_vid,
                "inner_vlan": e.inner_vid,
                "outer_tag_type": e.outer_tpid,
                "inner_tag_type": e.inner_tpid,
                "frames": e.frame_count,
                "senders": t.macs(e.src_macs),
            }
        case VlanMismatchFinding(evidence=e):
            return {
                "device": t.mac(e.mac),
                "seen_in_vlans": e.vlan_contexts,
                "addresses_in_more_than_one_of_them": t.hosts(e.overlapping_ips),
                "arp_seen_in_both": e.arp_overlap,
            }
        case ReservedVlanFinding(evidence=e):
            return {
                "vlan": e.vlan_id,
                "frames": e.frame_count,
                "senders": t.macs(e.src_macs),
                "tag_types": e.tpids,
            }
        case SnmpTrapFinding(evidence=e):
            known = e.trap_id in STANDARD_TRAPS
            return {
                "agent": t.host(e.agent_ip),
                "trap": e.trap_id if known else t.oid(e.trap_id),
                "versions": e.snmp_versions,
                "message_types": e.pdu_types,
                "traps": e.trap_count,
                "uses_default_community": e.uses_default_community,
            }
        case DnsFailureFinding(evidence=e):
            return {
                "client": t.host(e.client_ip),
                "name": t.name(e.qname),
                "outcome": e.rcode,
                "record_types": [q if q in QUERY_TYPES else "OTHER" for q in e.qtypes],
                "servers": t.hosts(e.server_ips),
                "failed_lookups": e.failure_count,
                "queries_including_retries": e.raw_query_count,
            }


def build(findings: Sequence[Finding]) -> tuple[list[Facts], Tokens]:
    """Facts for each finding, numbered from 1, and the tokens they use."""
    tokens = Tokens()
    facts: list[Facts] = [
        {"id": number, "type": f.type, "severity": f.severity, **_describe(f, tokens)}
        for number, f in enumerate(findings, 1)
    ]
    return facts, tokens
