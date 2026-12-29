from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from packetlab_engine.model import CaptureWindow, Finding, FindingType, Limits, Packet

from .common import Family, Span, first_ten, severity

UNSPECIFIED = str(IPv4Address(0))

DOUBLE = FindingType.VLAN_DOUBLE_TAG
RESERVED = FindingType.VLAN_RESERVED_ID
MISMATCH = FindingType.VLAN_MISMATCH


@dataclass(slots=True)
class Frames(Span):
    sources: list[str] = field(default_factory=list)
    tpids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Host(Span):
    paths: dict[str, dict[str, bool]] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)

    def report(self, mac: str) -> Iterator[Finding]:
        interfaces: set[str] = set()
        shared: set[str] = set()
        overlap = []
        arp = False
        for ip, paths in self.paths.items():
            if len(paths) > 1:
                shared.update(paths)
                overlap.append(ip)
                arp |= sum(paths.values()) >= 2
            elif any(paths.values()):
                interfaces.update(paths)
        if overlap and (arp or len(interfaces) < 2):
            contexts = first_ten(self.counts)
            self.truncated = len(self.counts) > 10
            yield self.finding(
                MISMATCH,
                mac,
                severity(arp or len(shared) >= 3),
                mac=mac,
                vlan_contexts=contexts,
                overlapping_ips=overlap,
                arp_overlap=arp,
                packet_counts_by_vlan={c: self.counts[c] for c in contexts},
            )


class VLAN(Family):
    def __init__(self, limits: Limits):
        super().__init__(limits)
        self.doubles: dict[tuple[int, int], Frames] = {}
        self.reserved = Frames()
        self.hosts: dict[str, Host] = {}
        self.incomplete = False

    def on_packet(self, pkt: Packet) -> None:
        mac = pkt.eth_src
        if not mac:
            return
        tags = pkt.vlan_tags[:2]
        if len(tags) == 2 and tags[0].tpid == tags[1].tpid == 0x8100:
            row = self.entry(self.doubles, (tags[0].vid, tags[1].vid), Frames, DOUBLE)
            if row:
                row.add(pkt.ts_ns)
                self.sample(row, row.sources, mac, DOUBLE)
        reserved = False
        for tag in tags:
            if tag.vid == 4095 and tag.tpid in (0x8100, 0x88A8):
                reserved = True
                self.sample(self.reserved, self.reserved.tpids, hex(tag.tpid), RESERVED)
        if reserved:
            self.reserved.add(pkt.ts_ns)
            self.sample(self.reserved, self.reserved.sources, mac, RESERVED)
        ip = pkt.src_ip
        if pkt.arp:
            if pkt.arp.sender_mac != mac:
                return
            ip = pkt.arp.sender_ip
        if not ip or ip in (UNSPECIFIED, "::"):
            return
        host = self.entry(self.hosts, mac, Host, MISMATCH)
        if not host:
            self.incomplete = True
            return
        ctx = pkt.vlan_context
        paths = host.paths.get(ip)
        if (not paths or ctx not in paths) and not self.reserve("paths", MISMATCH):
            self.incomplete = True
            return
        paths = host.paths.setdefault(ip, {})
        paths[ctx] = paths.get(ctx, False) or pkt.arp is not None
        host.counts[ctx] += 1
        host.add(pkt.ts_ns)

    def rows(self) -> Iterator[Finding]:
        for (outer, inner), row in self.doubles.items():
            yield row.finding(
                DOUBLE,
                f"{outer}>{inner}",
                severity(row.count >= 10),
                outer_vid=outer,
                inner_vid=inner,
                outer_tpid="0x8100",
                inner_tpid="0x8100",
                frame_count=row.count,
                src_macs=row.sources,
            )
        r = self.reserved
        if r.count:
            yield r.finding(
                RESERVED,
                "4095",
                severity(r.count >= 10),
                vlan_id=4095,
                frame_count=r.count,
                src_macs=r.sources,
                tpids=r.tpids,
            )
        if not self.incomplete:
            for mac, host in self.hosts.items():
                yield from host.report(mac)

    def finish(self, window: CaptureWindow) -> list[Finding]:
        return self.collect(self.rows())
