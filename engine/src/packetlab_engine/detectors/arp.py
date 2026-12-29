from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from heapq import nsmallest
from ipaddress import IPv4Address
from itertools import islice

from packetlab_engine.model import Arp, CaptureWindow, Finding, FindingType, Limits, Packet

from .common import SECOND, Family, Peak, Span, Windows, severity

UNSPECIFIED = str(IPv4Address(0))

DUP = FindingType.ARP_DUPLICATE_IP
SPOOF = FindingType.ARP_SPOOFING
GARP = FindingType.ARP_GRATUITOUS
ZERO_MAC = "00:00:00:00:00:00"
type Request = tuple[str, str, str]


@dataclass(slots=True)
class Announcements(Peak):
    ips: list[str] = field(default_factory=list)
    requests: int = 0


@dataclass(slots=True)
class Claim:
    order: int
    count: int = 0


@dataclass(slots=True)
class Domain(Span):
    previous: str | None = None
    alternations: int = 0
    claims: dict[str, Claim] = field(default_factory=dict)


@dataclass(slots=True)
class Conflict(Span):
    order: dict[str, int] = field(default_factory=dict)
    counts: Counter[str] = field(default_factory=Counter)
    contexts: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Sender(Span):
    replies: dict[tuple[str, str], int] = field(default_factory=dict)


class ARP(Family):
    def __init__(self, limits: Limits):
        super().__init__(limits)
        self.announcements: dict[str, Announcements] = {}
        self.windows = Windows()
        self.domains: dict[tuple[str, str], Domain] = {}
        self.senders: dict[str, Sender] = {}
        self.requests: deque[tuple[int, Request, Request]] = deque()
        self.index: Counter[Request] = Counter()
        self.lost_requests = False

    def unsolicited(self, a: Arp, ctx: str, ts: int) -> bool:
        while self.requests and self.requests[0][0] < ts - 2 * SECOND:
            _, ip, mac = self.requests.popleft()
            for key in (ip, mac):
                self.index[key] -= 1
                if not self.index[key]:
                    del self.index[key]
        if a.opcode == 1:
            if len(self.requests) >= self.limits.max_arp_requests:
                self.lost(SPOOF)
                self.lost_requests = True
            else:
                ip = (ctx, a.target_ip, a.sender_ip)
                mac = (ctx, a.target_ip, a.sender_mac)
                self.requests.append((ts, ip, mac))
                self.index.update((ip, mac))
            return False
        return (
            a.sender_ip == a.target_ip
            or a.target_mac == ZERO_MAC
            or (
                (ctx, a.sender_ip, a.target_ip) not in self.index
                and (ctx, a.sender_ip, a.target_mac) not in self.index
            )
        )

    def on_packet(self, pkt: Packet) -> None:
        a = pkt.arp
        if not a or a.opcode not in (1, 2):
            return
        ip, mac, ctx, ts = a.sender_ip, a.sender_mac, pkt.vlan_context, pkt.ts_ns
        if ip == a.target_ip and ip != UNSPECIFIED:
            row = self.entry(self.announcements, mac, Announcements, GARP)
            if row:
                self.windows.record(self, GARP, row, ts)
                row.requests += int(a.opcode == 1)
                self.sample(row, row.ips, ip, GARP)
        if mac in (ZERO_MAC, "ff:ff:ff:ff:ff:ff"):
            return
        unsolicited = self.unsolicited(a, ctx, ts)
        if ip == UNSPECIFIED:
            return
        pair = (ctx, ip)
        sender = self.entry(self.senders, mac, Sender, SPOOF)
        if sender:
            sender.add(ts)
        domain = self.entry(self.domains, pair, Domain, DUP, SPOOF)
        if not domain:
            return
        if mac not in domain.claims:
            if not self.reserve("claims", DUP, SPOOF):
                return
            domain.claims[mac] = Claim(self.members["claims"])
        elif domain.previous != mac:
            domain.alternations += 1
        domain.add(ts)
        domain.previous = mac
        domain.claims[mac].count += 1
        if sender:
            sender.replies[pair] = sender.replies.get(pair, 0) + int(unsolicited)

    def duplicates(self) -> Iterator[Finding]:
        conflicts: dict[str, Conflict] = {}
        for (ctx, ip), domain in self.domains.items():
            if not domain.alternations:
                continue
            row = conflicts.setdefault(ip, Conflict(first=domain.first, last=domain.last))
            row.last = max(row.last, domain.last)
            row.count += domain.alternations
            row.contexts.append(ctx)
            for mac, claim in domain.claims.items():
                row.counts[mac] += claim.count
                row.order[mac] = min(row.order.get(mac, claim.order), claim.order)
        for ip, row in conflicts.items():
            macs = nsmallest(10, row.order, key=row.order.__getitem__)
            row.truncated = len(row.counts) > 10
            yield row.finding(
                DUP,
                ip,
                severity(row.count >= 5 or len(row.counts) >= 3),
                ip=ip,
                macs=macs,
                alternation_count=row.count,
                claim_counts_by_mac={m: row.counts[m] for m in macs},
                vlan_contexts=row.contexts,
            )

    def spoofing(self) -> Iterator[Finding]:
        for mac, sender in self.senders.items():
            pairs = 0
            replies = 0
            ips: dict[str, None] = {}
            contexts: dict[str, None] = {}
            peers: dict[str, int] = {}
            for pair, n in sender.replies.items():
                domain = self.domains[pair]
                if len(domain.claims) < 2:
                    continue
                pairs += 1
                replies += n
                contexts[pair[0]] = None
                ips[pair[1]] = None
                # At most one of the first twelve is the sender. Keep an
                # eleventh peer to signal truncation without a quadratic scan.
                for peer, claim in islice(domain.claims.items(), 12):
                    if peer != mac:
                        peers[peer] = min(peers.get(peer, claim.order), claim.order)
                if len(peers) > 22:
                    peers = {k: peers[k] for k in nsmallest(11, peers, key=peers.__getitem__)}
            if pairs >= 2 and replies >= 3:
                span = Span(sender.first, sender.last, replies)
                yield span.finding(
                    SPOOF,
                    mac,
                    severity(replies >= 10 or pairs >= 5),
                    attacker_mac=mac,
                    contested_ips=list(ips),
                    legitimate_peer_macs=nsmallest(11, peers, key=peers.__getitem__),
                    unsolicited_reply_count=replies,
                    total_claims_by_mac=sender.count,
                    vlan_contexts=list(contexts),
                )

    def rows(self) -> Iterator[Finding]:
        yield from self.duplicates()
        if not self.lost_requests:
            yield from self.spoofing()
        for mac, row in self.announcements.items():
            if row.peak >= 5:
                yield row.burst(
                    GARP,
                    mac,
                    severity(row.peak >= 20, row.peak >= 10),
                    mac=mac,
                    total_garp_count=row.count,
                    ips_announced=row.ips,
                    opcodes={"request": row.requests, "reply": row.count - row.requests},
                )

    def finish(self, window: CaptureWindow) -> list[Finding]:
        return self.collect(self.rows())
