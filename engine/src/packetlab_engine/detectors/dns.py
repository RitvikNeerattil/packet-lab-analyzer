from dataclasses import dataclass, field

from packetlab_engine.model import CaptureWindow, Finding, FindingType, Limits, Packet

from .common import SECOND, Family, Span, severity

DNS_FAILURE = FindingType.DNS_FAILURE
ERRORS = {2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
EXCLUDED = {"224.0.0.251", "224.0.0.252", "ff02::fb", "ff02::1:3"}
TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    43: "DS",
    46: "RRSIG",
    48: "DNSKEY",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
    257: "CAA",
}
type Exchange = tuple[bool, str, int, str, int, int]
type Question = tuple[str, int]
type Group = tuple[str, str, int]


@dataclass(slots=True, eq=False)
class Query:
    ts: int
    group: Group
    server: str
    previous: Query | None
    following: Query | None = None
    answered_after: int | None = None
    raw: int = 1


@dataclass(slots=True)
class Failure(Span):
    raw: int = 0
    types: list[str] = field(default_factory=list)
    servers: list[str] = field(default_factory=list)


class DNS(Family):
    def __init__(self, limits: Limits):
        super().__init__(limits)
        self.pending: dict[Query, None] = {}
        self.exchanges: dict[Exchange, dict[Question, Query]] = {}
        self.tails: dict[Group, Query] = {}
        self.failures: dict[tuple[str, str, str], Failure] = {}
        self.stopped = False

    def failure(self, q: Query, code: str, ts: int, new: bool = True) -> None:
        client, name, qt = q.group
        row = self.entry(self.failures, (client, name, code), Failure, DNS_FAILURE)
        if row:
            if new:
                row.add(ts)
            else:
                row.last = ts
            row.raw += q.raw
            self.sample(row, row.types, TYPES.get(qt, f"TYPE{qt}"), DNS_FAILURE)
            self.sample(row, row.servers, q.server, DNS_FAILURE, 5)

    def query(self, key: Exchange, question: Question, ts: int) -> None:
        bucket = self.exchanges.get(key)
        if bucket and question in bucket:
            bucket[question].raw += 1
            return
        if len(self.pending) >= self.limits.max_tracked_keys:
            self.stopped = True
            self.lost(DNS_FAILURE)
            return
        group = (key[1], *question)
        q = Query(ts, group, key[3], self.tails.get(group))
        if q.previous:
            q.previous.following = q
        self.tails[group] = q
        self.pending[q] = None
        self.exchanges.setdefault(key, {})[question] = q

    def answer(self, key: Exchange, question: Question | None, rcode: int, ts: int) -> None:
        bucket = self.exchanges.get(key)
        if not bucket:
            return
        if question is None:
            if len(bucket) != 1:
                return
            question = next(iter(bucket))
        q = bucket.pop(question, None)
        if not q:
            return
        if not bucket:
            del self.exchanges[key]
        del self.pending[q]
        # Leave a marker on the immediate predecessor. At finish a single
        # reverse pass propagates the nearest answer to all earlier queries.
        if q.previous:
            q.previous.following = q.following
            if q.previous.answered_after is None:
                q.previous.answered_after = q.ts
        if q.following:
            q.following.previous = q.previous
        elif q.previous:
            self.tails[q.group] = q.previous
        else:
            del self.tails[q.group]
        if rcode in ERRORS:
            self.failure(q, ERRORS[rcode], ts)

    def on_packet(self, pkt: Packet) -> None:
        if (
            not pkt.dns
            or pkt.is_fragment
            or not (pkt.is_udp or pkt.tcp)
            or pkt.src_ip is None
            or pkt.dst_ip is None
            or pkt.src_port is None
            or pkt.dst_port is None
            or pkt.src_ip in EXCLUDED
            or pkt.dst_ip in EXCLUDED
            or pkt.src_port in (137, 5353, 5355)
            or pkt.dst_port in (137, 5353, 5355)
        ):
            return
        for msg in pkt.dns[:16]:
            if self.stopped:
                return
            question = None
            if msg.question_count:
                if msg.qname is None or msg.qtype is None:
                    continue
                question = (msg.qname.lower().removesuffix("."), msg.qtype)
            if msg.is_response and pkt.src_port == 53:
                self.answer(
                    (pkt.is_udp, pkt.dst_ip, pkt.dst_port, pkt.src_ip, 53, msg.txid),
                    question,
                    msg.rcode,
                    pkt.ts_ns,
                )
            elif not msg.is_response and pkt.dst_port == 53 and question is not None:
                self.query(
                    (pkt.is_udp, pkt.src_ip, pkt.src_port, pkt.dst_ip, 53, msg.txid),
                    question,
                    pkt.ts_ns,
                )

    def timeouts(self, end: int) -> None:
        nearest: dict[Group, int] = {}
        for q in reversed(self.pending):
            if q.answered_after is not None:
                nearest[q.group] = q.answered_after
            q.answered_after = nearest.get(q.group)
        starts: dict[Group, int] = {}
        for q in self.pending:
            if end - q.ts < 5 * SECOND or (
                q.answered_after is not None and q.answered_after - q.ts <= 10 * SECOND
            ):
                continue
            new = q.group not in starts or q.ts - starts[q.group] > 10 * SECOND
            if new:
                starts[q.group] = q.ts
            self.failure(q, "TIMEOUT", q.ts, new)

    def finish(self, window: CaptureWindow) -> list[Finding]:
        if not self.stopped:
            self.timeouts(window.end_ns)
        return self.collect(
            row.finding(
                DNS_FAILURE,
                f"{client}|{name}|{code}",
                severity(
                    code in ("SERVFAIL", "REFUSED") or (code == "TIMEOUT" and row.count >= 3),
                    code == "TIMEOUT" or row.count >= 5,
                ),
                client_ip=client,
                qname=name,
                rcode=code,
                qtypes=row.types,
                server_ips=row.servers,
                failure_count=row.count,
                raw_query_count=row.raw,
            )
            for (client, name, code), row in self.failures.items()
        )
