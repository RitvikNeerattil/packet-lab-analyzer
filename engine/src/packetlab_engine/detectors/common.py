"""Shared bounded tables, evidence and inclusive sliding windows."""

from collections import Counter, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from itertools import islice

from packetlab_engine.model import EvidenceValue, Finding, FindingType, Limits, Severity

SECOND = 1_000_000_000
RANK = {level: i for i, level in enumerate(Severity)}


def seconds(ns: int) -> float:
    return ns / SECOND


def severity(high: bool, medium: bool = True) -> Severity:
    return Severity.HIGH if high else Severity.MEDIUM if medium else Severity.LOW


# DNS names and trap ids come from the evidence, since a name may itself contain the "|" that
# separates the parts of a key.
TITLES = {
    FindingType.TCP_RETRANSMISSION: "TCP retransmissions on {flow}",
    FindingType.TCP_ZERO_WINDOW: "TCP zero window on {flow}",
    FindingType.TCP_RST_STORM: "TCP reset storm from {key}",
    FindingType.ARP_DUPLICATE_IP: "Duplicate IP address {key}",
    FindingType.ARP_GRATUITOUS: "Gratuitous ARP burst from {key}",
    FindingType.ARP_SPOOFING: "Possible ARP spoofing by {key}",
    FindingType.VLAN_DOUBLE_TAG: "Double VLAN tag, {outer_vid} outside {inner_vid}",
    FindingType.VLAN_MISMATCH: "Host {key} seen in more than one VLAN",
    FindingType.VLAN_RESERVED_ID: "Reserved VLAN ID {key} in use",
    FindingType.SNMP_TRAP: "SNMP trap {trap_id} from {agent_ip}",
    FindingType.DNS_FAILURE: "DNS {rcode} for {qname} from {client_ip}",
}


def title(kind: FindingType, key: str, evidence: dict[str, EvidenceValue]) -> str:
    return TITLES[kind].format(**{**evidence, "key": key, "flow": key.replace(">", " -> ")})


@dataclass(slots=True)
class Span:
    first: int = 0
    last: int = 0
    count: int = 0
    truncated: bool = False

    def add(self, ts: int) -> None:
        if not self.count:
            self.first = ts
        self.last = ts
        self.count += 1

    def finding(
        self,
        kind: FindingType,
        key: str,
        level: Severity,
        *,
        timestamps: bool = True,
        **fields: EvidenceValue,
    ) -> Finding:
        if timestamps:
            fields.update(first_ts=seconds(self.first), last_ts=seconds(self.last))
        for name, value in fields.items():
            if isinstance(value, list) and len(value) > 10:
                fields[name] = value[:10]
                self.truncated = True
        return Finding(
            kind,
            key,
            level,
            title(kind, key, fields),
            self.first,
            self.last,
            self.count,
            fields,
            self.truncated,
        )


class Family:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.warnings: set[str] = set()
        self.members: Counter[str] = Counter()

    def lost(self, *kinds: FindingType) -> None:
        self.warnings.update(f"DETECTOR_INCOMPLETE:{kind}" for kind in kinds)

    def entry[K, V](
        self, table: dict[K, V], key: K, create: Callable[[], V], *kinds: FindingType
    ) -> V | None:
        if key not in table:
            if len(table) >= self.limits.max_tracked_keys:
                self.lost(*kinds)
                return None
            table[key] = create()
        return table[key]

    def reserve(self, table: str, *kinds: FindingType) -> bool:
        if self.members[table] >= self.limits.max_set_members:
            self.lost(*kinds)
            return False
        self.members[table] += 1
        return True

    def sample[T](
        self, span: Span, items: list[T], item: T, kind: FindingType, size: int = 10
    ) -> None:
        if item in items:
            return
        if len(items) >= size or not self.reserve(kind.value, kind):
            span.truncated = True
        else:
            items.append(item)

    def collect(self, rows: Iterable[Finding]) -> list[Finding]:
        """Keep the most severe findings of each type, holding at most twice the limit."""
        limit = self.limits.max_findings_per_detector
        kept: dict[FindingType, list[Finding]] = {}

        def trim(found: list[Finding]) -> None:
            if len(found) > limit:
                self.lost(found[0].type)
                found.sort(key=lambda f: (RANK[f.severity], f.key))
                del found[limit:]

        for row in rows:
            found = kept.setdefault(row.type, [])
            found.append(row)
            if len(found) >= 2 * limit:
                trim(found)
        for found in kept.values():
            trim(found)
        return [row for found in kept.values() for row in found]


@dataclass(slots=True)
class Peak(Span):
    times: deque[int] = field(default_factory=deque)
    peak: int = 0
    start: int = 0
    end: int = 0

    def burst(
        self, kind: FindingType, key: str, level: Severity, **fields: EvidenceValue
    ) -> Finding:
        return self.finding(
            kind,
            key,
            level,
            timestamps=False,
            peak_10s_count=self.peak,
            peak_window_start_ts=seconds(self.start),
            peak_window_end_ts=seconds(self.end),
            **fields,
        )


class Windows:
    """Global expiry frees capacity even when an old source goes silent."""

    def __init__(self) -> None:
        self.events: deque[tuple[int, Peak]] = deque()

    def record(self, owner: Family, kind: FindingType, row: Peak, ts: int) -> None:
        row.add(ts)
        while self.events and self.events[0][0] < ts - 10 * SECOND:
            self.events.popleft()[1].times.popleft()
        if len(self.events) >= owner.limits.max_window_events:
            owner.lost(kind)
            return
        self.events.append((ts, row))
        row.times.append(ts)
        if len(row.times) > row.peak:
            row.peak = len(row.times)
            row.start = row.times[0]
            row.end = ts


def first_ten[T](values: Iterable[T]) -> list[T]:
    return list(islice(values, 10))
