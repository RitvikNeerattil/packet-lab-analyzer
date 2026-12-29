"""Bounded traffic counters and a pairwise-coarsened timeline."""

from collections import Counter
from dataclasses import dataclass
from heapq import nlargest

from .model import Finding, Limits, Packet, Severity
from .reader import NS


@dataclass(slots=True)
class Counts:
    sent: int = 0
    received: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    start: int = 0
    end: int = 0

    def add(self, p: Packet, reverse: bool = False) -> None:
        if not self.packets:
            self.start = p.ts_ns
        self.end = p.ts_ns
        if reverse:
            self.received += 1
            self.received_bytes += p.wire_len
        else:
            self.sent += 1
            self.sent_bytes += p.wire_len

    @property
    def packets(self) -> int:
        return self.sent + self.received

    @property
    def total(self) -> int:
        return self.sent_bytes + self.received_bytes


def _top[K](table: dict[K, Counts], limit: int) -> list[tuple[K, Counts]]:
    return nlargest(limit, table.items(), key=lambda row: (row[1].total, row[1].packets))


type Flow = tuple[str, str, int, str, int]


class Stats:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.all = Counts()
        self.backwards = 0
        self.protocols: dict[tuple[str, str], Counts] = {}
        self.hosts: dict[str, Counts] = {}
        self.flows: dict[Flow, Counts] = {}
        self.warnings: set[str] = set()
        self.width = 100_000_000
        self.buckets: list[Counts] = []

    def timestamp(self, ts: int) -> int:
        if self.all.packets and ts < self.all.end:
            self.backwards += 1
            return self.all.end
        return ts

    def add(self, p: Packet) -> None:
        self.all.add(p)
        elapsed = p.ts_ns - self.all.start
        while elapsed >= 120 * self.width:
            for a, b in zip(self.buckets[::2], self.buckets[1::2], strict=False):
                a.sent += b.sent
                a.sent_bytes += b.sent_bytes
            self.buckets = self.buckets[::2]
            self.width *= 2
        idx = elapsed // self.width
        while len(self.buckets) <= idx:
            self.buckets.append(Counts())
        self.buckets[idx].add(p)
        for key in p.protocols:
            self.protocols.setdefault(key, Counts()).add(p)
        if p.src_ip is None or p.dst_ip is None:
            return
        for ip, reverse in ((p.src_ip, False), (p.dst_ip, True)):
            if ip not in self.hosts and len(self.hosts) >= self.limits.max_hosts:
                self.warnings.add("STATS_INCOMPLETE:talkers")
                continue
            self.hosts.setdefault(ip, Counts()).add(p, reverse)
        if p.src_port is None or p.dst_port is None:
            return
        proto = "UDP" if p.is_udp else "TCP"
        forward = (proto, p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        backward = (proto, p.dst_ip, p.dst_port, p.src_ip, p.src_port)
        if forward in self.flows:
            self.flows[forward].add(p)
        elif backward in self.flows:
            self.flows[backward].add(p, True)
        elif len(self.flows) < self.limits.max_conversations:
            self.flows[forward] = Counts()
            self.flows[forward].add(p)
        else:
            self.warnings.add("STATS_INCOMPLETE:conversations")

    def serialize(self, findings: list[Finding], truncated: bool) -> dict[str, object]:
        total = self.all
        severity = Counter(f.severity for f in findings)
        summary = {
            "packets_parsed": total.packets,
            "total_wire_bytes": total.total,
            "duration_s": (total.end - total.start) / NS,
            "first_ts": total.start / NS,
            "last_ts": total.end / NS,
            "link_types": ["Ethernet"],
            "out_of_order_timestamps": self.backwards,
            "finding_counts_by_severity": {s.value: severity[s] for s in Severity},
            "packets_truncated": truncated,
        }
        caps: dict[str, int | bool] = {"packets_truncated": truncated}
        for name, n, cap in (
            ("protocols", len(self.protocols), 25),
            ("talkers", len(self.hosts), 50),
            ("conversations", len(self.flows), 100),
            ("findings", len(findings), 200),
        ):
            caps[name + "_truncated"] = n > cap
            caps["total_" + name] = n
        events = Counter((f.first_ts_ns - total.start) // self.width for f in findings[:200])
        return {
            "summary": summary,
            "truncation": caps,
            "protocols": [
                {
                    "layer": layer,
                    "name": name,
                    "packets": c.packets,
                    "bytes": c.total,
                    "percent_packets": round(100 * c.packets / total.packets, 2),
                }
                for (layer, name), c in _top(self.protocols, 25)
            ],
            "talkers": [
                {
                    "ip": ip,
                    "tx_packets": c.sent,
                    "rx_packets": c.received,
                    "tx_bytes": c.sent_bytes,
                    "rx_bytes": c.received_bytes,
                    "total_packets": c.packets,
                    "total_bytes": c.total,
                }
                for ip, c in _top(self.hosts, 50)
            ],
            "conversations": [
                {
                    "protocol": proto,
                    "src_ip": a,
                    "src_port": x,
                    "dst_ip": b,
                    "dst_port": y,
                    "packets_a_to_b": c.sent,
                    "packets_b_to_a": c.received,
                    "bytes_a_to_b": c.sent_bytes,
                    "bytes_b_to_a": c.received_bytes,
                    "total_bytes": c.total,
                    "start_ts": c.start / NS,
                    "end_ts": c.end / NS,
                }
                for (proto, a, x, b, y), c in _top(self.flows, 100)
            ],
            "timeline_buckets": [
                {
                    "index": i,
                    "start_ts": (total.start + i * self.width) / NS,
                    "end_ts": (total.start + (i + 1) * self.width) / NS,
                    "packets": c.packets,
                    "bytes": c.total,
                    "anomaly_events": events[i],
                }
                for i, c in enumerate(self.buckets)
            ],
        }
