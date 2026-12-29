from collections.abc import Iterator
from dataclasses import dataclass, field

from packetlab_engine.model import (
    CaptureWindow,
    Finding,
    FindingType,
    Limits,
    Packet,
    Tcp,
    format_endpoint,
)

from .common import Family, Peak, Span, Windows, seconds, severity

RETRANS = FindingType.TCP_RETRANSMISSION
ZERO = FindingType.TCP_ZERO_WINDOW
RST = FindingType.TCP_RST_STORM
SPACE = 1 << 32


@dataclass(slots=True)
class Direction:
    syn: int | None = None
    syn_ack: int | None = None
    probe_ack: int | None = None
    anchor: int | None = None
    maximum: int | None = None
    ranges: list[tuple[int, int]] = field(default_factory=list)
    data: int = 0
    retrans: Span = field(default_factory=Span)
    octets: int = 0
    samples: list[int] = field(default_factory=list)
    zero: Span = field(default_factory=Span)
    opened: int | None = None
    episodes: int = 0
    total: int = 0
    longest: int = 0

    def close(self, ts: int) -> None:
        if self.opened is not None:
            duration = ts - self.opened
            self.total += duration
            self.longest = max(self.longest, duration)
            self.opened = None

    def advertise(self, t: Tcp, ts: int) -> None:
        if t.window:
            self.probe_ack = None
            self.close(ts)
        else:
            self.probe_ack = t.ack
            self.zero.add(ts)
            if self.opened is None:
                self.opened = ts
                self.episodes += 1

    def report(self, key: str, end: int) -> Iterator[Finding]:
        n = self.retrans.count
        if n >= 3 and n * 100 >= self.data:
            yield self.retrans.finding(
                RETRANS,
                key,
                severity(n >= 20 or n * 10 >= self.data, n >= 5 or n * 100 >= 3 * self.data),
                timestamps=False,
                retransmitted_segments=n,
                total_data_segments=self.data,
                retransmission_rate=round(n / self.data, 4),
                retransmitted_bytes=self.octets,
                first_retrans_ts=seconds(self.retrans.first),
                last_retrans_ts=seconds(self.retrans.last),
                sample_seqs=self.samples,
            )
        open_end = self.opened is not None
        self.close(end)
        z = self.zero.count
        if z >= 2 or self.longest >= 100_000_000:
            yield self.zero.finding(
                ZERO,
                key,
                severity(
                    z >= 10 or self.longest >= 2_000_000_000, z >= 3 or self.longest >= 500_000_000
                ),
                zero_window_count=z,
                episodes=self.episodes,
                total_duration_s=round(seconds(self.total), 4),
                max_duration_s=round(seconds(self.longest), 4),
                unrecovered_at_end=open_end,
            )


@dataclass(slots=True)
class Storm(Peak):
    ips: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    destinations: list[str] = field(default_factory=list)


class TCP(Family):
    def __init__(self, limits: Limits):
        super().__init__(limits)
        self.connections: dict[tuple[str, str], tuple[Direction, Direction]] = {}
        self.intervals = 0
        self.storms: dict[str, Storm] = {}
        self.windows = Windows()

    def reset(self, d: Direction) -> None:
        self.intervals -= len(d.ranges)
        d.ranges.clear()
        d.anchor = d.maximum = None

    def segment(self, d: Direction, peer: Direction, t: Tcp, ts: int) -> None:
        if d.anchor is None:
            d.anchor = t.seq
        if not t.payload_len:
            return
        if t.ack_set and not (t.syn or t.fin or t.rst) and t.payload_len == 1:
            if d.maximum is not None and t.seq == (d.maximum - 1) % SPACE:
                return
            if peer.probe_ack is not None and (peer.probe_ack - t.seq) % SPACE in (0, 1):
                return
        reference = d.maximum if d.maximum is not None else d.anchor
        delta = (t.seq - reference + SPACE // 2) % SPACE - SPACE // 2
        start = reference + delta + int(t.syn)
        end = start + t.payload_len
        d.data += 1
        ranges = d.ranges
        i = 0
        while i < len(ranges) and ranges[i][1] < start:
            i += 1
        if i < len(ranges) and ranges[i][0] <= start and ranges[i][1] >= end:
            d.retrans.add(ts)
            d.octets += t.payload_len
            if len(d.samples) < 5:
                d.samples.append(t.seq)
            else:
                d.retrans.truncated = True
            return
        d.maximum = end if d.maximum is None else max(end, d.maximum)
        j = i
        while j < len(ranges) and ranges[j][0] <= end:
            start = min(start, ranges[j][0])
            end = max(end, ranges[j][1])
            j += 1
        change = 1 - (j - i)
        drop = len(ranges) + change > self.limits.max_seq_intervals_per_flow
        if self.intervals + change - int(drop) > self.limits.max_seq_intervals_total:
            self.lost(RETRANS)
            return
        ranges[i:j] = [(start, end)]
        if drop:
            ranges.pop(0)
        self.intervals += change - int(drop)

    def on_packet(self, pkt: Packet) -> None:
        t = pkt.tcp
        if (
            not t
            or pkt.is_fragment
            or pkt.is_mirror_duplicate
            or pkt.src_ip is None
            or pkt.dst_ip is None
            or pkt.src_port is None
            or pkt.dst_port is None
        ):
            return
        ts = pkt.ts_ns
        src = format_endpoint(pkt.src_ip, pkt.src_port)
        dst = format_endpoint(pkt.dst_ip, pkt.dst_port)
        if t.rst:
            row = self.entry(self.storms, pkt.src_ip, Storm, RST)
            if row:
                self.windows.record(self, RST, row, ts)
                if pkt.dst_ip not in row.ips and self.reserve("rst_ips", RST):
                    row.ips.add(pkt.dst_ip)
                if pkt.dst_port not in row.ports and self.reserve("rst_ports", RST):
                    row.ports.add(pkt.dst_port)
                self.sample(row, row.destinations, dst, RST, 5)
        pair = (src, dst) if src <= dst else (dst, src)
        if pair not in self.connections:
            if len(self.connections) >= self.limits.max_tcp_connections:
                self.lost(RETRANS, ZERO)
                return
            self.connections[pair] = (Direction(), Direction())
        d, peer = self.connections[pair]
        if src > dst:
            d, peer = peer, d
        if t.rst:
            for side in (d, peer):
                side.close(ts)
                side.probe_ack = None
        if t.syn and not t.ack_set and d.syn != t.seq:
            for side in (d, peer):
                self.reset(side)
                side.opened = side.probe_ack = None
            d.syn = t.seq
        if t.syn and t.ack_set and d.syn_ack != t.seq:
            self.reset(d)
            d.syn_ack = t.seq
        if not t.syn and not t.rst:
            d.advertise(t, ts)
        self.segment(d, peer, t, ts)

    def rows(self, end: int) -> Iterator[Finding]:
        for (a, b), (forward, reverse) in self.connections.items():
            yield from forward.report(f"{a}>{b}", end)
            yield from reverse.report(f"{b}>{a}", end)
        for ip, row in self.storms.items():
            if row.peak >= 20:
                yield row.burst(
                    RST,
                    ip,
                    severity(
                        row.peak >= 100 or row.count >= 200, row.peak >= 40 or row.count >= 50
                    ),
                    total_rst_count=row.count,
                    distinct_dst_ips=len(row.ips),
                    distinct_dst_ports=len(row.ports),
                    sample_dsts=row.destinations,
                )

    def finish(self, window: CaptureWindow) -> list[Finding]:
        return self.collect(self.rows(window.end_ns))
