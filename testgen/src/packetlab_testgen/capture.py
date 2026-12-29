"""Building blocks: a seeded capture under construction, plus its expected findings."""

import random
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1AD, Dot1Q, Ether

SECOND = 1_000_000_000
MS = 1_000_000
BROADCAST = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"
EPOCH_NS = 1_767_225_600 * SECOND  # 2026-01-01T00:00:00Z

type Label = tuple[str, str]
type Tag = tuple[int, int]  # (tpid, vid)


@dataclass(frozen=True, slots=True)
class Host:
    ip: str
    mac: str


@dataclass(frozen=True, slots=True)
class Frame:
    ts_ns: int
    data: bytes
    wire_len: int


@dataclass(slots=True)
class Capture:
    """Frames in capture order. Times are nanoseconds after the start of the capture."""

    rng: random.Random
    frames: list[Frame] = field(default_factory=list)
    expected: set[Label] = field(default_factory=set)
    _ip_ids: dict[str, int] = field(default_factory=dict)
    _used: set[str] = field(default_factory=set)

    # Addresses: documentation ranges only (SPEC section 11).

    def _unique(self, make: Callable[[], str]) -> str:
        for _ in range(10_000):
            value = make()
            if value not in self._used:
                self._used.add(value)
                return value
        raise RuntimeError("documentation address pool exhausted")

    def ip4(self, net: str = "192.0.2") -> str:
        return self._unique(lambda: f"{net}.{self.rng.randint(1, 254)}")

    def ip6(self) -> str:
        return self._unique(lambda: f"2001:db8::{self.rng.randint(1, 0xFFFF):x}")

    def mac(self) -> str:
        return self._unique(lambda: f"00:00:5e:00:53:{self.rng.randint(0, 255):02x}")

    def host(self, net: str = "192.0.2") -> Host:
        return Host(self.ip4(net), self.mac())

    def host6(self) -> Host:
        return Host(self.ip6(), self.mac())

    def port(self) -> int:
        return int(self._unique(lambda: str(self.rng.randint(49152, 65535))))

    def next_ip_id(self, ip: str) -> int:
        value = (self._ip_ids.get(ip, self.rng.randint(1, 0xFFFF)) + 1) & 0xFFFF
        self._ip_ids[ip] = value
        return value

    # Frames

    def expect(self, finding_type: str, key: str) -> None:
        self.expected.add((finding_type, key))

    def add(self, t_ns: int, packet: Any, snaplen: int | None = None) -> bytes:
        """Append a scapy packet or raw bytes, cut to snaplen if given."""
        raw = bytes(packet)
        kept = raw if snaplen is None else raw[:snaplen]
        self.frames.append(Frame(EPOCH_NS + t_ns, kept, len(raw)))
        return raw

    def sort(self) -> None:
        """Interleave traffic that was written flow by flow. Stable for equal times."""
        self.frames.sort(key=lambda frame: frame.ts_ns)

    @property
    def end_ns(self) -> int:
        return max((f.ts_ns for f in self.frames), default=EPOCH_NS) - EPOCH_NS

    def write(self, path: Path) -> None:
        """Write classic pcap with nanosecond timestamps, preserving frame order."""
        with path.open("wb") as out:
            out.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262_144, 1))
            for frame in self.frames:
                sec, nsec = divmod(frame.ts_ns, SECOND)
                out.write(struct.pack("<IIII", sec, nsec, len(frame.data), frame.wire_len))
                out.write(frame.data)


def ethernet(src: str, dst: str, tags: tuple[Tag, ...] = ()) -> Any:
    """Ethernet header with optional VLAN tags, outermost first."""
    layer: Any = Ether(src=src, dst=dst)
    if tags:
        layer.type = tags[0][0]
    for i, (_tpid, vid) in enumerate(tags):
        following = tags[i + 1][0] if i + 1 < len(tags) else None
        tag: Any = (Dot1AD if tags[i][0] == 0x88A8 else Dot1Q)(vlan=vid)
        if following is not None:
            tag.type = following
        layer = layer / tag
    return layer


def ip_layer(cap: Capture, src: str, dst: str, **fields: Any) -> Any:
    if ":" in src:
        return IPv6(src=src, dst=dst, **fields)
    return IP(src=src, dst=dst, id=cap.next_ip_id(src), **fields)


def udp(
    cap: Capture,
    src: Host,
    dst: Host,
    sport: int,
    dport: int,
    payload: Any,
    tags: tuple[Tag, ...] = (),
) -> Any:
    head = ethernet(src.mac, dst.mac, tags) / ip_layer(cap, src.ip, dst.ip)
    return head / UDP(sport=sport, dport=dport) / payload


def arp(
    sender: Host,
    target_ip: str,
    *,
    reply: bool = False,
    target_mac: str = ZERO_MAC,
    eth_dst: str = BROADCAST,
    tags: tuple[Tag, ...] = (),
) -> Any:
    body = ARP(
        op=2 if reply else 1,
        hwsrc=sender.mac,
        psrc=sender.ip,
        hwdst=target_mac,
        pdst=target_ip,
    )
    return ethernet(sender.mac, eth_dst, tags) / body


def endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


@dataclass(slots=True)
class Side:
    host: Host
    port: int
    isn: int
    next_seq: int = 0
    window: int = 64_000

    def __post_init__(self) -> None:
        self.next_seq = self.isn


@dataclass(slots=True)
class Tcp:
    """A TCP connection that keeps honest sequence and acknowledgement numbers."""

    cap: Capture
    client: Side
    server: Side
    tags: tuple[Tag, ...] = ()
    snaplen: int | None = None

    @classmethod
    def between(
        cls, cap: Capture, client: Host, server: Host, port: int = 443, **options: Any
    ) -> Tcp:
        isn_c = options.pop("client_isn", cap.rng.randint(0, 2**31))
        isn_s = options.pop("server_isn", cap.rng.randint(0, 2**31))
        sport = options.pop("client_port", None) or cap.port()
        return cls(cap, Side(client, sport, isn_c), Side(server, port, isn_s), **options)

    def peer(self, side: Side) -> Side:
        return self.server if side is self.client else self.client

    def key(self, side: Side) -> str:
        other = self.peer(side)
        return f"{endpoint(side.host.ip, side.port)}>{endpoint(other.host.ip, other.port)}"

    def send(
        self,
        t_ns: int,
        side: Side,
        flags: str = "A",
        payload: bytes = b"",
        *,
        seq: int | None = None,
        window: int | None = None,
        ack: int | None = None,
    ) -> bytes:
        """Send one segment. With an explicit seq the sender's position is unchanged."""
        other = self.peer(side)
        number = side.next_seq if seq is None else seq
        segment = TCP(
            sport=side.port,
            dport=other.port,
            seq=number % 2**32,
            ack=(other.next_seq if ack is None else ack) % 2**32 if "A" in flags else 0,
            flags=flags,
            window=side.window if window is None else window,
        )
        head = ethernet(side.host.mac, other.host.mac, self.tags)
        packet = head / ip_layer(self.cap, side.host.ip, other.host.ip) / segment
        if payload:
            packet = packet / payload
        if seq is None:
            side.next_seq += len(payload) + ("S" in flags) + ("F" in flags)
        return self.cap.add(t_ns, packet, self.snaplen)

    def open(self, t_ns: int, rtt_ns: int = 20 * MS) -> int:
        """Three-way handshake. Returns the time it completed."""
        self.send(t_ns, self.client, "S")
        self.send(t_ns + rtt_ns, self.server, "SA")
        self.send(t_ns + rtt_ns + MS, self.client, "A")
        return t_ns + rtt_ns + MS

    def close(self, t_ns: int) -> int:
        self.send(t_ns, self.client, "FA")
        self.send(t_ns + 10 * MS, self.server, "FA")
        self.send(t_ns + 11 * MS, self.client, "A")
        return t_ns + 11 * MS

    def payload(self, size: int) -> bytes:
        """Filler with no meaning: a repeated letter, never copied from anywhere."""
        return b"x" * size
