"""Decode only complete headers. All offsets are bounded by both snaplen and IP length."""

from ipaddress import IPv6Address
from socket import inet_ntoa
from struct import unpack_from

from .applayer import application
from .model import Arp, Limits, Packet, Tcp, VlanTag

DEFAULTS = Limits()


class MirrorGuard:
    def __init__(self, limits: Limits = DEFAULTS):
        self.limit = limits.max_tcp_connections
        self.flows: dict[tuple[str, str], dict[bool, tuple[int, int | None, int | None, Tcp]]] = {}
        self.warnings: set[str] = set()

    def observe(self, p: Packet) -> None:
        if not p.tcp:
            return
        a, b = f"{p.src_ip}|{p.src_port}", f"{p.dst_ip}|{p.dst_port}"
        key = (a, b) if a <= b else (b, a)
        if key not in self.flows:
            if len(self.flows) >= self.limit:
                self.warnings.update(
                    (
                        "DETECTOR_INCOMPLETE:tcp_rst_storm",
                        "DETECTOR_INCOMPLETE:tcp_zero_window",
                        "DETECTOR_INCOMPLETE:tcp_retransmission",
                    )
                )
                # Without a predecessor, copies could invent an RST storm.
                # Keep the statistics, withhold this untracked TCP header from detectors.
                p.tcp = None
                return
            self.flows[key] = {}
        directions = self.flows[key]
        old = directions.get(a <= b)
        current = (p.ts_ns, p.ip_id, p.ttl, p.tcp)
        directions[a <= b] = current
        p.is_mirror_duplicate = bool(
            old and p.ts_ns - old[0] <= 2_000_000 and old[1:] == current[1:]
        )


def decode(
    data: bytes,
    index: int = 0,
    ts_ns: int = 0,
    wire_len: int | None = None,
    limits: Limits = DEFAULTS,
) -> Packet:
    p = Packet(index, ts_ns, len(data) if wire_len is None else wire_len)
    if len(data) < 14:
        return p
    p.eth_dst, p.eth_src = data[:6].hex(":"), data[6:12].hex(":")
    (kind,) = unpack_from("!H", data, 12)
    off = 14
    while kind in (0x8100, 0x88A8) and len(p.vlan_tags) < 2:
        if off + 4 > len(data):
            return p
        tci, next_kind = unpack_from("!HH", data, off)
        p.vlan_tags += (VlanTag(kind, tci & 4095),)
        off += 4
        kind = next_kind
    if kind == 0x806:
        if len(data) >= off + 28 and data[off : off + 6] == bytes.fromhex("000108000604"):
            op, sha, spa, tha, tpa = unpack_from("!H6s4s6s4s", data, off + 6)
            p.arp = Arp(op, sha.hex(":"), inet_ntoa(spa), tha.hex(":"), inet_ntoa(tpa))
            p.protocols = (("L2", "ARP"),)
        return p
    if kind == 0x800:
        if off + 20 > len(data) or data[off] >> 4 != 4:
            return p
        ihl = (data[off] & 15) * 4
        length, ident, frag, ttl, proto = unpack_from("!HHHBB", data, off + 2)
        # Segmentation offload: the sender's own capture shows 0 for large packets.
        length = length or p.wire_len - off
        if ihl < 20 or length < ihl or off + ihl > len(data):
            return p
        p.ip_version, p.ip_id, p.ttl = 4, ident, ttl
        p.is_fragment = bool(frag & 0x3FFF)
        p.src_ip, p.dst_ip = (
            inet_ntoa(data[off + 12 : off + 16]),
            inet_ntoa(data[off + 16 : off + 20]),
        )
        end = off + length
        off += ihl
    elif kind == 0x86DD:
        if off + 40 > len(data) or data[off] >> 4 != 6:
            return p
        length, proto, ttl = unpack_from("!HBB", data, off + 4)
        base = off
        off += 40
        end = off + length
        for _ in range(16):
            if proto not in (0, 43, 44, 51, 60, 135, 139, 140):
                break
            if off + 8 > min(end, len(data)):
                return p
            n = (data[off + 1] + 1) * 8
            if proto == 44:
                n = 8
                p.is_fragment = bool(unpack_from("!H", data, off + 2)[0] & 0xFFF9)
            elif proto == 51:
                n = (data[off + 1] + 2) * 4
            if off + n > min(end, len(data)):
                return p
            proto = data[off]
            off += n
            if p.is_fragment:
                break
        else:
            return p
        p.ip_version, p.ttl = 6, ttl
        p.src_ip = str(IPv6Address(data[base + 8 : base + 24]))
        p.dst_ip = str(IPv6Address(data[base + 24 : base + 40]))
    else:
        name = "LLDP" if kind == 0x88CC else "Other L2"
        if kind <= 1500 and data[off : off + 3] == b"\x42\x42\x03":
            name = "STP"
        p.protocols = (("L2", name),)
        return p
    p.protocols = (("L3", f"IPv{p.ip_version}"),)
    if p.is_fragment:
        return p
    available = min(end, len(data)) - off
    if proto == 6 and available >= 20:
        src, dst, seq, ack, bits, window, checksum = unpack_from("!HHIIHHH", data, off)
        size = (bits >> 12) * 4
        if not 20 <= size <= available:
            return p
        p.tcp = Tcp(seq, ack, bits & 511, window, checksum, end - off - size)
        p.protocols += (("L4", "TCP"),)
    elif proto == 17 and available >= 8:
        src, dst, length = unpack_from("!HHH", data, off)
        if length < 8 or off + length > end:
            return p
        end = off + length
        size = 8
        p.is_udp = True
        p.protocols += (("L4", "UDP"),)
    else:
        if proto in (1, 58) and available >= 8:
            p.protocols += (("L4", "ICMP" if proto == 1 else "ICMPv6"),)
        return p
    p.src_port, p.dst_port = src, dst
    application(p, data[off + size : end] if end <= len(data) else None, limits)
    return p
