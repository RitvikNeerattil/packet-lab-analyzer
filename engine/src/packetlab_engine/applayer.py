"""Read only fields needed by detectors, without recursive DNS or BER dissection."""

from struct import unpack_from

from .model import Dns, Limits, Packet, SnmpTrap

_TRAPS = (
    "coldStart",
    "warmStart",
    "linkDown",
    "linkUp",
    "authenticationFailure",
    "egpNeighborLoss",
)
_STANDARD = {f"1.3.6.1.6.3.1.1.5.{i}": name for i, name in enumerate(_TRAPS, 1)}
_EXCLUDED = {"224.0.0.251", "224.0.0.252", "ff02::fb", "ff02::1:3"}


def _label(raw: bytes) -> str:
    """Lowercase text. Bytes that would be ambiguous in a key become \\DDD (RFC 1035)."""
    return "".join(
        chr(c) if 32 < c < 127 and c not in b".|\\" else f"\\{c:03d}" for c in raw.lower()
    )


def _dns(data: bytes, limit: int) -> Dns | None:
    if len(data) < 12:
        return None
    tx, flags, count = unpack_from("!HHH", data)
    name = None
    qtype = None
    if count:
        pos = 12
        resume = 0
        labels = []
        size = 1
        for _ in range(144):  # at most 127 one-byte labels plus pointer hops
            if pos >= len(data):
                return None
            n = data[pos]
            if n == 0:
                pos = resume or pos + 1
                break
            if n >= 192 and pos + 1 < len(data):
                target = ((n & 63) << 8) + data[pos + 1]
                if not 12 <= target < pos:
                    return None
                resume = resume or pos + 2
                pos = target
                continue
            size += 1 + n
            if n > 63 or size > limit or pos + 1 + n > len(data):
                return None
            label = data[pos + 1 : pos + 1 + n]
            labels.append(_label(label))
            pos += n + 1
        else:
            return None
        if pos + 4 > len(data):
            return None
        (qtype,) = unpack_from("!H", data, pos)
        name = ".".join(labels)
    return Dns(tx, bool(flags & 0x8000), flags & 15, count, name, qtype)


class _BER:
    """Definite lengths only. Call sites fix the nesting depth."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, expected: int | None = None) -> tuple[int, bytes]:
        p = self.pos
        if p + 2 > len(self.data):
            raise ValueError
        tag, n = self.data[p : p + 2]
        p += 2
        if expected is not None and tag != expected:
            raise ValueError
        if n >= 128:
            width = n - 128
            if not 1 <= width <= 4 or p + width > len(self.data):
                raise ValueError
            n = int.from_bytes(self.data[p : p + width])
            p += width
        self.pos = p + n
        if self.pos > len(self.data):
            raise ValueError
        return tag, self.data[p : self.pos]

    def integer(self, tag: int = 2) -> int:
        value = self.take(tag)[1]
        if not 1 <= len(value) <= 5:
            raise ValueError
        return int.from_bytes(value, signed=True)

    def sequence(self) -> _BER:
        return _BER(self.take(48)[1])

    def done(self) -> bool:
        return self.pos == len(self.data)


def _oid(value: bytes, limit: int) -> str:
    if not value or len(value) > limit * 5 or value[-1] & 128:
        raise ValueError
    arcs: list[int] = []
    arc = 0
    for b in value:
        if not arc and b == 128:
            raise ValueError
        arc = (arc << 7) | (b & 127)
        if arc > 0xFFFFFFFF + (0 if arcs else 80):
            raise ValueError
        if b < 128:
            if not arcs:
                first = min(2, arc // 40)
                arcs.append(first)
                arc -= 40 * first
            arcs.append(arc)
            if len(arcs) > limit:
                raise ValueError
            arc = 0
    return ".".join(map(str, arcs))


def _trap(data: bytes, limit: int) -> SnmpTrap | None:
    outer = _BER(data)
    msg = outer.sequence()
    version = msg.integer()
    default = msg.take(4)[1] in (b"public", b"private")
    tag, content = msg.take()
    if not outer.done() or not msg.done():
        return None
    pdu = _BER(content)
    trap = "unknown"
    if version == 0 and tag == 164:
        kind = "Trap-PDU"
        enterprise = _oid(pdu.take(6)[1], limit)
        if len(pdu.take(64)[1]) != 4:
            return None
        generic = pdu.integer()
        specific = pdu.integer()
        pdu.integer(67)
        if not 0 <= generic <= 6 or specific < 0:
            return None
        if generic == 6 and enterprise.count(".") + 3 > limit:
            return None
        trap = _TRAPS[generic] if generic < 6 else f"{enterprise}.0.{specific}"
    elif version == 1 and tag in (166, 167):
        kind = "InformRequest" if tag == 166 else "SNMPv2-Trap"
        for _ in range(3):
            pdu.integer()
    else:
        return None
    bindings = pdu.sequence()
    for _ in range(256):
        if bindings.done():
            break
        pair = bindings.sequence()
        key = _oid(pair.take(6)[1], limit)
        value_tag, value = pair.take()
        if not pair.done():
            return None
        if version == 1 and trap == "unknown" and key == "1.3.6.1.6.3.1.1.4.1.0" and value_tag == 6:
            oid = _oid(value, limit)
            trap = _STANDARD.get(oid, oid)
    if not bindings.done() or not pdu.done():
        return None
    return SnmpTrap("v1" if version == 0 else "v2c", kind, trap, default)


def application(pkt: Packet, data: bytes | None, limits: Limits) -> None:
    ports = (pkt.src_port, pkt.dst_port)
    if data and pkt.is_udp and pkt.dst_port == 162:
        try:
            pkt.snmp_trap = _trap(data, limits.max_oid_arcs)
        except ValueError:
            return
        if pkt.snmp_trap:
            pkt.protocols += (("L7", "SNMP"),)
        return
    if 53 in ports:
        if (
            not data
            or any(p in (5353, 5355, 137) for p in ports)
            or pkt.src_ip in _EXCLUDED
            or pkt.dst_ip in _EXCLUDED
        ):
            return
        pos = 0
        for _ in range(16 if pkt.tcp else 1):
            if pkt.tcp:
                if pos + 2 > len(data):
                    break
                (n,) = unpack_from("!H", data, pos)
                pos += 2
                if pos + n > len(data):
                    break
            else:
                n = len(data)
            message = _dns(data[pos : pos + n], limits.max_name_bytes)
            if message:
                pkt.dns += (message,)
            pos += n
        if pkt.dns:
            pkt.protocols += (("L7", "DNS"),)
        return
    guesses = (
        {80: "HTTP", 443: "TLS", 22: "SSH", 25: "SMTP"}
        if pkt.tcp
        else {67: "DHCP", 68: "DHCP", 123: "NTP", 443: "QUIC"}
    )
    for port in reversed(ports):
        if port in guesses:
            pkt.protocols += (("L7", guesses[port]),)
            break
