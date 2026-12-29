"""Single-use capture stream. Scapy sees only bounded records and relevant options."""

from collections.abc import Iterator
from io import BytesIO
from struct import unpack_from
from typing import BinaryIO, NamedTuple

from scapy.utils import MTU, RawPcapNgReader, RawPcapReader

from .model import Limits

DEFAULTS = Limits()
NG = bytes.fromhex("0a0d0d0a")
CLASSIC = {bytes.fromhex(x) for x in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1")}
NS = 1_000_000_000


class CaptureError(ValueError):
    code = "CORRUPT_CAPTURE"


class InvalidFormat(CaptureError):
    code = "INVALID_PCAP_FORMAT"


class UnsupportedLinkType(CaptureError):
    code = "UNSUPPORTED_LINK_TYPE"


class Frame(NamedTuple):
    data: bytes
    ts_ns: int
    wire_len: int


def _ethernet(link: int) -> None:
    if link != 1:
        raise UnsupportedLinkType


class Reader:
    def __init__(self, file: BinaryIO, limits: Limits = DEFAULTS):
        self.file = file
        self.limits = limits
        self.packets_truncated = False
        self.cut_short = False

    def __iter__(self) -> Iterator[Frame]:
        magic = self.file.read(4)
        if magic == NG:
            records = self._ng()
        elif magic in CLASSIC:
            records = self._classic(magic)
        else:
            raise InvalidFormat
        for index, frame in enumerate(records):
            if index >= self.limits.max_packets:
                self.packets_truncated = True
                break
            yield frame

    def _classic(self, magic: bytes) -> Iterator[Frame]:
        header = magic + self.file.read(20)
        if len(header) != 24:
            raise CaptureError
        raw = RawPcapReader(BytesIO(header))
        _ethernet(raw.linktype & 0xFFFF)
        scale = 1 if raw.nano else 1000
        while len(record := self.file.read(16)) == 16:
            (cap,) = unpack_from(raw.endian + "I", record, 8)
            if cap > self.limits.max_frame_bytes:
                raise CaptureError
            data = self.file.read(cap)
            if len(data) != cap:
                self.cut_short = True
                return
            # Scapy's size parameter slices *after* reading and skipping caplen.
            if cap > 4 * MTU:
                # Scapy silently discards the tail above its internal 4*MTU ceiling.
                sec, fraction, _, wire = unpack_from(raw.endian + "IIII", record)
                yield Frame(data, sec * NS + fraction * scale, wire)
                continue
            raw.f = BytesIO(record + data)
            payload, meta = raw._read_packet(size=cap)
            if len(payload) != cap:
                raise CaptureError
            yield Frame(payload, meta.sec * NS + meta.usec * scale, meta.wirelen)
        self.cut_short = bool(record)

    def _ng(self) -> Iterator[Frame]:
        kind = NG
        endian = ""
        previous = 0
        offsets: list[int] = []
        first = True
        while len(kind) == 4:
            length = self.file.read(4)
            prefix = b""
            if kind == NG:
                prefix = self.file.read(4)
                if len(prefix) != 4 and not first:
                    self.cut_short = True
                    return
                endian = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}.get(prefix, "")
                if not endian:
                    raise CaptureError
            if len(length) != 4:
                self.cut_short = True
                return
            (size,) = unpack_from(endian + "I", length)
            minimum = 28 if kind == NG else 12
            if size < minimum or size % 4 or size > self.limits.max_frame_bytes + 65536:
                raise CaptureError
            rest = self.file.read(size - 8 - len(prefix))
            if len(rest) != size - 8 - len(prefix):
                if first:
                    raise CaptureError
                self.cut_short = True
                return
            if rest[-4:] != length:
                raise CaptureError
            body = prefix + rest[:-4]
            (block,) = unpack_from(endian + "I", kind)
            if kind == NG:
                # Supply the fixed SHB only. Discard comments and private options.
                short = (28).to_bytes(4, "little" if endian == "<" else "big")
                if unpack_from(endian + "H", body, 4)[0] != 1:
                    raise CaptureError
                raw = RawPcapNgReader(BytesIO(NG + short + body[:16] + short))
                offsets.clear()
                first = False
            elif block == 1:
                if len(body) < 8 or len(offsets) >= self.limits.max_tracked_keys:
                    raise CaptureError
                _ethernet(unpack_from(endian + "H", body)[0])
                resolution, offset = _options(body, endian)
                raw._read_block_idb(body[:8] + resolution, 0)
                offsets.append(offset)
            elif block in (2, 3, 6):
                header = 4 if block == 3 else 20
                if len(body) < header:
                    raise CaptureError
                if block == 3:
                    interface = 0
                else:
                    (interface,) = unpack_from(endian + ("H" if block == 2 else "I"), body)
                if interface >= len(offsets):
                    raise CaptureError
                if block == 3:
                    (wire,) = unpack_from(endian + "I", body)
                    cap = min(wire, raw.interfaces[0][1] or wire)
                else:
                    (cap,) = unpack_from(endian + "I", body, 12)
                if cap > self.limits.max_frame_bytes or header + cap > len(body):
                    raise CaptureError
                if block == 3:
                    yield Frame(body[4 : 4 + cap], previous, wire)
                else:
                    data, meta = raw.blocktypes[block](body[: header + cap], cap)
                    ticks = (meta.tshigh << 32) | meta.tslow
                    previous = ticks * NS // meta.tsresol + offsets[interface] * NS
                    yield Frame(data, previous, meta.wirelen)
            # In particular never dispatch Decryption Secrets or Process Information.
            kind = self.file.read(4)
        self.cut_short = bool(kind)


def _options(body: bytes, endian: str) -> tuple[bytes, int]:
    pos = 8
    resolution = b""
    offset = 0
    while pos + 4 <= len(body):
        code, n = unpack_from(endian + "HH", body, pos)
        if code == 0:
            break
        if pos + 4 + n > len(body):
            raise CaptureError
        if code == 9 and n == 1:
            resolution = body[pos : pos + 8]
        if code == 14 and n == 8:
            (offset,) = unpack_from(endian + "q", body, pos + 4)
        pos += 4 + n + (-n) % 4
    return resolution, offset
