"""Write a capture that fills the engine's state tables at the same time.

    uv run python tools/worst_case_capture.py FILE

Every address, MAC and name is a documentation value (SPEC section 11). There are only
256 such MACs, so the tables keyed by MAC alone stay small. All others reach the limits
in SPEC 7.2. The combination of flows, tags and messages was found by Gemini.
"""

import struct
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

KEYS = 25_000
CLAIMS = 8
CONNECTIONS = 49_984
SEGMENTS_PER_DIRECTION = 5
RETRANSMITTING = 2_001
MESSAGES = 16
MACS = [bytes.fromhex("00005e0053") + bytes([i]) for i in range(256)]
V4 = [bytes((*net, i)) for net in ((192, 0, 2), (198, 51, 100), (203, 0, 113)) for i in range(256)]
# No group can be shortened, so the printed address has the full 39 characters.
V6 = bytes.fromhex("20010db8") + b"\x11" * 8
SEQUENCE = 1 << 30


def ipv6(source: int, target: int, protocol: int, body: bytes) -> bytes:
    head = struct.pack("!IHBB", 0x60000000, len(body), protocol, 64)
    ends = (V6 + struct.pack("!I", 0x11111111 + end) for end in (source, target))
    return MACS[1] + MACS[0] + b"\x86\xdd" + head + b"".join(ends) + body


def tcp(
    source: int, target: int, ports: tuple[int, int], seq: int, flags: int, data: bytes
) -> bytes:
    head = struct.pack("!HHIIBBHHH", *ports, seq, 1, 0x50, flags, 0, 0, 0)
    return ipv6(source, target, 6, head + data)


def arp() -> Iterator[bytes]:
    """Announcements by eight MACs for each (tag, tag, address), requests first."""
    for claim in range(CLAIMS):
        for pair in range(KEYS):
            mac = MACS[claim + CLAIMS * (pair % 30)]
            tags = struct.pack("!HHHHH", 0x8100, 1 + pair // 4000, 0x8100, 1 + pair % 4000, 0x0806)
            head = MACS[0] + mac + tags + bytes.fromhex("00010800060400")
            address = V4[pair % len(V4)]
            yield head + bytes([1 if claim < 2 else 2]) + mac + address + bytes(6) + address


def dns_name(i: int) -> bytes:
    """254 bytes. Each unusual byte takes four characters when printed."""
    # High bytes only: names are compared in lower case, so letters could collide.
    number = bytes([0x80 | i >> 14, 0x80 | i >> 7 & 127, 0x80 | i & 127])
    labels = number + b"\0" * 60, b"\0" * 63, b"\0" * 63, b"\0" * 55, b"test"
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


def dns() -> Iterator[bytes]:
    """Failed lookups with two types at two servers each, then unanswered ones."""
    client, position = 900_000, dict.fromkeys(range(4), SEQUENCE)

    def segment(way: int, server: int, first: int, flags: int, qtype: int) -> bytes:
        data = b""
        for i in range(first, first + MESSAGES):
            head = struct.pack("!HHHHHH", i % 65_536, flags, 1, 0, 0, 0)
            message = head + dns_name(i) + struct.pack("!HH", qtype, 1)
            data += struct.pack("!H", len(message)) + message
        seq = position[way]
        position[way] += len(data)
        ends, ports = (client, server), (50_000, 53)
        if way % 2:
            ends, ports = ends[::-1], ports[::-1]
        return tcp(*ends, ports, seq, 0x10, data)

    for turn, qtype in enumerate((1, 28)):
        for first in range(0, KEYS, MESSAGES):
            yield segment(2 * turn, 900_001 + turn, first, 0x0100, qtype)
            yield segment(2 * turn + 1, 900_001 + turn, first, 0x8102, qtype)
    for first in range(KEYS, 2 * KEYS + 2 * MESSAGES, MESSAGES):
        yield segment(0, 900_001, first, 0x0100, 1)


def tlv(tag: int, value: bytes) -> bytes:
    size = len(value)
    if size < 128:
        return bytes([tag, size]) + value
    return bytes([tag, 0x82]) + struct.pack("!H", size) + value


def traps() -> Iterator[bytes]:
    """Vendor traps with 64 arcs of up to ten digits, each from two ports."""
    key = bytes.fromhex("060a2b060106030101040100")
    for n in range(2 * KEYS + 100):
        i = n // 2
        arc = bytes([0x8F, 0xFF, 0xFF, 0x80 | i >> 7 & 127, i & 127])
        other = bytes([0x8F, 0xFF, 0xFF, 0xFF, 0x80 | 0x7F & 0x7F - (i >> 14)])[:4] + b"\x7f"
        vendor = tlv(6, bytes.fromhex("2b0601040181fd59") + bytes([i >> 14]) + arc + other * 55)
        pdu = tlv(0xA7, bytes.fromhex("020100020100020100") + tlv(48, tlv(48, key + vendor)))
        message = tlv(48, bytes.fromhex("0201010400") + pdu)
        datagram = struct.pack("!HHHH", 50_000 + n % 2, 162, 8 + len(message), 0) + message
        yield ipv6(600_000 + i, 800_000, 17, datagram)


def directions() -> Iterator[tuple[int, int, tuple[int, int]]]:
    """Four clients and four servers form 16 connections, so every host has four peers."""
    for i in range(CONNECTIONS):
        group, client, server = i // 16 * 8, i % 4, 4 + i // 4 % 4
        ports = (40_000 + client, 440 + server)
        yield group + client, group + server, ports
        yield group + server, group + client, ports[::-1]


def flows() -> Iterator[bytes]:
    """Gaps between all segments, repeats, closed windows, and resets on known flows."""
    for turn in range(SEGMENTS_PER_DIRECTION):
        for source, target, ports in directions():
            yield tcp(source, target, ports, SEQUENCE + 100 * turn, 0x10, b"xy")
    for repeat in range(3):
        for n, (source, target, ports) in enumerate(directions()):
            if n == RETRANSMITTING:
                break
            yield tcp(source, target, ports, SEQUENCE + 100 * repeat, 0x10, b"xy")
    for repeat in range(2):
        for source, target, ports in directions():
            yield tcp(source, target, ports, SEQUENCE + 1000 + repeat, 0x04, b"")


def write(stream: BinaryIO) -> int:
    stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1))
    total = 0
    for part in (arp(), dns(), traps(), flows()):
        for frame in part:
            stream.write(struct.pack("<IIII", 0, total, len(frame), len(frame)) + frame)
            total += 1
    return total


if __name__ == "__main__":
    with Path(sys.argv[1]).open("wb") as output:
        print(write(output), "packets")
