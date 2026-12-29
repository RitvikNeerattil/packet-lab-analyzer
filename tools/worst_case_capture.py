"""Write a capture that fills the engine's state tables at the same time.

    uv run python tools/worst_case_capture.py FILE

Every address, MAC and name is a documentation value (SPEC section 11). There are only
256 such MACs, so the tables keyed by MAC alone stay small. All others reach their limit.
"""

import struct
import sys
from pathlib import Path
from typing import BinaryIO

CONNECTIONS = 50_000
SEGMENTS = 480_000
RESETS = 150_000
ARP = 210_000
NAMES = 50_100
TRAPS = 50_100
MACS = [bytes.fromhex("00005e0053") + bytes([i]) for i in range(256)]
NETS = [bytes((192, 0, 2)), bytes((198, 51, 100)), bytes((203, 0, 113))]
V4 = [net + bytes([i]) for net in NETS for i in range(1, 255)]
V6 = bytes.fromhex("20010db8") + bytes(8)
LINK6 = MACS[1] + MACS[0] + b"\x86\xdd"


def ipv6(source: int, target: int, protocol: int, body: bytes) -> bytes:
    head = struct.pack("!IHBB", 0x60000000, len(body), protocol, 64)
    return LINK6 + head + V6 + struct.pack("!I", source) + V6 + struct.pack("!I", target) + body


def tcp(i: int) -> bytes:
    """Disjoint two-byte segments in both directions, each advertising a closed window."""
    flow, turn = i % CONNECTIONS, i // CONNECTIONS
    ports = (40_000, 443)
    ends = (flow + 1, flow + 1 + CONNECTIONS)
    if turn % 2:
        ports, ends = ports[::-1], ends[::-1]
    body = struct.pack("!HHIIBBHHH", *ports, 100 * turn, 1, 0x50, 0x10, 0, 0, 0) + b"xy"
    return ipv6(*ends, 6, body)


def reset(i: int) -> bytes:
    body = struct.pack("!HHIIBBHHH", 443, 1024 + i % 60_000, 1, 0, 0x50, 4, 0, 0, 0)
    return ipv6(i % CONNECTIONS + 1, 200_000 + i, 6, body)


def arp(i: int) -> bytes:
    """Four MACs claim each of 52,500 (VLAN, address) pairs, by unsolicited replies."""
    pair, mac = i // 4, MACS[i % 4 + 4 * (i // 4 % 60)]
    address, vlan = V4[pair % len(V4)], 1 + pair // len(V4)
    head = MACS[0] + mac + struct.pack("!HHH", 0x8100, vlan, 0x0806)
    return head + bytes.fromhex("0001080006040002") + mac + address + MACS[0] + V4[pair % 700]


def dns(i: int) -> bytes:
    """An unanswered query. Unusual bytes make the printed name four times as long."""
    labels = struct.pack("!I", i).hex().encode() + b"\0" * 52, b"\0" * 60, b"\0" * 60, b"\0" * 50
    name = b"".join(bytes([len(label)]) + label for label in (*labels, b"test"))
    message = struct.pack("!HHHHHH", i % 65_536, 0x100, 1, 0, 0, 0) + name + b"\0\0\1\0\1"
    datagram = struct.pack("!HHHH", 50_000, 53, 8 + len(message), 0) + message
    return ipv6(400_000 + i % 1000, 500_000, 17, datagram)


def tlv(tag: int, value: bytes) -> bytes:
    size = bytes([len(value)]) if len(value) < 128 else b"\x81" + bytes([len(value)])
    return bytes([tag]) + size + value


def trap(i: int) -> bytes:
    """A vendor trap with a long identifier below the documentation number 32473."""
    tail = bytes([i // 16_384 + 1, i // 128 % 128, i % 128]) + b"\xff\x7f" * 40
    vendor = tlv(6, bytes.fromhex("2b0601040181fd59") + tail)
    key = bytes.fromhex("060a2b060106030101040100")
    pdu = tlv(0xA7, bytes.fromhex("020100020100020100") + tlv(48, tlv(48, key + vendor)))
    message = tlv(48, bytes.fromhex("0201010400") + pdu)
    datagram = struct.pack("!HHHH", 50_000, 162, 8 + len(message), 0) + message
    return ipv6(600_000 + i, 500_000, 17, datagram)


def write(stream: BinaryIO) -> int:
    stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 1))
    total = 0
    parts = ((arp, ARP), (dns, NAMES), (trap, TRAPS), (tcp, SEGMENTS), (reset, RESETS))
    for build, count in parts:
        for i in range(count):
            frame = build(i)
            stream.write(struct.pack("<IIII", 0, total, len(frame), len(frame)) + frame)
            total += 1
    return total


if __name__ == "__main__":
    with Path(sys.argv[1]).open("wb") as output:
        print(write(output), "packets")
