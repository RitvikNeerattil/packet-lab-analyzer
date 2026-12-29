from struct import pack

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from packetlab_engine.decode import MirrorGuard, decode
from packetlab_engine.detectors.vlan import VLAN
from packetlab_engine.model import Arp, CaptureWindow, Dns, Limits, SnmpTrap, Tcp, VlanTag

ETH = bytes.fromhex("00005e00530200005e005301")
IPS = bytes.fromhex("c0000201c6336402")
TCP = bytes.fromhex("c00101bb00000001000000025010100012340000")
Q = bytes.fromhex("abcd01000001000000000000") + b"\x03Api\x07Example\x04TEST\0\0\1\0\1"
V6 = bytes.fromhex("20010db800000000000000000000000120010db8000000000000000000000002")


def ipv4(body: bytes, proto: int = 6, frag: int = 0) -> bytes:
    return (
        ETH
        + bytes.fromhex("08004500")
        + pack("!HHHBBH", 20 + len(body), 4, frag, 64, proto, 0)
        + IPS
        + body
    )


def udp(body: bytes, port: int = 53, sport: int = 50000) -> bytes:
    return ipv4(pack("!4H", sport, port, len(body) + 8, 0) + body, 17)


def ipv6(body: bytes, proto: int = 44) -> bytes:
    return ETH + bytes.fromhex("86dd60000000") + pack("!HBB", len(body), proto, 64) + V6 + body


def test_snaplen() -> None:
    data = ipv4(TCP + b"012345")
    for n in range(54):
        p = decode(data[:n])
        assert (p.src_ip is None) == (n < 34)
        assert (p.eth_src is None) == (n < 14)
        assert p.tcp is None
    p = decode(data[:54])
    assert p.tcp == Tcp(1, 2, 16, 4096, 0x1234, 6)
    assert p.protocols == (("L3", "IPv4"), ("L4", "TCP"), ("L7", "TLS"))
    assert not decode(ipv4(TCP[:12] + b"\x60" + TCP[13:])).tcp
    assert not decode(data[:14] + b"\x46" + data[15:34]).src_ip


def test_zero_total_length_means_segmentation_offload() -> None:
    data = ipv4(TCP + bytes(3000))
    zeroed = data[:16] + b"\0\0" + data[18:]
    assert decode(zeroed).tcp == decode(data).tcp
    p = decode(zeroed[:54], wire_len=len(data))
    assert p.tcp
    assert p.tcp.payload_len == 3000
    assert decode(data[:16] + b"\0\x13" + data[18:]).src_ip is None


def test_vlan_arp() -> None:
    tags = bytes.fromhex("88a800008100afff")
    body = bytes.fromhex("08060001080006040001") + ETH[6:] + IPS[:4] + ETH[:6] + IPS[4:]
    frame = ETH + tags + body
    p = decode(frame)
    assert p.arp == Arp(1, "00:00:5e:00:53:01", "192.0.2.1", "00:00:5e:00:53:02", "198.51.100.2")
    assert p.vlan_context == "4095"
    assert p.vlan_tags == (VlanTag(0x88A8, 0), VlanTag(0x8100, 4095))
    assert not decode(frame[:17]).vlan_tags
    assert decode(frame[:21]).vlan_tags == p.vlan_tags[:1]
    assert not decode(frame[:-1]).arp
    first_reserved = ETH + bytes.fromhex("81000fff81000014080045")
    for size, keys in ((17, []), (18, ["4095"]), (21, ["4095"])):
        detector = VLAN(Limits())
        detector.on_packet(decode(first_reserved[:size]))
        assert [f.key for f in detector.finish(CaptureWindow(0, 0))] == keys
    third = decode(ETH + tags + tags[:4] + body)
    assert third.vlan_tags == p.vlan_tags and third.arp is None


@pytest.mark.parametrize("flag", [1, 8192])
def test_fragments(flag: int) -> None:
    for p in (decode(ipv4(TCP, frag=flag)), decode(ipv6(pack("!BBHI", 6, 0, flag, 0) + TCP))):
        assert p.is_fragment and p.src_ip and not p.tcp and not p.src_port
        assert len(p.protocols) == 1


def test_extensions() -> None:
    ext = bytes.fromhex("2c000000000000000600000000000000")
    frame = ipv6(ext + TCP + b"abc", 0)
    p = decode(frame[:-3])
    assert p.src_ip == "2001:db8::1" and p.ttl == 64 and p.ip_id is None
    assert p.tcp and p.tcp.payload_len == 3
    assert not decode(frame[:69]).src_ip
    assert not decode(ipv6(bytes(8 * 32), 0)).tcp


def test_mirror() -> None:
    g = MirrorGuard(Limits(max_tcp_connections=1))
    for ts, copy in [(0, False), (2000000, True), (4000000, True), (6000001, False)]:
        p = decode(ipv4(TCP), ts_ns=ts)
        g.observe(p)
        assert p.is_mirror_duplicate == copy
    changed = decode(ipv4(TCP[:16] + b"\0\0\0\0"), ts_ns=6000002)
    g.observe(changed)
    assert not changed.is_mirror_duplicate
    g.observe(decode(ipv4(b"\x12\x34" + TCP[2:])))
    assert len(g.flows) == 1 and len(g.warnings) == 3


def test_dns() -> None:
    msg = Dns(0xABCD, False, 0, 1, "api.example.test", 1)
    assert decode(udp(Q)).dns == (msg,)
    assert decode(udp(Q)).protocols[-1] == ("L7", "DNS")
    assert decode(udp(bytes.fromhex("abcd80030000000000000000"), 50000, 53)).dns == (
        Dns(0xABCD, True, 3, 0, None, None),
    )
    tcp = TCP[:2] + b"\0\x35" + TCP[4:]
    prefix = pack("!H", len(Q)) + Q
    assert decode(ipv4(tcp + prefix * 17)).dns == (msg,) * 16
    assert decode(ipv4(tcp + prefix + prefix[:-1])).dns == (msg,)
    assert not decode(udp(Q)[:-1]).dns
    assert not decode(udp(Q), limits=Limits(max_name_bytes=5)).dns
    assert not decode(udp(Q[:12] + b"\xc0\x0c" + Q[-4:])).dns
    for port in (137, 5353, 5355):
        assert not decode(udp(Q, 53, port)).dns


@pytest.mark.parametrize(
    ("label", "text"),
    [
        (b"A\xffb", r"a\255b"),
        (b"a|b", r"a\124b"),
        (b"a.b", r"a\046b"),
        (b"a\\b", r"a\092b"),
        (b"a b\0", r"a\032b\000"),
        (b"_tcp-1", "_tcp-1"),
    ],
)
def test_unusual_dns_names_are_escaped_not_dropped(label: bytes, text: str) -> None:
    head = bytes.fromhex("abcd81830001000000000000")
    message = head + bytes([len(label)]) + label + b"\4test\0\0\1\0\1"
    (dns,) = decode(udp(message, 50000, 53)).dns
    assert (dns.qname, dns.rcode) == (f"{text}.test", 3)


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def snmp(version: int, tag: int, content: bytes, community: bytes = b"public") -> bytes:
    return udp(tlv(48, tlv(2, bytes([version])) + tlv(4, community) + tlv(tag, content)), 162)


V1 = bytes.fromhex("06062b06010401014004c0000202")
V2 = bytes.fromhex("020100020100020100")
KEY = bytes.fromhex("060a2b060106030101040100")
OID = bytes.fromhex("06092b0601060301010503")


@pytest.mark.parametrize(
    "generic,name", [(0, "coldStart"), (2, "linkDown"), (6, "1.3.6.1.4.1.1.0.9")]
)
def test_v1(generic: int, name: str) -> None:
    body = V1 + tlv(2, bytes([generic])) + bytes.fromhex("0201094301003000")
    assert decode(snmp(0, 164, body)).snmp_trap == SnmpTrap("v1", "Trap-PDU", name, True)
    assert not decode(snmp(0, 164, body[:-1])).snmp_trap


@pytest.mark.parametrize("tag,kind", [(166, "InformRequest"), (167, "SNMPv2-Trap")])
def test_v2(tag: int, kind: str) -> None:
    bindings = tlv(48, KEY + tlv(4, b"x")) + tlv(48, KEY + OID) + tlv(48, KEY + OID[:-1] + b"\1")
    frame = snmp(1, tag, V2 + tlv(48, bindings), b"test")
    assert decode(frame).snmp_trap == SnmpTrap("v2c", kind, "linkDown", False)
    assert not decode(frame, limits=Limits(max_oid_arcs=3)).snmp_trap
    assert decode(snmp(1, tag, V2 + tlv(48, b""))).snmp_trap == SnmpTrap(
        "v2c", kind, "unknown", True
    )
    assert not decode(snmp(1, 162, V2 + tlv(48, bindings))).snmp_trap
    assert not decode(snmp(3, tag, V2 + tlv(48, bindings))).snmp_trap


@settings(max_examples=400)
@given(st.binary(max_size=4096))
def test_arbitrary(data: bytes) -> None:
    assert decode(data).wire_len == len(data)
    decode(udp(data))
    decode(udp(data, 162))


@settings(max_examples=500)
@given(
    st.sampled_from(
        [ipv4(TCP), udp(Q), ipv6(bytes(8) + TCP), snmp(1, 167, V2 + tlv(48, tlv(48, KEY + OID)))]
    ),
    st.lists(st.tuples(st.integers(0, 255), st.integers(0, 255)), min_size=1, max_size=8),
)
def test_mutations(frame: bytes, changes: list[tuple[int, int]]) -> None:
    mutated = bytearray(frame)
    for i, value in changes:
        mutated[i % len(frame)] = value
    assert len(decode(bytes(mutated)).protocols) <= 3


def test_ber_limits_and_enterprise_oid() -> None:
    vendor = bytes.fromhex("06092b0601040181fd5901")
    pair = tlv(48, KEY + vendor)
    content = V2 + tlv(48, pair)
    frame = snmp(1, 167, content, b"private")
    assert decode(frame).snmp_trap == SnmpTrap("v2c", "SNMPv2-Trap", "1.3.6.1.4.1.32473.1", True)
    for malformed in (
        bytes.fromhex("3080"),
        bytes.fromhex("3085ffffffff00"),
        bytes.fromhex("30820100"),
    ):
        assert not decode(udp(malformed, 162)).snmp_trap
    assert not decode(snmp(1, 167, V2 + tlv(48, tlv(48, KEY + tlv(6, bytes([129]) * 8))))).snmp_trap
    assert not decode(snmp(0, 164, V1 + bytes.fromhex("0201070201094301003000"))).snmp_trap
