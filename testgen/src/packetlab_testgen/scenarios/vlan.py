"""VLAN scenarios: double tags, mismatch, reserved id (TEST_PLAN 3.7 to 3.9)."""

import struct

from packetlab_testgen.capture import (
    LAN_A,
    LAN_B,
    MS,
    WAN,
    Capture,
    Host,
    Tag,
    arp,
    ethernet,
    udp,
)
from packetlab_testgen.registry import Kind, scenario

DOUBLE = "vlan_double_tag"
MISMATCH = "vlan_mismatch"
RESERVED = "vlan_reserved_id"
POS, NEG = Kind.POSITIVE, Kind.NEGATIVE
Q, AD = 0x8100, 0x88A8
APP_PORT = 9000

type Tags = tuple[Tag, ...]


def datagrams(
    cap: Capture,
    start: int,
    count: int,
    src: Host,
    dst: Host,
    tags: Tags,
    snaplen: int | None = None,
) -> int:
    """Ordinary UDP with an unremarkable port. Returns the time after the last one."""
    for i in range(count):
        cap.add(start + i * 50 * MS, udp(cap, src, dst, 40_000, APP_PORT, b"x" * 40, tags), snaplen)
    return start + count * 50 * MS


def pair(cap: Capture) -> tuple[Host, Host]:
    return cap.host(LAN_A), cap.host(LAN_B)


def pair6(cap: Capture) -> tuple[Host, Host]:
    return cap.host6(1), cap.host6(2)


# Double tags


@scenario("DTAG-POS-01", POS, DOUBLE)
def single_frame(cap: Capture) -> None:
    v1, v2 = cap.vid(), cap.vid()
    datagrams(cap, 0, 1, *pair(cap), ((Q, v1), (Q, v2)))
    cap.expect(DOUBLE, f"{v1}>{v2}")


@scenario("DTAG-POS-02", POS, DOUBLE)
def priority_outer(cap: Capture) -> None:
    v2 = cap.vid()
    datagrams(cap, 0, 10, *pair6(cap), ((Q, 0), (Q, v2)))
    cap.expect(DOUBLE, f"0>{v2}")


@scenario("DTAG-POS-03", POS, DOUBLE)
def third_tag_and_truncation(cap: Capture) -> None:
    v1, v2 = cap.vid(), cap.vid()
    src, dst = pair(cap)
    t = datagrams(cap, 0, 2, src, dst, ((Q, v1), (Q, v2), (Q, 4095)))
    datagrams(cap, t, 2, src, dst, ((Q, v1), (Q, v2)), snaplen=22)
    cap.expect(DOUBLE, f"{v1}>{v2}")


@scenario("DTAG-POS-04", POS, DOUBLE, RESERVED)
def reserved_inner(cap: Capture) -> None:
    v1 = cap.vid()
    datagrams(cap, 0, 2, *pair(cap), ((Q, v1), (Q, 4095)))
    cap.expect(DOUBLE, f"{v1}>4095")
    cap.expect(RESERVED, "4095")


@scenario("DTAG-NEG-01", NEG, DOUBLE)
def provider_bridging(cap: Capture) -> None:
    v1, v2 = cap.vid(), cap.vid()
    t = datagrams(cap, 0, 10, *pair(cap), ((AD, v1), (Q, v2)))
    datagrams(cap, t, 10, *pair6(cap), ((AD, v1), (AD, v2)))


@scenario("DTAG-NEG-02", NEG, DOUBLE)
def inner_service_tag(cap: Capture) -> None:
    datagrams(cap, 0, 10, *pair(cap), ((Q, cap.vid()), (AD, cap.vid())))


@scenario("DTAG-NEG-03", NEG, DOUBLE)
def single_tags(cap: Capture) -> None:
    t = datagrams(cap, 0, 10, *pair(cap), ((Q, cap.vid()),))
    datagrams(cap, t, 10, *pair(cap), ((Q, 0),))


@scenario("DTAG-NEG-04", NEG, DOUBLE)
def truncated_second_tag(cap: Capture) -> None:
    datagrams(cap, 0, 5, *pair(cap), ((Q, cap.vid()), (Q, cap.vid())), snaplen=21)


# Mismatch


@scenario("VMIS-POS-01", POS, MISMATCH)
def tagged_and_untagged(cap: Capture) -> None:
    src, dst = pair(cap)
    t = datagrams(cap, 0, 2, src, dst, ((Q, cap.vid()),))
    datagrams(cap, t, 2, src, dst, ())
    cap.expect(MISMATCH, src.mac)


@scenario("VMIS-POS-02", POS, MISMATCH)
def shared_arp_beats_exemption(cap: Capture) -> None:
    mac, target = cap.mac(), cap.ip4()
    first, second, shared = cap.ip4(LAN_A), cap.ip4(LAN_B), cap.ip4(WAN)
    here, there = ((Q, cap.vid()),), ((Q, cap.vid()),)
    claims = ((first, here), (second, there), (shared, here), (shared, there))
    for i, (ip, tags) in enumerate(claims):
        cap.add(i * 200 * MS, arp(Host(ip, mac), target, tags=tags))
    cap.expect(MISMATCH, mac)


@scenario("VMIS-POS-03", POS, MISMATCH)
def three_vlans_ipv6(cap: Capture) -> None:
    src, dst = pair6(cap)
    for i in range(3):
        datagrams(cap, i * 100 * MS, 1, src, dst, ((Q, cap.vid()),))
    cap.expect(MISMATCH, src.mac)


@scenario("VMIS-POS-04", POS, MISMATCH)
def priority_and_tagged(cap: Capture) -> None:
    src, dst = pair(cap)
    t = datagrams(cap, 0, 2, src, dst, ((Q, 0),))
    datagrams(cap, t, 2, src, dst, ((Q, cap.vid()),))
    cap.expect(MISMATCH, src.mac)


@scenario("VMIS-NEG-01", NEG, MISMATCH)
def router_on_a_stick(cap: Capture) -> None:
    router = cap.mac()
    outside = Host(cap.ip4(WAN), router)
    t = 0
    for net in (LAN_A, LAN_B):
        tags, client = ((Q, cap.vid()),), cap.host(net)
        cap.add(t, arp(Host(cap.ip4(net), router), client.ip, tags=tags))
        t = datagrams(cap, t + 50 * MS, 10, outside, client, tags)


@scenario("VMIS-NEG-02", NEG, MISMATCH)
def disjoint_addresses(cap: Capture) -> None:
    mac, t = cap.mac(), 0
    for net in (LAN_A, LAN_B):
        tags, me, peer = ((Q, cap.vid()),), Host(cap.ip4(net), mac), cap.host(net)
        cap.add(t, arp(me, peer.ip, tags=tags))
        t = datagrams(cap, t + 50 * MS, 5, me, peer, tags)


@scenario("VMIS-NEG-03", NEG, MISMATCH)
def link_layer_only(cap: Capture) -> None:
    mac = cap.mac()
    contexts: list[Tags] = [((Q, cap.vid()),), ((Q, cap.vid()),), ()]
    for i in range(15):
        tags = contexts[i // 5]
        raw = bytes(ethernet(mac, "01:80:c2:00:00:0e", tags))
        # End-of-LLDPDU TLV only, padded: nothing that identifies a device.
        cap.add(i * 50 * MS, raw[:-2] + struct.pack("!H", 0x88CC) + bytes(46))


@scenario("VMIS-NEG-04", NEG, MISMATCH)
def unspecified_sources(cap: Capture) -> None:
    src, dst = pair(cap)
    dst6 = cap.host6(2)
    t = 0
    for _ in range(2):
        tags = ((Q, cap.vid()),)
        cap.add(t, arp(Host("0.0.0.0", src.mac), src.ip, tags=tags))  # noqa: S104
        t = datagrams(cap, t + 50 * MS, 2, Host("::", src.mac), dst6, tags)
    t = datagrams(cap, t, 2, src, dst, ((Q, 0),))
    datagrams(cap, t, 2, src, dst, ())


@scenario("VMIS-NEG-05", NEG, MISMATCH)
def relayed_arp(cap: Capture) -> None:
    src, dst = pair(cap)
    relayed = Host(src.ip, cap.mac())
    for i in range(2):
        packet = arp(relayed, dst.ip, tags=((Q, cap.vid()),))
        packet.src = src.mac
        cap.add(i * 100 * MS, packet)
    datagrams(cap, 300 * MS, 1, src, dst, ((AD, cap.vid()), (AD, cap.vid()), (AD, cap.vid())))


# Reserved id


@scenario("VRES-POS-01", POS, RESERVED)
def reserved_once(cap: Capture) -> None:
    datagrams(cap, 0, 1, *pair(cap), ((Q, 4095),))
    cap.expect(RESERVED, "4095")


@scenario("VRES-POS-02", POS, RESERVED)
def reserved_service_tag(cap: Capture) -> None:
    datagrams(cap, 0, 10, *pair(cap), ((AD, 4095), (Q, cap.vid())))
    cap.expect(RESERVED, "4095")


@scenario("VRES-POS-03", POS, RESERVED)
def both_tags_and_truncation(cap: Capture) -> None:
    src, dst = pair(cap)
    t = datagrams(cap, 0, 2, src, dst, ((AD, 4095), (Q, 4095)))
    datagrams(cap, t, 1, src, dst, ((Q, 4095),), snaplen=18)
    cap.expect(RESERVED, "4095")


@scenario("VRES-NEG-01", NEG, RESERVED)
def neighbouring_ids(cap: Capture) -> None:
    t = 0
    for tpid in (Q, AD):
        for vid in (0, 1, 4094):
            t = datagrams(cap, t, 5, *pair(cap), ((tpid, vid),))


@scenario("VRES-NEG-02", NEG, RESERVED)
def reserved_in_third_tag(cap: Capture) -> None:
    datagrams(cap, 0, 5, *pair(cap), ((AD, cap.vid()), (Q, cap.vid()), (Q, 4095)))


@scenario("VRES-NEG-03", NEG, RESERVED)
def reserved_in_incomplete_tag(cap: Capture) -> None:
    t = datagrams(cap, 0, 5, *pair(cap), ((Q, 4095),), snaplen=17)
    datagrams(cap, t, 5, *pair(cap), ((AD, cap.vid()), (Q, 4095)), snaplen=21)
