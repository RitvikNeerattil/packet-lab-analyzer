"""SNMP trap scenarios (TEST_PLAN 3.10). Community strings are invented."""

from typing import Any

from scapy.asn1.asn1 import ASN1_IPADDRESS, ASN1_OID, ASN1_TIME_TICKS
from scapy.layers.snmp import (
    SNMP,
    SNMPbulk,
    SNMPget,
    SNMPinform,
    SNMPnext,
    SNMPresponse,
    SNMPset,
    SNMPtrapv1,
    SNMPtrapv2,
    SNMPvarbind,
)

from packetlab_testgen.capture import LAN_A, LAN_B, MS, WAN, Capture, Host, Tcp, fragments, udp
from packetlab_testgen.registry import Kind, scenario

TRAP = "snmp_trap"
POS, NEG = Kind.POSITIVE, Kind.NEGATIVE
UPTIME = "1.3.6.1.2.1.1.3.0"
TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
STANDARD = "1.3.6.1.6.3.1.1.5"
VENDOR = "1.3.6.1.4.1.32473"  # reserved for documentation, RFC 5612


def varbinds(trap_oid: str | None) -> list[Any]:
    items = [SNMPvarbind(oid=ASN1_OID(UPTIME), value=ASN1_TIME_TICKS(100))]
    if trap_oid is not None:
        items.append(SNMPvarbind(oid=ASN1_OID(TRAP_OID), value=ASN1_OID(trap_oid)))
    return items


def v1_trap(
    generic: int, community: str = "public", agent: str = "192.0.2.99", specific: int = 0
) -> Any:
    pdu = SNMPtrapv1(
        enterprise=ASN1_OID(VENDOR),
        agent_addr=ASN1_IPADDRESS(agent),
        generic_trap=generic,
        specific_trap=specific,
        time_stamp=100,
        varbindlist=[],
    )
    return SNMP(version=0, community=community, PDU=pdu)


def v2_trap(trap_oid: str | None, community: str = "lab", *, inform: bool = False) -> Any:
    kind = SNMPinform if inform else SNMPtrapv2
    return SNMP(version=1, community=community, PDU=kind(id=7, varbindlist=varbinds(trap_oid)))


def send(cap: Capture, t: int, src: Host, dst: Host, message: Any, dport: int = 162) -> bytes:
    return cap.add(t, udp(cap, src, dst, cap.port(), dport, message))


@scenario("SNMP-POS-01", POS, TRAP)
def v1_generic(cap: Capture) -> None:
    first, second, manager = cap.host(LAN_A), cap.host(LAN_A), cap.host(WAN)
    agent = "192.0.2.99" if first.ip != "192.0.2.99" else "192.0.2.98"
    send(cap, 0, first, manager, v1_trap(2, agent=agent))
    send(cap, 500 * MS, second, manager, v1_trap(0, community="labsecret"))
    cap.expect(TRAP, f"{first.ip}|linkDown")
    cap.expect(TRAP, f"{second.ip}|coldStart")


@scenario("SNMP-POS-02", POS, TRAP)
def vendor_and_ipv6(cap: Capture) -> None:
    agent, manager = cap.host(LAN_A), cap.host(WAN)
    agent6, manager6, tags = cap.host6(2), cap.host6(3), ((0x8100, cap.vid()),)
    specific = cap.rng.randint(1, 99)
    send(cap, 0, agent, manager, v1_trap(6, specific=specific))
    custom = v2_trap(f"{VENDOR}.1.0.2", community="private")
    failure = v2_trap(f"{STANDARD}.5")
    for i, message in enumerate((custom, failure)):
        packet = udp(cap, agent6, manager6, cap.port(), 162, message, tags)
        cap.add((i + 1) * 300 * MS, packet)
    cap.expect(TRAP, f"{agent.ip}|{VENDOR}.0.{specific}")
    cap.expect(TRAP, f"{agent6.ip}|{VENDOR}.1.0.2")
    cap.expect(TRAP, f"{agent6.ip}|authenticationFailure")


@scenario("SNMP-POS-03", POS, TRAP)
def informs(cap: Capture) -> None:
    agent, manager, port = cap.host(LAN_A), cap.host(WAN), cap.port()
    cap.add(0, udp(cap, agent, manager, port, 162, v2_trap(None, inform=True)))
    ack = SNMP(version=1, community="lab", PDU=SNMPresponse(id=7, varbindlist=varbinds(None)))
    cap.add(20 * MS, udp(cap, manager, agent, 162, port, ack))
    warm = v2_trap(f"{STANDARD}.2", inform=True)
    cap.add(500 * MS, udp(cap, agent, manager, port, 162, warm))
    cap.expect(TRAP, f"{agent.ip}|unknown")
    cap.expect(TRAP, f"{agent.ip}|warmStart")


@scenario("SNMP-NEG-01", NEG, TRAP)
def polling(cap: Capture) -> None:
    agent, manager = cap.host(LAN_A), cap.host(WAN)
    community = cap.rng.choice(["public", "lab"])
    item = [SNMPvarbind(oid=ASN1_OID(UPTIME))]
    kinds = (SNMPget, SNMPnext, SNMPbulk, SNMPset, SNMPresponse)
    t = 0
    for kind, dport in [*((k, 161) for k in kinds), (SNMPget, 162), (SNMPresponse, 162)]:
        message = SNMP(version=1, community=community, PDU=kind(id=3, varbindlist=item))
        send(cap, t, manager, agent, message, dport)
        t += 100 * MS
    response = SNMP(version=1, community=community, PDU=SNMPresponse(id=3, varbindlist=item))
    cap.add(t, udp(cap, agent, manager, 162, cap.port(), response))


@scenario("SNMP-NEG-02", NEG, TRAP)
def version_three(cap: Capture) -> None:
    agent, manager = cap.host(LAN_A), cap.host(WAN)
    for i in range(5):
        ident = cap.rng.randint(1, 0x7F)
        header = bytes([0x30, 0x0D, 2, 1, ident, 2, 2, 5, 0xC0, 4, 1, 4, 2, 1, 3])
        security = bytes([4, 0x10, 0x30, 0x0E, 4, 0, 2, 1, 0, 2, 1, 0, 4, 0, 4, 0, 4, 0])
        scoped = bytes([0x30, 0x11, 4, 0, 4, 0, 0xA7, 0x0B, 2, 1, 1, 2, 1, 0, 2, 1, 0, 0x30, 0])
        body = bytes([2, 1, 3]) + header + security + scoped
        send(cap, i * 100 * MS, agent, manager, bytes([0x30, len(body)]) + body)


@scenario("SNMP-NEG-03", NEG, TRAP)
def wrong_trap_port_or_transport(cap: Capture) -> None:
    agent, manager = cap.host(LAN_A), cap.host(WAN)
    trap = v2_trap(f"{STANDARD}.3")
    tcp = Tcp.between(cap, agent, manager, 162)
    for i in range(2):
        send(cap, i * 300 * MS, agent, manager, v1_trap(7))
        send(cap, i * 300 * MS + 100 * MS, agent, manager, trap, dport=1162)
        tcp.send(i * 300 * MS + 200 * MS, tcp.client, "PA", bytes(trap))


@scenario("SNMP-NEG-04", NEG, TRAP)
def truncated_or_fragmented(cap: Capture) -> None:
    v4, v6 = (cap.host(LAN_B), cap.host(WAN)), (cap.host6(2), cap.host6(3))
    trap = v2_trap(f"{STANDARD}.3")
    for item in range(4):
        filler = SNMPvarbind(oid=ASN1_OID(f"{VENDOR}.2.{item}"), value=ASN1_OID(f"{VENDOR}.3"))
        trap.PDU.varbindlist.append(filler)
        trap.PDU.varbindlist.append(filler)
    t = 0
    for src, dst in (v4, v6):
        for _ in range(3):
            packet = bytes(udp(cap, src, dst, cap.port(), 162, bytes(trap)))
            for n, part in enumerate(fragments(cap, packet)):
                cap.add(t + n * MS, part)
            t += 100 * MS
    for _ in range(3):
        cap.add(t, udp(cap, *v4, cap.port(), 162, v2_trap(f"{STANDARD}.3")), snaplen=50)
        t += 100 * MS
