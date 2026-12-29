"""Several faults over background traffic, and fault-free captures (TEST_PLAN 3.12, 3.13)."""

from scapy.asn1.asn1 import ASN1_OID
from scapy.layers.snmp import SNMP, SNMPget, SNMPresponse, SNMPvarbind

from packetlab_testgen.capture import (
    LAN_A,
    LAN_B,
    MS,
    SECOND,
    WAN,
    Capture,
    Host,
    Tag,
    Tcp,
    arp,
    fragments,
    udp,
)
from packetlab_testgen.registry import Kind, scenario
from packetlab_testgen.scenarios.arp import announce, reply, request
from packetlab_testgen.scenarios.dns import (
    NOERROR,
    NXDOMAIN,
    SERVFAIL,
    Resolver,
    answer,
    framed,
    local_name_protocols,
    query,
    resolver,
)
from packetlab_testgen.scenarios.snmp import (
    STANDARD,
    UPTIME,
    send,
    v1_trap,
    v2_trap,
    version_three,
)
from packetlab_testgen.scenarios.tcp import flow, flow6, resend, reset, stream
from packetlab_testgen.scenarios.vlan import (
    AD,
    Q,
    datagrams,
    link_layer_only,
    pair,
    router_on_a_stick,
)

US = 1000


def clean_flow(cap: Capture, start: int, segments: int, *, ipv6: bool = False) -> Tcp:
    """Handshake, data with one reordered pair, two keep-alives, close."""
    tcp = flow6(cap) if ipv6 else flow(cap)
    t = tcp.open(start) + 20 * MS
    for i in range(segments):
        size = cap.rng.randint(200, 1200)
        if i == segments // 2:
            base = tcp.client.next_seq
            tcp.send(t + 5 * MS, tcp.client, "PA", tcp.payload(size), seq=base + size)
            tcp.send(t + 12 * MS, tcp.client, "PA", tcp.payload(size), seq=base)
            tcp.client.next_seq = base + 2 * size
        else:
            tcp.send(t, tcp.client, "PA", tcp.payload(size))
        if i % 4 == 3:
            tcp.send(t + 15 * MS, tcp.server, "A")
        t += 40 * MS + cap.jitter(5 * MS)
    for _ in range(2):
        t += SECOND
        tcp.send(t, tcp.client, "A", b"\0", seq=tcp.client.next_seq - 1)
        tcp.send(t + 15 * MS, tcp.server, "A")
    tcp.close(t + 200 * MS)
    return tcp


def polling_round(cap: Capture, t: int) -> None:
    manager, agent, port = cap.host(LAN_A), cap.host(LAN_B), cap.port()
    item = [SNMPvarbind(oid=ASN1_OID(UPTIME))]
    for i, kind in enumerate((SNMPget, SNMPresponse)):
        message = SNMP(version=1, community="lab", PDU=kind(id=5, varbindlist=item))
        ends = (manager, agent, port, 161) if i == 0 else (agent, manager, 161, port)
        cap.add(t + i * 15 * MS, udp(cap, *ends, message))


def resolved_neighbours(cap: Capture, start: int, count: int) -> None:
    """Ordinary ARP: a request, and a unicast answer a moment later."""
    for i in range(count):
        asker, owner = cap.host(), cap.host()
        t = start + i * SECOND
        request(cap, t, asker, owner.ip)
        reply(cap, t + cap.rng.randint(1, 9) * MS, owner.mac, owner.ip, asker)


@scenario("MIX-01", Kind.MIXED, "tcp_retransmission", "dns_failure", "snmp_trap")
def loss_names_and_link(cap: Capture) -> None:
    for start in (0, 700 * MS):
        clean_flow(cap, start, cap.rng.randint(120, 180))
    good = resolver(cap)
    for i in range(cap.rng.randint(8, 12)):
        good.lookup(i * SECOND, f"host{i}.example.com")
    resolved_neighbours(cap, 300 * MS, 4)
    for i in range(2):
        polling_round(cap, (5 + 4 * i) * SECOND)

    lossy = flow(cap)
    seqs = stream(lossy, SECOND, 100, 800, 100 * MS)
    times = [(11_200 + 150 * i) * MS for i in range(6)]
    resend(lossy, times, cap.rng.sample(seqs, 6), 800)
    failing = resolver(cap)
    failing.lookup(3 * SECOND, "api.example.test", SERVFAIL)
    failing.lookup(4 * SECOND, "api.example.test", SERVFAIL)
    failing.lookup(6 * SECOND, "missing.example.test", NXDOMAIN)
    agent = cap.host(LAN_A)
    send(cap, 8 * SECOND, agent, cap.host(WAN), v1_trap(2))
    cap.sort()

    cap.expect("tcp_retransmission", lossy.key(lossy.client))
    cap.expect("dns_failure", f"{failing.client.ip}|api.example.test|SERVFAIL")
    cap.expect("dns_failure", f"{failing.client.ip}|missing.example.test|NXDOMAIN")
    cap.expect("snmp_trap", f"{agent.ip}|linkDown")


@scenario(
    "MIX-02",
    Kind.MIXED,
    "arp_spoofing",
    "arp_gratuitous",
    "arp_duplicate_ip",
    "vlan_double_tag",
    "vlan_reserved_id",
)
def poisoned_segment(cap: Capture) -> None:
    router_on_a_stick(cap)
    office: tuple[Tag, ...] = ((Q, cap.vid()),)
    for start in (0, 400 * MS):
        tcp = flow(cap, tags=office)
        stream(tcp, tcp.open(start) + 50 * MS, 40, 600, 60 * MS)
    good = resolver(cap)
    good.tags = office
    for i in range(5):
        good.lookup(i * 2 * SECOND, f"host{i}.example.com")

    tags = ((Q, cap.vid()),)
    a, b, other, attacker = cap.host(), cap.host(), cap.host(), cap.mac()
    reply(cap, SECOND, a.mac, a.ip, other, tags)
    reply(cap, 1100 * MS, b.mac, b.ip, other, tags)
    for i in range(6):
        announce(cap, (3000 + 400 * i) * MS, attacker, (a, b)[i % 2].ip, tags, as_reply=True)
    reply(cap, 6000 * MS, a.mac, a.ip, other, tags)
    reply(cap, 6100 * MS, b.mac, b.ip, other, tags)
    v1, v2 = cap.vid(), cap.vid()
    datagrams(cap, 8 * SECOND, 3, *pair(cap), ((Q, v1), (Q, v2)))
    datagrams(cap, 9 * SECOND, 2, *pair(cap), ((AD, 4095), (Q, v1)))
    cap.sort()

    cap.expect("arp_spoofing", attacker)
    cap.expect("arp_gratuitous", attacker)
    cap.expect("arp_duplicate_ip", a.ip)
    cap.expect("arp_duplicate_ip", b.ip)
    cap.expect("vlan_double_tag", f"{v1}>{v2}")
    cap.expect("vlan_reserved_id", "4095")


@scenario("MIX-03", Kind.MIXED, "tcp_zero_window", "tcp_rst_storm", "dns_failure", "snmp_trap")
def dual_stack_stall(cap: Capture) -> None:
    for mirrored in (flow(cap), flow6(cap)):
        for i in range(40):
            raw = mirrored.send(i * 200 * MS, mirrored.client, "PA", mirrored.payload(300))
            cap.add(i * 200 * MS + cap.rng.randint(100, 1000) * US, raw)
    brief = flow(cap)
    brief.send(4 * SECOND, brief.server, "A", window=0)
    brief.send(4 * SECOND + cap.rng.randint(10, 49) * MS, brief.server, "A")
    good = Resolver(cap, cap.host6(1), cap.host6(3))
    for i in range(5):
        good.lookup((500 + 2000 * i) * MS, f"host{i}.example.com", qtype="AAAA")

    stalled = flow6(cap)
    stalled.send(1900 * MS, stalled.client, "PA", stalled.payload(400))
    stalled.send(2 * SECOND, stalled.server, "A", window=0)
    noisy, target = cap.host6(1), cap.host6(2)
    for i in range(25):
        reset(cap, 5 * SECOND + i * 120 * MS, noisy, target, 443)
    waiting = Resolver(cap, cap.host6(1), cap.host6(3))
    waiting.ask(SECOND, "stale.example.test", "AAAA")
    agent = cap.host6(2)
    send(cap, 9 * SECOND, agent, cap.host6(3), v2_trap(f"{STANDARD}.4", inform=True))
    # Clock steps hit a flow without mirrored copies: they would pull a pair apart.
    late = flow(cap)
    marker = len(cap.frames)
    stream(late, 100 * MS, 30, 200, 60 * MS)
    own = {id(frame) for frame in cap.frames[marker:]}
    cap.sort()
    spots = [i for i, frame in enumerate(cap.frames) if id(frame) in own]
    for spot in cap.rng.sample(spots[8:25:2], 2):
        cap.rewind(spot, spot, cap.rng.randint(100, 300) * MS)
    last = flow(cap)
    last.send(15 * SECOND, last.client, "A")

    cap.expect("tcp_zero_window", stalled.key(stalled.server))
    cap.expect("tcp_rst_storm", noisy.ip)
    cap.expect("dns_failure", f"{waiting.client.ip}|stale.example.test|TIMEOUT")
    cap.expect("snmp_trap", f"{agent.ip}|linkUp")


@scenario("BEN-01", Kind.BENIGN)
def ordinary_office(cap: Capture) -> None:
    clean_flow(cap, 0, 60)
    clean_flow(cap, 300 * MS, 60, ipv6=True)
    slightly_lossy = flow(cap)
    seqs = stream(slightly_lossy, 0, 60, 500, 100 * MS)
    resend(slightly_lossy, [6200 * MS, 6400 * MS], cap.rng.sample(seqs, 2), 500)
    brief = flow(cap)
    brief.send(4 * SECOND, brief.server, "A", window=0)
    brief.send(4 * SECOND + cap.rng.randint(10, 49) * MS, brief.server, "A")
    closer, target = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(4):
        reset(cap, i * 5 * SECOND, closer, target, 443)
    names = resolver(cap)
    for i in range(6):
        names.lookup(i * SECOND, f"host{i}.example.com", NOERROR, ("A", "AAAA")[i % 2])
    tcp = Tcp.between(cap, names.client, names.server, 53)
    tcp.open(7 * SECOND)
    tcp.send(7100 * MS, tcp.client, "PA", framed([query(1, "big.example.com")]))
    tcp.send(7130 * MS, tcp.server, "PA", framed([answer(1, "big.example.com", NOERROR)]))
    local_name_protocols(cap)
    resolved_neighbours(cap, 100 * MS, 4)
    booting = cap.host()
    for t in (0, SECOND):
        announce(cap, t, booting.mac, booting.ip)
    polling_round(cap, 3 * SECOND)
    version_three(cap)
    cap.sort()


@scenario("BEN-02", Kind.BENIGN)
def ordinary_trunk(cap: Capture) -> None:
    router_on_a_stick(cap)
    datagrams(cap, 200 * MS, 8, *pair(cap), ((AD, cap.vid(2, 4093)), (Q, cap.vid(2, 4093))))
    for vid in (0, 1, 4094):
        datagrams(cap, 400 * MS, 6, *pair(cap), ((Q, vid),))
    link_layer_only(cap)
    address, other = cap.ip4(), cap.host()
    active, standby = cap.mac(), cap.mac()
    for i, mac in enumerate((active, active, standby, standby)):
        request(cap, i * 2 * SECOND, Host(address, mac), other.ip)
    keeper = cap.host()
    for i in range(6):
        announce(cap, i * 3 * SECOND, keeper.mac, keeper.ip)
    cap.sort()


@scenario("BEN-03", Kind.BENIGN)
def capture_artifacts(cap: Capture) -> None:
    def twice(t: int, raw: bytes) -> None:
        cap.add(t + cap.rng.randint(100, 2000) * US, raw)

    bulk, brief = flow(cap), flow(cap)
    for i in range(40):
        twice(i * 50 * MS, bulk.send(i * 50 * MS, bulk.client, "PA", bulk.payload(400)))
    twice(300 * MS, brief.send(300 * MS, brief.server, "A", window=0))
    brief.send(320 * MS, brief.server, "A")
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(10):
        twice(i * 90 * MS, reset(cap, i * 90 * MS, src, dst, 443))
    cap.sort()
    # An unmirrored flow after the burst, whose clock then steps back twice.
    late = flow(cap)
    stream(late, 2200 * MS, 20, 300, 50 * MS)
    n = len(cap.frames)
    cap.rewind(n - 12, n - 11, cap.rng.randint(100, 400) * MS)

    t = 3300 * MS
    cut = flow(cap)
    for snaplen in (10, 30, 46):
        cut.snaplen = snaplen
        for _ in range(4):
            cut.send(t, cut.client, "PA", cut.payload(100), seq=cut.client.isn)
            t += 20 * MS
    names = resolver(cap)
    for _ in range(3):
        port, txid = cap.port(), cap.rng.randint(1, 0xFFFF)
        asked = udp(cap, names.client, names.server, port, 53, query(txid, "cut.example.test"))
        cap.add(t, asked, snaplen=60)
        names.respond(t + 9 * MS, port, answer(txid, "cut.example.test", SERVFAIL), snaplen=60)
        names.respond(t + 12 * MS, cap.port(), answer(7, "orphan.example.test", SERVFAIL), 60)
        t += 20 * MS
    trap = udp(cap, cap.host(LAN_A), cap.host(WAN), cap.port(), 162, v1_trap(2))
    cap.add(t, trap, snaplen=50)
    for tcp in (flow(cap), flow6(cap)):
        seq = tcp.client.isn
        for _ in range(6):
            t += 20 * MS
            raw = tcp.send(t, tcp.client, "PA", tcp.payload(300), seq=seq)
            cap.frames.pop()
            for k, part in enumerate(fragments(cap, raw)):
                cap.add(t + k * MS, part)
    asker = cap.host()
    cap.add(t + 30 * MS, arp(asker, cap.ip4()), snaplen=41)
