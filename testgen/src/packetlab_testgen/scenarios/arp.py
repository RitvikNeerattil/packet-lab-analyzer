"""ARP scenarios: duplicate IP, gratuitous ARP, spoofing (TEST_PLAN 3.4 to 3.6)."""

from packetlab_testgen.capture import (
    BROADCAST,
    MS,
    SECOND,
    ZERO_MAC,
    Capture,
    Host,
    Tag,
    arp,
)
from packetlab_testgen.registry import Kind, scenario

DUPLICATE = "arp_duplicate_ip"
GRATUITOUS = "arp_gratuitous"
SPOOFING = "arp_spoofing"
POS, NEG = Kind.POSITIVE, Kind.NEGATIVE
ANY = "0.0.0.0"  # noqa: S104

type Tags = tuple[Tag, ...]


def request(cap: Capture, t: int, sender: Host, target: str, tags: Tags = ()) -> None:
    cap.add(t, arp(sender, target, tags=tags))


def reply(cap: Capture, t: int, mac: str, ip: str, to: Host, tags: Tags = ()) -> None:
    """Unicast reply: "ip is at mac", addressed to one host."""
    packet = arp(Host(ip, mac), to.ip, reply=True, target_mac=to.mac, eth_dst=to.mac, tags=tags)
    cap.add(t, packet)


def announce(
    cap: Capture, t: int, mac: str, ip: str, tags: Tags = (), *, as_reply: bool = False
) -> None:
    """Gratuitous ARP: sender and target address are the same."""
    packet = arp(Host(ip, mac), ip, reply=as_reply, target_mac=ZERO_MAC, tags=tags)
    cap.add(t, packet)


# Duplicate IP


@scenario("ARPDUP-POS-01", POS, DUPLICATE)
def a_b_a(cap: Capture) -> None:
    ip, gateway = cap.ip4(), cap.host()
    a, b = cap.mac(), cap.mac()
    for i, mac in enumerate((a, b, a)):
        reply(cap, i * SECOND, mac, ip, gateway)
    cap.expect(DUPLICATE, ip)


@scenario("ARPDUP-POS-02", POS, DUPLICATE)
def three_claimants(cap: Capture) -> None:
    ip, other, tags = cap.ip4(), cap.host(), ((0x8100, cap.vid()),)
    a, b, c = cap.mac(), cap.mac(), cap.mac()
    request(cap, 0, Host(ip, a), other.ip, tags)
    announce(cap, SECOND, b, ip, tags, as_reply=True)
    reply(cap, 2 * SECOND, c, ip, other, tags)
    request(cap, 3 * SECOND, Host(ip, a), other.ip, tags)
    cap.expect(DUPLICATE, ip)


@scenario("ARPDUP-POS-03", POS, DUPLICATE)
def five_alternations(cap: Capture) -> None:
    ip, other, macs = cap.ip4(), cap.ip4(), (cap.mac(), cap.mac())
    for i in range(7):
        request(cap, i * 500 * MS, Host(ip, macs[i % 2]), other)
    cap.expect(DUPLICATE, ip)


@scenario("ARPDUP-NEG-01", NEG, DUPLICATE)
def one_way_failover(cap: Capture) -> None:
    ip, other, a, b = cap.ip4(), cap.ip4(), cap.mac(), cap.mac()
    for i, mac in enumerate((a, a, b, b, b)):
        request(cap, i * 500 * MS, Host(ip, mac), other)


@scenario("ARPDUP-NEG-02", NEG, DUPLICATE)
def separate_vlans(cap: Capture) -> None:
    ip, other = cap.ip4(), cap.ip4()
    sides = [(cap.mac(), ((0x8100, cap.vid()),)) for _ in range(2)]
    for i in range(6):
        mac, tags = sides[i % 2]
        request(cap, i * SECOND, Host(ip, mac), other, tags)


@scenario("ARPDUP-NEG-03", NEG, DUPLICATE)
def alternating_probes(cap: Capture) -> None:
    ip, macs = cap.ip4(), (cap.mac(), cap.mac())
    for i in range(4):
        request(cap, i * SECOND, Host(ANY, macs[i % 2]), ip)


@scenario("ARPDUP-NEG-04", NEG, DUPLICATE)
def invalid_sender_macs(cap: Capture) -> None:
    ip, to, a = cap.ip4(), cap.host(), cap.mac()
    for i, mac in enumerate((a, ZERO_MAC, a, BROADCAST, a)):
        packet = arp(Host(ip, mac), to.ip, reply=True, target_mac=to.mac, eth_dst=to.mac)
        packet.src = a
        cap.add(i * SECOND, packet)


@scenario("ARPDUP-NEG-05", NEG, DUPLICATE)
def truncated_claim(cap: Capture) -> None:
    ip, to, a, b = cap.ip4(), cap.host(), cap.mac(), cap.mac()
    for i, mac in enumerate((a, b, a)):
        packet = arp(Host(ip, mac), to.ip, reply=True, target_mac=to.mac, eth_dst=to.mac)
        cap.add(i * SECOND, packet, snaplen=41 if mac == b else None)


# Gratuitous ARP


@scenario("GARP-POS-01", POS, GRATUITOUS, nano=True)
def five_in_exactly_ten_seconds(cap: Capture) -> None:
    host = cap.host()
    for i in range(5):
        announce(cap, i * 2500 * MS, host.mac, host.ip)
    cap.expect(GRATUITOUS, host.mac)


@scenario("GARP-POS-02", POS, GRATUITOUS)
def failover_of_ten_addresses(cap: Capture) -> None:
    mac, tags = cap.mac(), ((0x8100, cap.vid()),)
    for i in range(10):
        announce(cap, i * 100 * MS, mac, cap.ip4(), tags, as_reply=True)
    cap.expect(GRATUITOUS, mac)


@scenario("GARP-POS-03", POS, GRATUITOUS)
def flood_with_backwards_clock(cap: Capture) -> None:
    host = cap.host()
    for i in range(cap.rng.randint(20, 25)):
        announce(cap, i * 200 * MS, host.mac, host.ip, as_reply=bool(i % 2))
    cap.rewind(8, 10, 300 * MS)
    cap.expect(GRATUITOUS, host.mac)


@scenario("GARP-NEG-01", NEG, GRATUITOUS)
def four(cap: Capture) -> None:
    host = cap.host()
    for i in range(4):
        announce(cap, i * SECOND, host.mac, host.ip, as_reply=True)


@scenario("GARP-NEG-02", NEG, GRATUITOUS, nano=True)
def one_nanosecond_too_long(cap: Capture) -> None:
    host = cap.host()
    for i in range(5):
        announce(cap, i * 2500 * MS + (i == 4), host.mac, host.ip)


@scenario("GARP-NEG-03", NEG, GRATUITOUS)
def boot_then_keepalives(cap: Capture) -> None:
    host = cap.host()
    times = [0, 200 * MS, 400 * MS, *((12 + 3 * i) * SECOND for i in range(10))]
    for t in times:
        announce(cap, t, host.mac, host.ip)


@scenario("GARP-NEG-04", NEG, GRATUITOUS)
def probes_are_not_gratuitous(cap: Capture) -> None:
    host = cap.host()
    for i in range(6):
        request(cap, i * 160 * MS, Host(ANY, host.mac), host.ip)
        request(cap, i * 160 * MS + 80 * MS, Host(ANY, host.mac), ANY)


@scenario("GARP-NEG-05", NEG, GRATUITOUS)
def busy_but_ordinary(cap: Capture) -> None:
    host = cap.host()
    for i in range(20):
        request(cap, i * 50 * MS, host, cap.ip4())


# Spoofing


@scenario("ARPSPOOF-POS-01", POS, SPOOFING)
def exact_thresholds(cap: Capture) -> None:
    a, b, gateway, other = (cap.host() for _ in range(4))
    attacker = cap.mac()
    reply(cap, 0, a.mac, a.ip, gateway)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    reply(cap, 1000 * MS, attacker, a.ip, b)
    reply(cap, 1500 * MS, attacker, a.ip, b)
    reply(cap, 2000 * MS, attacker, b.ip, a)
    cap.expect(SPOOFING, attacker)


@scenario("ARPSPOOF-POS-02", POS, SPOOFING, DUPLICATE)
def man_in_the_middle(cap: Capture) -> None:
    a, b, other = cap.host(), cap.host(), cap.host()
    attacker = cap.mac()
    reply(cap, 0, a.mac, a.ip, other)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    for i in range(5):
        reply(cap, (1000 + 400 * i) * MS, attacker, a.ip, b)
        reply(cap, (1200 + 400 * i) * MS, attacker, b.ip, a)
    reply(cap, 3500 * MS, a.mac, a.ip, other)
    reply(cap, 3600 * MS, b.mac, b.ip, other)
    cap.expect(SPOOFING, attacker)
    cap.expect(DUPLICATE, a.ip)
    cap.expect(DUPLICATE, b.ip)


@scenario("ARPSPOOF-POS-03", POS, SPOOFING, GRATUITOUS)
def gratuitous_poisoning(cap: Capture) -> None:
    tags = ((0x8100, cap.vid()),)
    victims = [cap.host() for _ in range(5)]
    other, attacker = cap.host(), cap.mac()
    for i, victim in enumerate(victims):
        reply(cap, i * 100 * MS, victim.mac, victim.ip, other, tags)
    request(cap, 800 * MS, victims[0], victims[1].ip, tags)
    for i, victim in enumerate([*victims, victims[4]]):
        announce(cap, (1000 + 200 * i) * MS, attacker, victim.ip, tags, as_reply=True)
    blank = Host(victims[1].ip, ZERO_MAC)
    packet = arp(
        Host(victims[0].ip, attacker), blank.ip, reply=True, target_mac=ZERO_MAC, tags=tags
    )
    cap.add(2200 * MS, packet)
    cap.expect(SPOOFING, attacker)
    cap.expect(GRATUITOUS, attacker)


@scenario("ARPSPOOF-POS-04", POS, SPOOFING, nano=True)
def request_just_expired(cap: Capture) -> None:
    a, b, other = cap.host(), cap.host(), cap.host()
    attacker = cap.mac()
    request(cap, 0, a, b.ip)
    reply(cap, 200 * MS, b.mac, b.ip, a)
    reply(cap, 2 * SECOND + 1, attacker, b.ip, a)
    reply(cap, 2500 * MS, attacker, a.ip, other)
    reply(cap, 2600 * MS, attacker, a.ip, other)
    cap.expect(SPOOFING, attacker)


@scenario("ARPSPOOF-POS-05", POS, SPOOFING)
def second_claim_by_request(cap: Capture) -> None:
    a, b, other = cap.host(), cap.host(), cap.host()
    attacker = cap.mac()
    reply(cap, 0, a.mac, a.ip, other)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    request(cap, 1000 * MS, Host(b.ip, attacker), other.ip)
    for i in range(3):
        reply(cap, (1200 + 200 * i) * MS, attacker, a.ip, other)
    cap.expect(SPOOFING, attacker)


@scenario("ARPSPOOF-NEG-01", NEG, SPOOFING)
def one_contested_address(cap: Capture) -> None:
    a, other = cap.host(), cap.host()
    mac, spare = cap.mac(), cap.ip4()
    reply(cap, 0, a.mac, a.ip, other)
    for i in range(10):
        reply(cap, (1000 + 200 * i) * MS, mac, a.ip, other)
    for i in range(2):
        reply(cap, (3200 + 200 * i) * MS, mac, spare, other)


@scenario("ARPSPOOF-NEG-02", NEG, SPOOFING)
def two_unsolicited(cap: Capture) -> None:
    a, b, c, other = (cap.host() for _ in range(4))
    mac = cap.mac()
    reply(cap, 0, a.mac, a.ip, other)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    reply(cap, 1000 * MS, mac, a.ip, other)
    reply(cap, 1200 * MS, mac, b.ip, other)
    for i in range(4):
        target = (a, b)[i % 2]
        request(cap, (4000 + 3000 * i) * MS, c, target.ip)
        reply(cap, (4500 + 3000 * i) * MS, mac, target.ip, c)


@scenario("ARPSPOOF-NEG-03", NEG, SPOOFING)
def proxy_arp_router(cap: Capture) -> None:
    router, other = cap.mac(), cap.host()
    addresses = [cap.ip4() for _ in range(5)]
    for i in range(10):
        reply(cap, i * 300 * MS, router, addresses[i % 5], other)


@scenario("ARPSPOOF-NEG-04", NEG, SPOOFING, nano=True)
def solicited_at_the_boundary(cap: Capture) -> None:
    a, b, d, other = (cap.host() for _ in range(4))
    prober, mac = Host(ANY, cap.mac()), cap.mac()
    request(cap, 0, a, b.ip)
    cap.add(2 * SECOND, arp(Host(b.ip, mac), a.ip, reply=True, target_mac=a.mac))
    request(cap, 3 * SECOND, prober, d.ip)
    reply(cap, 3500 * MS, mac, d.ip, prober)
    reply(cap, 3600 * MS, mac, d.ip, prober)
    reply(cap, 4000 * MS, b.mac, b.ip, other)
    reply(cap, 4100 * MS, d.mac, d.ip, other)


@scenario("ARPSPOOF-NEG-05", NEG, SPOOFING)
def claims_on_other_vlans(cap: Capture) -> None:
    a, b, other, elsewhere = (cap.host() for _ in range(4))
    here, there = ((0x8100, cap.vid()),), ((0x8100, cap.vid()),)
    mac = cap.mac()
    reply(cap, 0, a.mac, a.ip, other, there)
    reply(cap, 100 * MS, b.mac, b.ip, other, there)
    for i in range(4):
        reply(cap, (1000 + 200 * i) * MS, mac, (a, b)[i % 2].ip, elsewhere, here)


@scenario("ARPSPOOF-NEG-06", NEG, SPOOFING, nano=True)
def three_answers_at_the_boundary(cap: Capture) -> None:
    a, b, other, *askers = (cap.host() for _ in range(6))
    mac = cap.mac()
    reply(cap, 0, a.mac, a.ip, other)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    asked = list(zip(askers, (a, a, b), strict=True))
    for i, (asker, target) in enumerate(asked):
        request(cap, (1000 + 100 * i) * MS, asker, target.ip)
    for i, (asker, target) in enumerate(asked):
        reply(cap, (3000 + 100 * i) * MS, mac, target.ip, asker)


@scenario("ARPSPOOF-NEG-07", NEG, SPOOFING)
def either_half_of_the_request_matches(cap: Capture) -> None:
    a, b, other, asker = (cap.host() for _ in range(4))
    mac, same_ip, same_mac = cap.mac(), Host(asker.ip, cap.mac()), Host(cap.ip4(), asker.mac)
    reply(cap, 0, a.mac, a.ip, other)
    reply(cap, 100 * MS, b.mac, b.ip, other)
    for start, target, to in ((1000, a, same_ip), (2000, b, same_mac)):
        for i in range(2):
            t = (start + 500 * i) * MS
            request(cap, t, asker, target.ip)
            reply(cap, t + 100 * MS, mac, target.ip, to)
