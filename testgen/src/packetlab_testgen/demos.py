"""The demo captures that ship with the app: small stories with ordinary traffic around them.

    uv run python -m packetlab_testgen.demos demo/pcaps

They are for showing, not for measuring. The accuracy numbers use only the scenario
catalogue, which was written without knowledge of the detectors. A seeded generator makes
the same bytes every time, and a test compares them with the committed files.
"""

import json
import random
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from packetlab_testgen.capture import LAN_A, LAN_B, MS, SECOND, WAN, Capture, Host, Tcp, arp
from packetlab_testgen.scenarios.arp import announce, reply, request
from packetlab_testgen.scenarios.dns import NXDOMAIN, SERVFAIL, Resolver
from packetlab_testgen.scenarios.mixed import polling_round, resolved_neighbours
from packetlab_testgen.scenarios.snmp import STANDARD, send, v1_trap, v2_trap
from packetlab_testgen.scenarios.tcp import reset
from packetlab_testgen.scenarios.vlan import AD, Q, datagrams, pair

# Enough for every header. The frames keep their original length, as with `tcpdump -s 96`.
SNAPLEN = 96
MANIFEST = "demos.json"


@dataclass(frozen=True, slots=True)
class Demo:
    title: str
    description: str
    highlights: tuple[str, ...]
    seconds: int
    faults: tuple[Callable[[Capture, int], None], ...] = ()


def download(cap: Capture, start: int, chunks: int, *, ipv6: bool = False) -> int:
    """A request and an answer in bursts, each burst acknowledged. Returns the end."""
    ends = (cap.host6(1), cap.host6(3)) if ipv6 else (cap.host(LAN_A), cap.host(WAN))
    tcp = Tcp.between(cap, *ends, snaplen=SNAPLEN)
    t = tcp.open(start) + 5 * MS
    tcp.send(t, tcp.client, "PA", tcp.payload(cap.rng.randint(300, 700)))
    for _ in range(chunks):
        t += cap.rng.randint(20, 400) * MS
        for i in range(cap.rng.randint(2, 8)):
            tcp.send(t + i * MS, tcp.server, "PA", tcp.payload(1400))
        t += 20 * MS
        tcp.send(t, tcp.client, "A")
    return tcp.close(t + 50 * MS)


def ordinary(cap: Capture, seconds: int) -> None:
    """Web traffic, name lookups, ARP and SNMP polling, none of it wrong."""
    for i in range(seconds // 2):
        chunks = cap.rng.randint(4, 24)
        start = cap.rng.randint(0, (seconds - 10) * 1000) * MS
        download(cap, start, chunks, ipv6=i % 4 == 3)
    names = Resolver(cap, cap.host(LAN_A), cap.host(WAN))
    for i in range(seconds // 2):
        names.lookup(i * 2 * SECOND + cap.jitter(300 * MS) + SECOND, f"host{i}.example.com")
    resolved_neighbours(cap, 500 * MS, seconds // 6)
    for t in range(5, seconds, 15):
        polling_round(cap, t * SECOND)


def lossy_download(cap: Capture, start: int) -> None:
    tcp = Tcp.between(cap, cap.host(LAN_A), cap.host(LAN_B), snaplen=SNAPLEN)
    t = tcp.open(start) + 5 * MS
    tcp.send(t, tcp.client, "PA", tcp.payload(420))
    for _ in range(70):
        t += cap.rng.randint(60, 180) * MS
        first = tcp.server.next_seq
        for k in range(5):
            tcp.send(t + k * MS, tcp.server, "PA", tcp.payload(1400))
        if cap.rng.random() < 0.35:
            lost = first + 1400 * cap.rng.randrange(5)
            tcp.send(t + 230 * MS, tcp.server, "PA", tcp.payload(1400), seq=lost)
            t += 230 * MS
        tcp.send(t + 20 * MS, tcp.client, "A")
        t += 20 * MS


def busy_receiver(cap: Capture, start: int) -> None:
    """A backup server that stops reading three times, for up to four seconds."""
    tcp = Tcp.between(cap, cap.host(LAN_A), cap.host(LAN_B), 445, snaplen=SNAPLEN)
    t = tcp.open(start) + 5 * MS
    for pause in (1200, 4100, 2600):
        for i in range(25):
            t += cap.rng.randint(20, 70) * MS
            tcp.send(t, tcp.client, "PA", tcp.payload(1400))
            if i % 3 == 2:
                tcp.send(t + 2 * MS, tcp.server, "A")
        tcp.send(t + 5 * MS, tcp.server, "A", window=0)
        t += pause * MS
        tcp.send(t, tcp.server, "A")


def poisoned_arp(cap: Capture, start: int) -> None:
    """One device claims the gateway and a client, over and over."""
    gateway, victim, other = cap.host(), cap.host(), cap.host()
    attacker = cap.mac()
    for owner in (gateway, victim):
        request(cap, start, other, owner.ip)
        reply(cap, start + 3 * MS, owner.mac, owner.ip, other)
    for i in range(12):
        t = start + 4 * SECOND + i * 1500 * MS
        announce(cap, t, attacker, gateway.ip, as_reply=True)
        reply(cap, t + 200 * MS, attacker, victim.ip, gateway)
        if i % 4 == 3:  # the real gateway answers in between, so the address changes hands
            request(cap, t + 500 * MS, other, gateway.ip)
            reply(cap, t + 503 * MS, gateway.mac, gateway.ip, other)


def wrong_vlans(cap: Capture, start: int) -> None:
    office, voice = cap.vid(10, 99), cap.vid(100, 199)
    printer, server = pair(cap)
    for i in range(8):  # the port was moved to another VLAN and back
        tags = ((Q, office),) if i % 2 else ((Q, voice),)
        cap.add(start + i * 2 * SECOND, arp(printer, server.ip, tags=tags))
        datagrams(cap, start + i * 2 * SECOND + 100 * MS, 6, printer, server, tags)
    datagrams(cap, start + 5 * SECOND, 4, *pair(cap), ((Q, 1), (Q, office)))
    datagrams(cap, start + 9 * SECOND, 3, *pair(cap), ((Q, 4095),))
    provider = ((AD, cap.vid(200, 299)), (Q, cap.vid(300, 399)))
    datagrams(cap, start, 40, *pair(cap), provider)  # correct QinQ, must stay unreported


def failed_switch(cap: Capture, start: int) -> None:
    """A link goes down, services behind it refuse connections and names stop resolving."""
    switch, manager = cap.host(LAN_A), cap.host(WAN)
    send(cap, start, switch, manager, v1_trap(2, agent=switch.ip))
    send(cap, start + 26 * SECOND, switch, manager, v1_trap(3, agent=switch.ip))
    send(cap, start + 9 * SECOND, cap.host(LAN_B), manager, v2_trap(f"{STANDARD}.5"))
    balancer, clients = cap.host(LAN_B), [cap.host(LAN_A) for _ in range(6)]
    for i in range(140):
        t = start + 2 * SECOND + i * 90 * MS + cap.jitter(30 * MS)
        reset(cap, t, balancer, clients[i % 6], cap.rng.randint(49152, 65535))
    failing(cap, start + SECOND, cap.host(LAN_A), cap.host(LAN_B))


def failing(cap: Capture, start: int, client: Host, server: Host) -> None:
    names = Resolver(cap, client, server)
    for i in range(6):
        names.lookup(start + i * 3 * SECOND, "files.example.test", SERVFAIL)
    names.lookup(start + 7 * SECOND, "prnter.example.test", NXDOMAIN)
    for i in range(3):
        port, txid = names.ask(start + (4 + 6 * i) * SECOND, "login.example.test")
        names.repeat(start + (5 + 6 * i) * SECOND, "login.example.test", port, txid)


DEMOS = {
    "bad-day": Demo(
        "Everything at once",
        "All of the faults from the other demos in one busy capture, with all 11 finding types.",
        ("All 11 finding types",),
        120,
        (
            lambda c, t: lossy_download(c, t + 6 * SECOND),
            lambda c, t: busy_receiver(c, t + 18 * SECOND),
            lambda c, t: poisoned_arp(c, t + 40 * SECOND),
            lambda c, t: wrong_vlans(c, t + 30 * SECOND),
            lambda c, t: failed_switch(c, t + 72 * SECOND),
        ),
    ),
    "slow-file-transfer": Demo(
        "Slow file transfer",
        "Users say that copying files takes forever. One download loses packets, and one "
        "backup server keeps telling its sender to wait.",
        ("TCP retransmissions", "TCP zero window"),
        60,
        (lambda c, t: lossy_download(c, t + 4 * SECOND), busy_receiver),
    ),
    "arp-spoofing": Demo(
        "Someone in the middle",
        "A device on the office network claims to be both the gateway and a client.",
        ("ARP spoofing", "Duplicate IP address", "Gratuitous ARP"),
        45,
        (lambda c, t: poisoned_arp(c, t + 8 * SECOND),),
    ),
    "vlan-mixup": Demo(
        "VLAN mix-up",
        "A printer shows up in two VLANs, and some frames carry tags they should not have. "
        "Correct provider tagging is mixed in and should not be reported.",
        ("VLAN mismatch", "Double tagging", "Reserved VLAN ID"),
        45,
        (lambda c, t: wrong_vlans(c, t + 10 * SECOND),),
    ),
    "switch-outage": Demo(
        "Switch outage",
        "A link fails. The switch sends SNMP traps, connections are refused and DNS lookups "
        "fail until the link is back.",
        ("SNMP traps", "TCP reset storm", "DNS failures"),
        60,
        (lambda c, t: failed_switch(c, t + 15 * SECOND),),
    ),
    "healthy-office": Demo(
        "Healthy office network",
        "Ordinary web, DNS, ARP and SNMP polling traffic. Nothing should be reported.",
        ("No findings",),
        60,
    ),
}


def build(name: str) -> Capture:
    demo = DEMOS[name]
    cap = Capture(random.Random(f"demo:{name}"))
    ordinary(cap, demo.seconds)
    for fault in demo.faults:
        fault(cap, 0)
    cap.sort()
    return cap


def write(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name in DEMOS:
        build(name).write_pcap(folder / f"{name}.pcap", nano=False)
    manifest = {
        name: {
            "title": demo.title,
            "description": demo.description,
            "expected_highlights": demo.highlights,
        }
        for name, demo in DEMOS.items()
    }
    text = json.dumps(manifest, indent=2) + "\n"
    (folder / MANIFEST).write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    write(Path(sys.argv[1]))
