"""DNS failure scenarios (TEST_PLAN 3.11)."""

import struct
from dataclasses import dataclass
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR

from packetlab_testgen.capture import (
    LAN_A,
    MS,
    SECOND,
    WAN,
    Capture,
    Host,
    Tag,
    Tcp,
    fragments,
    udp,
)
from packetlab_testgen.registry import Kind, scenario

FAILURE = "dns_failure"
POS, NEG = Kind.POSITIVE, Kind.NEGATIVE
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = range(6)


def query(txid: int, name: str, qtype: str = "A") -> Any:
    return DNS(id=txid, rd=1, qd=[DNSQR(qname=name, qtype=qtype)])


def answer(txid: int, name: str | None, rcode: int, qtype: str = "A", *, data: bool = False) -> Any:
    """A response. Without a name it has no question section."""
    question = [] if name is None else [DNSQR(qname=name, qtype=qtype)]
    records = [DNSRR(rrname=name, type="A", ttl=60, rdata="192.0.2.200")] if data else []
    return DNS(id=txid, qr=1, rd=1, ra=1, rcode=rcode, qd=question, an=records)


@dataclass(slots=True)
class Resolver:
    """A client and server pair on UDP/53."""

    cap: Capture
    client: Host
    server: Host
    tags: tuple[Tag, ...] = ()

    def ask(self, t: int, name: str, qtype: str = "A") -> tuple[int, int]:
        port, txid = self.cap.port(), self.cap.rng.randint(1, 0xFFFF)
        self.repeat(t, name, port, txid, qtype)
        return port, txid

    def repeat(self, t: int, name: str, port: int, txid: int, qtype: str = "A") -> None:
        message = query(txid, name, qtype)
        self.cap.add(t, udp(self.cap, self.client, self.server, port, 53, message, self.tags))

    def respond(self, t: int, port: int, message: Any, snaplen: int | None = None) -> None:
        packet = udp(self.cap, self.server, self.client, 53, port, message, self.tags)
        self.cap.add(t, packet, snaplen)

    def lookup(self, t: int, name: str, rcode: int = NOERROR, qtype: str = "A") -> None:
        """A query and its answer after a short round trip."""
        port, txid = self.ask(t, name, qtype)
        delay = self.cap.rng.randint(5, 50) * MS
        good = rcode == NOERROR and qtype == "A"
        self.respond(t + delay, port, answer(txid, name, rcode, qtype, data=good))


def resolver(cap: Capture) -> Resolver:
    return Resolver(cap, cap.host(LAN_A), cap.host(WAN))


def framed(messages: list[Any]) -> bytes:
    """DNS over TCP: each message behind a two-byte length."""
    return b"".join(struct.pack("!H", len(bytes(m))) + bytes(m) for m in messages)


@scenario("DNS-POS-01", POS, FAILURE)
def error_codes(cap: Capture) -> None:
    dns = resolver(cap)
    dns.lookup(0, "API.Example.TEST.", NXDOMAIN)
    for i in range(5):
        dns.lookup((200 + 200 * i) * MS, "Bad.Example.Test.", NXDOMAIN)
    port, txid = dns.ask(1400 * MS, "Fail.Example.Test", "AAAA")
    dns.respond(1430 * MS, port, answer(txid, None, SERVFAIL))
    dns.lookup(1600 * MS, "Deny.Example.Test", REFUSED, "TXT")
    client = dns.client.ip
    cap.expect(FAILURE, f"{client}|api.example.test|NXDOMAIN")
    cap.expect(FAILURE, f"{client}|bad.example.test|NXDOMAIN")
    cap.expect(FAILURE, f"{client}|fail.example.test|SERVFAIL")
    cap.expect(FAILURE, f"{client}|deny.example.test|REFUSED")


@scenario("DNS-POS-02", POS, FAILURE, nano=True)
def timeouts_do_not_chain(cap: Capture) -> None:
    dns = Resolver(cap, cap.host6(1), cap.host6(3), ((0x8100, cap.vid()),))
    for t in (0, 9 * SECOND, 18 * SECOND):
        dns.ask(t, "slow.example.test", "AAAA")
    for t in (0, 10 * SECOND + 1, 20 * SECOND + 2):
        dns.ask(t, "dead.example.test")
    port, txid = dns.ask(24 * SECOND, "ok.example.test")
    dns.respond(25 * SECOND + 2, port, answer(txid, "ok.example.test", NOERROR, data=True))
    cap.sort()
    cap.expect(FAILURE, f"{dns.client.ip}|slow.example.test|TIMEOUT")
    cap.expect(FAILURE, f"{dns.client.ip}|dead.example.test|TIMEOUT")


@scenario("DNS-POS-03", POS, FAILURE, nano=True)
def pipelined_tcp_and_late_retry(cap: Capture) -> None:
    dns = resolver(cap)
    names = [*(f"q{i}.example.net" for i in range(15)), "tcpfail.example.test"]
    dns.ask(0, "late.example.test")
    tcp = Tcp.between(cap, dns.client, dns.server, 53)
    tcp.open(100 * MS)
    tcp.send(200 * MS, tcp.client, "PA", framed([query(i + 1, n) for i, n in enumerate(names)]))
    replies = [answer(i + 1, n, SERVFAIL if i == 15 else NOERROR) for i, n in enumerate(names)]
    tcp.send(230 * MS, tcp.server, "PA", framed(replies))
    port, txid = dns.ask(10 * SECOND + 1, "late.example.test")
    dns.respond(11 * SECOND, port, answer(txid, "late.example.test", NOERROR, data=True))
    port, txid = dns.ask(10_500 * MS, "ok.example.test")
    dns.respond(16 * SECOND, port, answer(txid, "ok.example.test", NOERROR, data=True))
    cap.expect(FAILURE, f"{dns.client.ip}|tcpfail.example.test|SERVFAIL")
    cap.expect(FAILURE, f"{dns.client.ip}|late.example.test|TIMEOUT")


@scenario("DNS-POS-04", POS, FAILURE)
def record_types_are_separate(cap: Capture) -> None:
    dns = resolver(cap)
    dns.ask(0, "split.example.test", "A")
    dns.lookup(SECOND, "split.example.test", NOERROR, "AAAA")
    dns.lookup(5950 * MS, "ok.example.test")
    dns.lookup(6100 * MS, "ok.example.test")
    cap.expect(FAILURE, f"{dns.client.ip}|split.example.test|TIMEOUT")


@scenario("DNS-POS-05", POS, FAILURE)
def client_uses_port_53(cap: Capture) -> None:
    dns = resolver(cap)
    txid = cap.rng.randint(1, 0xFFFF)
    dns.repeat(0, "port53.example.test", 53, txid)
    dns.respond(20 * MS, 53, answer(txid, "port53.example.test", SERVFAIL))
    cap.expect(FAILURE, f"{dns.client.ip}|port53.example.test|SERVFAIL")


@scenario("DNS-POS-06", POS, FAILURE, nano=True)
def exactly_five_seconds_old(cap: Capture) -> None:
    dns = resolver(cap)
    dns.ask(SECOND, "exact5s.example.test")
    port, txid = dns.ask(5900 * MS, "ok.example.test")
    dns.respond(6 * SECOND, port, answer(txid, "ok.example.test", NOERROR, data=True))
    cap.expect(FAILURE, f"{dns.client.ip}|exact5s.example.test|TIMEOUT")


@scenario("DNS-NEG-01", NEG, FAILURE)
def other_outcomes(cap: Capture) -> None:
    dns = resolver(cap)
    dns.ask(0, "badfmt.example.test")
    dns.lookup(500 * MS, "ok.example.test")
    port, txid = dns.ask(1000 * MS, "empty.example.test")
    dns.respond(1020 * MS, port, answer(txid, "empty.example.test", NOERROR))
    dns.lookup(2000 * MS, "badfmt.example.test", FORMERR)
    dns.lookup(3000 * MS, "unimp.example.test", NOTIMP)
    dns.lookup(8000 * MS, "ok.example.test")


@scenario("DNS-NEG-02", NEG, FAILURE, nano=True)
def not_old_enough(cap: Capture) -> None:
    dns = resolver(cap)
    dns.ask(SECOND, "young.example.test")
    port, txid = dns.ask(4 * SECOND, "ok.example.test")
    dns.respond(6 * SECOND - 1, port, answer(txid, "ok.example.test", NOERROR, data=True))


@scenario("DNS-NEG-03", NEG, FAILURE, nano=True)
def answered_retries(cap: Capture) -> None:
    dns = resolver(cap)
    port, txid = dns.ask(0, "same.example.test")
    dns.repeat(2 * SECOND, "same.example.test", port, txid)
    dns.respond(15 * SECOND, port, answer(txid, "same.example.test", NOERROR, data=True))
    dns.ask(0, "retry.example.test")
    port, txid = dns.ask(10 * SECOND, "retry.example.test")
    dns.respond(25 * SECOND, port, answer(txid, "retry.example.test", NOERROR, data=True))
    dns.lookup(30 * SECOND, "ok.example.test")
    cap.sort()


@scenario("DNS-NEG-04", NEG, FAILURE)
def local_name_protocols(cap: Capture) -> None:
    v4, v6 = cap.host(LAN_A), cap.host6(1)
    groups = (
        (v4, Host("224.0.0.251", "01:00:5e:00:00:fb"), 5353),
        (v6, Host("ff02::fb", "33:33:00:00:00:fb"), 5353),
        (v4, Host("224.0.0.252", "01:00:5e:00:00:fc"), 5355),
        (v6, Host("ff02::1:3", "33:33:00:01:00:03"), 5355),
        (v4, cap.host(LAN_A), 137),
    )
    t = 0
    for src, dst, port in groups:
        for rcode in (NXDOMAIN, SERVFAIL):
            txid = cap.rng.randint(1, 0xFFFF)
            cap.add(t, udp(cap, src, dst, port, port, query(txid, "printer.local")))
            cap.add(
                t + 20 * MS, udp(cap, dst, src, port, port, answer(txid, "printer.local", rcode))
            )
            t += 100 * MS
        cap.add(t, udp(cap, src, dst, port, port, query(1, "absent.local")))
        t += 100 * MS
    cap.add(12 * SECOND, udp(cap, v4, cap.host(LAN_A), 40_000, 9000, b"x"))


@scenario("DNS-NEG-05", NEG, FAILURE)
def orphaned_and_ambiguous(cap: Capture) -> None:
    dns = resolver(cap)
    for i, rcode in enumerate((SERVFAIL, NXDOMAIN, REFUSED)):
        dns.respond(i * 100 * MS, cap.port(), answer(i + 1, "orphan.example.test", rcode))
    port, txid = cap.port(), cap.rng.randint(1, 0xFFFF)
    dns.repeat(5000 * MS, "a.example.test", port, txid)
    dns.repeat(5000 * MS, "b.example.test", port, txid)
    dns.respond(5100 * MS, port, answer(txid, None, SERVFAIL))
    dns.lookup(7900 * MS, "ok.example.test")


@scenario("DNS-NEG-06", NEG, FAILURE)
def not_decodable_as_dns(cap: Capture) -> None:
    dns = resolver(cap)
    v6 = Resolver(cap, cap.host6(1), cap.host6(3))
    failed = answer(9, "hidden.example.test", SERVFAIL)
    t = 0
    for port in (853, 443):
        tcp = Tcp.between(cap, dns.client, dns.server, port)
        for _ in range(5):
            tcp.send(t, tcp.server, "PA", framed([failed]))
            t += 50 * MS
    for _ in range(5):
        port, txid = dns.ask(t, "cut.example.test")
        dns.respond(t + 20 * MS, port, answer(txid, "cut.example.test", SERVFAIL), snaplen=60)
        t += 50 * MS
    padded = bytes(failed) + b"x" * 200
    for i in range(5):
        link = (dns, v6)[i % 2]
        packet = udp(cap, link.server, link.client, 53, cap.port(), padded)
        for n, part in enumerate(fragments(cap, bytes(packet))):
            cap.add(t + n * MS, part)
        t += 50 * MS
    tcp = Tcp.between(cap, dns.client, dns.server, 53)
    names = [f"m{i}.example.net" for i in range(17)]
    tcp.send(t, tcp.client, "PA", framed([query(i + 1, n) for i, n in enumerate(names)]))
    replies = [answer(i + 1, n, SERVFAIL if i == 16 else NOERROR) for i, n in enumerate(names)]
    tcp.send(t + 30 * MS, tcp.server, "PA", framed(replies))


@scenario("DNS-NEG-07", NEG, FAILURE)
def wrong_direction(cap: Capture) -> None:
    a, b = cap.host(LAN_A), cap.host(WAN)
    stray = answer(cap.rng.randint(1, 0xFFFF), "wrongdir.example.test", NOERROR, data=True)
    cap.add(0, udp(cap, a, b, cap.port(), 53, stray))
    asked = query(cap.rng.randint(1, 0xFFFF), "replyport.example.test")
    cap.add(500 * MS, udp(cap, b, a, 53, cap.port(), asked))
    cap.add(7 * SECOND, udp(cap, a, b, cap.port(), 9999, b"benign"))
