import random
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Dot1AD, Dot1Q, Ether
from scapy.utils import RawPcapReader

from packetlab_testgen.audit import violations
from packetlab_testgen.capture import MS, Capture, Host, Tcp, arp, ethernet, udp
from packetlab_testgen.registry import Kind, Scenario, generate
from packetlab_testgen.score import Scoreboard


def capture(seed: str = "t") -> Capture:
    return Capture(random.Random(seed))


def test_tcp_tracks_sequence_and_ack_numbers_across_wraparound() -> None:
    cap = capture()
    tcp = Tcp.between(cap, cap.host(), cap.host(), client_isn=2**32 - 2, server_isn=100)
    tcp.open(0)
    first = Ether(tcp.send(50 * MS, tcp.client, "PA", tcp.payload(10)))
    reply = Ether(tcp.send(60 * MS, tcp.server, "A"))
    assert first[TCP].seq == 2**32 - 1
    assert first[TCP].ack == 101
    assert reply[TCP].ack == 9


def test_explicit_seq_is_a_retransmission_with_a_new_ip_id() -> None:
    cap = capture()
    tcp = Tcp.between(cap, cap.host(), cap.host())
    start = tcp.client.next_seq
    first = Ether(tcp.send(0, tcp.client, "PA", b"x" * 5))
    again = Ether(tcp.send(300 * MS, tcp.client, "PA", b"x" * 5, seq=start))
    assert (first[TCP].seq, again[TCP].seq) == (start, start)
    assert first[IP].id != again[IP].id
    assert tcp.client.next_seq == start + 5


def test_vlan_tags_keep_their_order_and_tpid() -> None:
    raw = bytes(ethernet("00:00:5e:00:53:01", "00:00:5e:00:53:02", ((0x88A8, 100), (0x8100, 20))))
    assert raw[12:20] == bytes.fromhex("88a8 0064 8100 0014".replace(" ", ""))
    frame = Ether(raw)
    assert (frame[Dot1AD].vlan, frame[Dot1Q].vlan) == (100, 20)


def test_written_file_keeps_order_time_and_original_length(tmp_path: Path) -> None:
    cap = capture()
    host = cap.host()
    cap.add(5, arp(host, cap.ip4()))
    cap.add(2, arp(host, cap.ip4()), snaplen=20)
    path = tmp_path / "out.pcap"
    cap.write_pcap(path, nano=True)
    records = list(RawPcapReader(str(path)))
    assert [len(data) for data, _ in records] == [42, 20]
    assert [meta.wirelen for _, meta in records] == [42, 42]
    assert records[0][1].usec - records[1][1].usec == 3


def test_same_seed_gives_identical_bytes_and_other_seed_differs() -> None:
    def build(cap: Capture) -> None:
        Tcp.between(cap, cap.host(), cap.host()).open(0)

    item = Scenario("x", Kind.BENIGN, (), build)
    assert generate(item, "dev-1").frames == generate(item, "dev-1").frames
    assert generate(item, "dev-1").frames != generate(item, "dev-2").frames


@pytest.mark.parametrize(
    ("kind", "labels"),
    [(Kind.POSITIVE, []), (Kind.NEGATIVE, ["a"]), (Kind.BENIGN, ["b"]), (Kind.MIXED, ["b"])],
)
def test_labels_must_agree_with_kind(kind: Kind, labels: list[str]) -> None:
    def build(cap: Capture) -> None:
        for label in labels:
            cap.expect(label, "k")

    with pytest.raises(ValueError, match="x:"):
        generate(Scenario("x", kind, ("a",), build), "1")


def test_scoreboard_counts_exact_pairs() -> None:
    board = Scoreboard()
    board.add([("a", "1"), ("a", "2"), ("b", "1")], [("a", "1"), ("a", "3")])
    a, b = board.of("a"), board.of("b")
    assert (a.tp, a.fp, a.fn, a.precision, a.recall) == (1, 1, 1, 0.5, 0.5)
    assert (b.precision, b.recall) == (None, 0.0)
    assert board.micro().recall == pytest.approx(1 / 3)
    with pytest.raises(ValueError, match="more than once"):
        board.add([], [("a", "1"), ("a", "1")])


def test_audit_flags_anything_outside_documentation_ranges() -> None:
    cap = capture()
    good = cap.host()
    query = DNS(rd=1, qd=DNSQR(qname="www.example.test"))
    cap.add(0, udp(cap, good, cap.host(), 50000, 53, query))
    assert violations(f.data for f in cap.frames) == []

    outside_ip = ".".join(["10", "0", "0", "1"])
    bad = Host(outside_ip, "02:00:00:00:00:01")
    assert violations([bytes.fromhex("020000000001") + bytes(4)]) == [
        "frame 0: MAC 02:00:00:00:00:01"
    ]
    bad_query = DNS(rd=1, qd=DNSQR(qname="host.invalid"))
    cap.add(1, udp(cap, bad, good, 50000, 53, bad_query))
    problems = " ".join(violations(f.data for f in cap.frames))
    assert "MAC 02:00" in problems
    assert f"IP {outside_ip}" in problems
    assert "name host.invalid" in problems
