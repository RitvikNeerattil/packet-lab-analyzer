from dataclasses import replace
from ipaddress import IPv4Address

import pytest
from hypothesis import given
from hypothesis import strategies as st

from packetlab_engine.detectors import default_detectors
from packetlab_engine.detectors.arp import ARP
from packetlab_engine.detectors.dns import DNS
from packetlab_engine.detectors.snmp import SNMP
from packetlab_engine.detectors.tcp import TCP
from packetlab_engine.detectors.vlan import VLAN
from packetlab_engine.model import (
    Arp,
    CaptureWindow,
    Detector,
    Dns,
    Finding,
    Limits,
    Packet,
    Severity,
    SnmpTrap,
    Tcp,
    VlanTag,
)

S = 10**9
A, B, C = "192.0.2.1", "198.51.100.1", "203.0.113.1"
M, N, THIRD = [f"00:00:5e:00:53:0{i}" for i in range(3)]
BASE = Packet(0, 0, 64, eth_src=M, src_ip=A, dst_ip=B, src_port=1234, dst_port=53)
PROBE = str(IPv4Address(0))


def run(d: Detector, packets: list[Packet], end: int | None = None) -> list[Finding]:
    for p in packets:
        d.on_packet(p)
    return d.finish(
        CaptureWindow(0, end if end is not None else packets[-1].ts_ns if packets else 0)
    )


def check(packets: list[Packet], kind: str, level: str | None, end: int | None = None) -> None:
    rows = [
        f.severity
        for d in default_detectors(Limits())
        for f in run(d, packets, end)
        if f.type == kind
    ]
    assert rows == ([level] if level else [])


def tcp(
    seq: int = 0,
    n: int = 0,
    flags: int = 16,
    w: int = 100,
    ts: int = 0,
    rev: bool = False,
    ack: int = 0,
) -> Packet:
    p = replace(BASE, tcp=Tcp(seq, ack, flags, w, 0, n), ts_ns=ts)
    return replace(p, src_ip=B, dst_ip=A, src_port=53, dst_port=1234) if rev else p


@pytest.mark.parametrize(
    ("n", "total", "level"),
    [
        (2, 3, None),
        (3, 301, None),
        (3, 300, "low"),
        (3, 101, "low"),
        (3, 100, "medium"),
        (3, 31, "medium"),
        (3, 30, "high"),
        (4, 200, "low"),
        (5, 200, "medium"),
        (19, 400, "medium"),
        (20, 400, "high"),
    ],
)
def test_rates(n: int, total: int, level: str | None) -> None:
    packets = [tcp(i * 10, 10) for i in range(total - n)] + [tcp(0, 10)] * n
    check(packets, "tcp_retransmission", level)


def test_wrap_gap_partial_and_samples() -> None:
    start = 2**32 - 5
    packets = [tcp(start, 5), tcp(5, 5), tcp(0, 5), tcp(8, 4)] + [
        tcp(i, 4) for i in (start, 0, 1, 2, 3, 4)
    ]
    (f,) = run(TCP(Limits()), packets)
    assert f.key == f"{A}:1234>{B}:53"
    assert f.evidence == {
        "retransmitted_segments": 6,
        "total_data_segments": 10,
        "retransmission_rate": 0.6,
        "retransmitted_bytes": 24,
        "first_retrans_ts": 0.0,
        "last_retrans_ts": 0.0,
        "sample_seqs": [start, 0, 1, 2, 3],
    }
    assert f.evidence_truncated


def test_tcp_exclusions_and_reuse() -> None:
    data = tcp(5, 10)
    for event in [
        tcp(14, 1),
        tcp(14),
        tcp(flags=1),
        tcp(flags=4),
        tcp(flags=2),
        replace(data, is_mirror_duplicate=True),
        replace(data, is_fragment=True),
    ]:
        assert not run(TCP(Limits()), [data] + [event] * 10)
    for rev in (True, False):
        assert not run(
            TCP(Limits()), [p for i in range(5) for p in (tcp(i, flags=2, rev=rev), data)]
        )
    assert not run(TCP(Limits()), [p for i in range(5) for p in (tcp(i, flags=18), data)])
    assert run(TCP(Limits()), [p for i in range(5) for p in (tcp(i, flags=18, rev=True), data)])
    syn = tcp(4, 10, 2)
    (f,) = run(TCP(Limits()), [syn] * 3 + [data])
    assert f.count == 3


@pytest.mark.parametrize("close", [tcp(rev=True), tcp(flags=4, rev=True)])
def test_probes(close: Packet) -> None:
    packets = [tcp(0, 10), tcp(w=0, ack=5, rev=True)] + [tcp(4, 1), tcp(5, 1)] * 5
    assert not run(TCP(Limits()), packets)
    (f,) = run(TCP(Limits()), [*packets, close, *[tcp(5, 1)] * 3])
    assert f.evidence["total_data_segments"] == 4


@pytest.mark.parametrize(
    ("n", "duration", "level"),
    [
        (1, 99_999_999, None),
        (1, 100_000_000, "low"),
        (1, 499_999_999, "low"),
        (1, 500_000_000, "medium"),
        (1, 2 * S - 1, "medium"),
        (1, 2 * S, "high"),
        (2, 0, "low"),
        (3, 0, "medium"),
        (9, 0, "medium"),
        (10, 0, "high"),
    ],
)
def test_zero(n: int, duration: int, level: str | None) -> None:
    packets = [tcp(w=0)] * n
    check(packets, "tcp_zero_window", level, duration)
    check([*packets, tcp(ts=duration)], "tcp_zero_window", level)


def test_zero_reset_and_end() -> None:
    assert not run(TCP(Limits()), [tcp(w=0, flags=2), tcp(w=0, flags=4)] * 10, S)
    assert not run(TCP(Limits()), [tcp(w=0), tcp(flags=2, rev=True)], S)
    (f,) = run(TCP(Limits()), [tcp(w=0), tcp(flags=4, ts=S, rev=True), tcp(w=0, ts=2 * S)], 4 * S)
    assert f.evidence == {
        "zero_window_count": 2,
        "episodes": 2,
        "total_duration_s": 3.0,
        "max_duration_s": 2.0,
        "unrecovered_at_end": True,
        "first_ts": 0.0,
        "last_ts": 2.0,
    }


def arp(
    mac: str = M, ip: str = A, target: str = A, op: int = 2, ts: int = 0, vid: int = 0, dst: str = N
) -> Packet:
    return Packet(
        0, ts, 64, eth_src=mac, arp=Arp(op, mac, ip, dst, target), vlan_tags=(VlanTag(0x8100, vid),)
    )


@pytest.mark.parametrize(("garp", "thresholds"), [(True, (5, 10, 20)), (False, (20, 40, 100))])
def test_bursts(garp: bool, thresholds: tuple[int, int, int]) -> None:
    p = arp() if garp else tcp(flags=4)
    kind = "arp_gratuitous" if garp else "tcp_rst_storm"
    previous = None
    for n, level in zip(thresholds, ("low", "medium", "high"), strict=True):
        packets = [p] * (n - 1)
        check(packets, kind, previous)
        check([*packets, replace(p, ts_ns=10 * S)], kind, level)
        check([*packets, replace(p, ts_ns=10 * S + 1)], kind, previous)
        previous = level
    check([replace(p, ts_ns=i * 3 * S) for i in range(40)], kind, None)
    d: Detector = ARP(Limits()) if garp else TCP(Limits())
    (f,) = run(d, [p] * thresholds[0] + [replace(p, ts_ns=11 * S)] * thresholds[0])
    assert f.evidence["peak_window_end_ts"] == 0


@pytest.mark.parametrize(
    ("n", "level"), [(49, "low"), (50, "medium"), (199, "medium"), (200, "high")]
)
def test_rst_total(n: int, level: str) -> None:
    check([tcp(flags=4, ts=i // 20 * 11 * S) for i in range(n)], "tcp_rst_storm", level)
    assert not run(TCP(Limits()), [replace(tcp(flags=4), is_mirror_duplicate=True)] * n)


@pytest.mark.parametrize(
    ("order", "level"),
    [
        ("00111", None),
        ("010", "medium"),
        ("010101", "medium"),
        ("0101010", "high"),
        ("0120", "high"),
    ],
)
def test_duplicate(order: str, level: str | None) -> None:
    check([arp((M, N, THIRD)[int(i)]) for i in order], "arp_duplicate_ip", level)


def test_isolation_and_probes() -> None:
    check([arp(M), arp(N, vid=10)] * 4, "arp_duplicate_ip", None)
    assert not run(ARP(Limits()), [arp(m, PROBE, A, 1) for m in (M, N, M)] * 4)


def contest(n: int = 2, replies: int = 3) -> list[Packet]:
    ips = [f"192.0.2.{i + 1}" for i in range(n)]
    return [arp(N, ip, C, 1) for ip in ips] + [arp(M, ips[i % n], C) for i in range(replies)]


@pytest.mark.parametrize(
    ("n", "r", "level"),
    [
        (1, 4, None),
        (2, 2, None),
        (2, 3, "medium"),
        (2, 9, "medium"),
        (2, 10, "high"),
        (4, 5, "medium"),
        (5, 5, "high"),
    ],
)
def test_spoof(n: int, r: int, level: str | None) -> None:
    check(contest(n, r), "arp_spoofing", level)
    check(contest(n, r)[n:], "arp_spoofing", None)


@pytest.mark.parametrize("probe", [True, False])
def test_request_match(probe: bool) -> None:
    packets = contest()
    requests = [arp(N if probe else THIRD, PROBE if probe else C, ip, 1) for ip in (A, "192.0.2.2")]
    for delay, level in [(2 * S, None), (2 * S + 1, "medium")]:
        check(
            [*requests, *packets[:2], *[replace(p, ts_ns=delay) for p in packets[2:]]],
            "arp_spoofing",
            level,
        )
    check(
        [
            *[replace(p, vlan_tags=()) for p in packets[:2]],
            *[replace(p, vlan_tags=(VlanTag(0x8100, 2),)) for p in requests],
            *packets[2:],
        ],
        "arp_spoofing",
        "medium",
    )


def vlan(*vids: int) -> Packet:
    return replace(BASE, vlan_tags=tuple(VlanTag(0x8100, v) for v in vids))


@pytest.mark.parametrize(("n", "level"), [(0, None), (1, "medium"), (9, "medium"), (10, "high")])
def test_tags(n: int, level: str | None) -> None:
    packets = [vlan(4095, 4095)] * n
    for kind in ("vlan_double_tag", "vlan_reserved_id"):
        check(packets, kind, level)
    assert all(f.count == n for f in run(VLAN(Limits()), packets))


def test_qinq_priority() -> None:
    qinq = replace(BASE, vlan_tags=(VlanTag(0x88A8, 10), VlanTag(0x8100, 20)))
    assert not run(VLAN(Limits()), [qinq])
    for vid in (0, 1, 4094):
        assert not run(VLAN(Limits()), [vlan(vid)])
    (f,) = run(VLAN(Limits()), [vlan(0, 20)])
    assert f.key == "0>20"
    (f,) = run(VLAN(Limits()), [replace(qinq, vlan_tags=(VlanTag(0x88A8, 4095),))])
    assert f.evidence["tpids"] == ["0x88a8"]


def test_router() -> None:
    forwarded = [vlan(10), vlan(20)]
    check(forwarded, "vlan_mismatch", "medium")
    check([*forwarded, vlan()], "vlan_mismatch", "high")
    check([vlan(), vlan(0)], "vlan_mismatch", None)
    router = [*forwarded, arp(M, B, A, vid=10), arp(M, C, A, vid=20)]
    check(router, "vlan_mismatch", None)
    check([*router, arp(M, A, B, vid=10), arp(M, A, B, vid=20)], "vlan_mismatch", "high")
    check([replace(p, src_ip=None) for p in forwarded], "vlan_mismatch", None)
    check([arp(), replace(arp(N, vid=20), eth_src=M)], "vlan_mismatch", None)


def trap(
    name: str = "linkUp", version: str = "v1", pdu: str = "Trap-PDU", default: bool = False
) -> Packet:
    return replace(BASE, is_udp=True, dst_port=162, snmp_trap=SnmpTrap(version, pdu, name, default))


@pytest.mark.parametrize(
    ("name", "level"),
    [
        ("coldStart", "low"),
        ("linkUp", "low"),
        ("linkDown", "high"),
        ("authenticationFailure", "high"),
        ("warmStart", "medium"),
        ("egpNeighborLoss", "medium"),
        ("unknown", "medium"),
        ("1.3.6.1.4.1.9999", "medium"),
    ],
)
def test_traps(name: str, level: str) -> None:
    (f,) = run(
        SNMP(Limits()),
        [trap(name), trap(name, "v2c", "InformRequest", True), trap(name, "v2c", "SNMPv2-Trap")],
    )
    assert f.key == f"{A}|{name}" and f.severity == level and f.count == 3
    assert f.evidence["uses_default_community"] is True
    assert f.evidence["snmp_versions"] == ["v1", "v2c"]
    assert f.evidence["pdu_types"] == ["Trap-PDU", "InformRequest", "SNMPv2-Trap"]


def test_non_traps() -> None:
    packets = [
        trap(pdu=pdu)
        for pdu in ("GetRequest", "GetNextRequest", "GetBulkRequest", "SetRequest", "Response")
    ]
    assert not run(
        SNMP(Limits()),
        [
            *packets,
            trap(version="v3"),
            replace(trap(), dst_port=161),
            replace(trap(), is_fragment=True),
            replace(trap(), snmp_trap=None),
        ],
    )


def dns(
    tx: int = 0,
    ts: int = 0,
    code: int | None = None,
    name: str | None = "a.test",
    qt: int = 1,
    port: int = 1234,
) -> Packet:
    msg = Dns(tx, code is not None, code or 0, int(name is not None), name, qt if name else None)
    p = replace(BASE, is_udp=True, dns=(msg,), ts_ns=ts, src_port=port)
    return p if code is None else replace(p, src_ip=B, dst_ip=A, src_port=53, dst_port=port)


@pytest.mark.parametrize(
    ("code", "n", "level"),
    [
        (0, 1, None),
        (1, 1, None),
        (2, 1, "high"),
        (5, 1, "high"),
        (3, 1, "low"),
        (3, 4, "low"),
        (3, 5, "medium"),
    ],
)
def test_errors(code: int, n: int, level: str | None) -> None:
    check([dns(), dns(), dns(code=code)] * n, "dns_failure", level, 6 * S)
    assert not run(DNS(Limits()), [dns(code=code)])


@pytest.mark.parametrize(
    ("times", "count"),
    [
        ([0], 1),
        ([0, 10 * S], 1),
        ([0, 10 * S + 1], 2),
        ([0, 9 * S, 18 * S], 2),
        ([0, 11 * S, 22 * S], 3),
    ],
)
def test_timeout(times: list[int], count: int) -> None:
    (f,) = run(DNS(Limits()), [dns(i, t) for i, t in enumerate(times)], times[-1] + 5 * S)
    assert f.count == count and f.evidence["raw_query_count"] == len(times)
    assert f.severity == ("high" if count >= 3 else "medium")
    assert not run(DNS(Limits()), [dns()], 5 * S - 1)


def test_dns_ties_late_and_suppressed_match() -> None:
    for t in (0, 10 * S):
        packets = [dns(), dns(1, t, port=4321), dns(1, 30 * S, 0, port=4321)]
        assert not run(DNS(Limits()), packets)
        (f,) = run(DNS(Limits()), [*packets, dns(0, 31 * S, 3)])
        assert f.key == f"{A}|a.test|NXDOMAIN"
    for packets in ([dns(), dns(1), dns(code=0)], [dns(), dns(1, 10 * S + 1), dns(1, 30 * S, 0)]):
        (f,) = run(DNS(Limits()), packets, 30 * S)
        assert f.key.endswith("|TIMEOUT")
    assert not run(DNS(Limits()), [dns(), dns(ts=6 * S), dns(ts=30 * S, code=0)])


def test_dns_no_question_and_tcp() -> None:
    answer = dns(code=3, name=None)
    assert not run(DNS(Limits()), [dns(), dns(qt=28), answer])
    (f,) = run(DNS(Limits()), [dns(), dns(qt=28), answer, dns(code=0), answer])
    assert f.evidence["qtypes"] == ["AAAA"]
    q = replace(tcp(), dns=(dns().dns[0], dns(qt=28).dns[0]))
    r = replace(tcp(rev=True), dns=(dns(code=3).dns[0], dns(code=3, qt=28).dns[0]))
    (f,) = run(DNS(Limits()), [q, r], 6 * S)
    assert f.count == 2 and f.evidence["qtypes"] == ["A", "AAAA"]
    assert not run(
        DNS(Limits()),
        [replace(dns(), is_fragment=True), *[dns(port=p) for p in (5353, 5355, 137)]],
        10 * S,
    )


def test_overflow_safety() -> None:
    d = DNS(Limits(max_tracked_keys=1))
    (f,) = run(d, [dns(), dns(code=3), dns(), dns(1), dns(code=3)], 10 * S)
    assert f.count == 1 and d.warnings == {"DETECTOR_INCOMPLETE:dns_failure"}
    a = ARP(Limits(max_arp_requests=1))
    assert not run(a, contest())
    assert a.warnings == {"DETECTOR_INCOMPLETE:arp_spoofing"}
    v = VLAN(Limits(max_set_members=2))
    assert not run(v, [vlan(), vlan(10), vlan(20)])
    assert v.warnings == {"DETECTOR_INCOMPLETE:vlan_mismatch"}
    t = TCP(Limits(max_tcp_connections=1, max_seq_intervals_total=1))
    (f,) = run(t, [tcp(0, 5), tcp(10, 5), replace(tcp(), src_port=1111)] + [tcp(0, 5)] * 3)
    assert f.count == 3 and t.intervals == 1
    assert t.warnings == {
        "DETECTOR_INCOMPLETE:tcp_retransmission",
        "DETECTOR_INCOMPLETE:tcp_zero_window",
    }


def test_limits_keep_existing() -> None:
    d = SNMP(Limits(max_tracked_keys=1))
    (f,) = run(d, [trap(), trap("unknown"), trap()])
    assert f.count == 2 and d.warnings == {"DETECTOR_INCOMPLETE:snmp_trap"}
    d = SNMP(Limits(max_findings_per_detector=1))
    assert len(run(d, [trap(), trap("unknown")])) == 1 and d.warnings
    for cap in (1, 2, 3, 7):
        d = SNMP(Limits(max_findings_per_detector=cap))
        names = ["coldStart", "linkUp", "linkDown", "a", "b", "authenticationFailure"]
        found = run(d, [trap(name) for name in names])
        everything = sorted(
            run(SNMP(Limits()), [trap(name) for name in names]),
            key=lambda f: (list(Severity).index(f.severity), f.key),
        )
        assert {f.key for f in found} == {f.key for f in everything[:cap]}
        assert bool(d.warnings) == (cap < len(names))
    a = ARP(Limits(max_window_events=4))
    assert not run(a, [arp()] * 5)
    assert a.warnings == {"DETECTOR_INCOMPLETE:arp_gratuitous"}
    t = TCP(Limits(max_seq_intervals_per_flow=2))
    assert not run(t, [tcp(i, 2) for i in (0, 4, 8, 0, 0, 0)])
    assert t.intervals == 2


@given(
    st.lists(
        st.tuples(st.integers(0, 7), st.integers(0, 255), st.integers(0, 2**32 - 1)), max_size=80
    ),
    st.integers(0, 5),
)
def test_bounds(events: list[tuple[int, int, int]], cap: int) -> None:
    limits = Limits(
        max_tcp_connections=cap,
        max_seq_intervals_total=cap,
        max_seq_intervals_per_flow=cap,
        max_tracked_keys=cap,
        max_arp_requests=cap,
        max_window_events=cap,
        max_set_members=cap,
        max_findings_per_detector=cap,
    )
    t, a, v, d, s = TCP(limits), ARP(limits), VLAN(limits), DNS(limits), SNMP(limits)
    detectors = (t, a, v, d, s)
    for i, (kind, x, y) in enumerate(events):
        p = [
            tcp(y, x, x, x % 2),
            arp((M, N, THIRD)[x % 3], op=1 + x % 2),
            vlan(x, x),
            dns(x),
            dns(x, code=x % 6),
            trap(f"1.3.6.1.{x}"),
            replace(tcp(y, x, 4), src_port=x),
            Packet(i, i, x),
        ][kind]
        for detector in detectors:
            detector.on_packet(replace(p, ts_ns=i * S))
            assert all(n <= cap for n in detector.members.values())
        assert (
            max(
                len(t.connections),
                t.intervals,
                len(t.storms),
                len(t.windows.events),
                len(a.requests),
                len(a.domains),
                len(a.senders),
                len(a.announcements),
                len(a.windows.events),
                len(v.hosts),
                len(v.doubles),
                len(d.pending),
                len(d.tails),
                len(d.exchanges),
                len(d.failures),
                len(s.traps),
            )
            <= cap
        )
        assert t.intervals == sum(
            len(side.ranges) for pair in t.connections.values() for side in pair
        )
    for detector in detectors:
        rows = detector.finish(CaptureWindow(0, 100 * S))
        assert len({(f.type, f.key) for f in rows}) == len(rows)
        assert all(sum(r.type == f.type for r in rows) <= cap for f in rows)


def test_interleaved_claim_order() -> None:
    packets = [arp(M), arp(THIRD, vid=20), arp(N), arp(N, vid=20), arp(M), arp(THIRD, vid=20)]
    (f,) = [f for f in run(ARP(Limits()), packets) if f.type == "arp_duplicate_ip"]
    assert f.evidence["macs"] == [M, THIRD, N]
    assert f.evidence["claim_counts_by_mac"] == {M: 2, THIRD: 2, N: 2}
    assert f.evidence["alternation_count"] == 2


def test_truncated_samples() -> None:
    macs = [f"00:00:5e:00:53:{n:02x}" for n in range(11)]
    (f,) = run(VLAN(Limits()), [replace(vlan(4095), eth_src=m) for m in macs])
    assert f.evidence_truncated and f.evidence["src_macs"] == macs[:10]
    (f,) = run(
        TCP(Limits()),
        [
            replace(tcp(flags=4), dst_port=i, dst_ip="2001:db8::1", src_ip="2001:db8::2")
            for i in range(20)
        ],
    )
    assert f.evidence_truncated and f.evidence["sample_dsts"] == [
        f"[2001:db8::1]:{i}" for i in range(5)
    ]
    assert f.evidence["distinct_dst_ports"] == 20


def test_exact_half_space_and_merge_before_drop() -> None:
    t = TCP(Limits(max_seq_intervals_per_flow=2))
    t.on_packet(tcp(0))
    t.on_packet(tcp(2**31, 2))
    side = next(iter(t.connections.values()))[0]
    assert side.ranges == [(-(2**31), -(2**31) + 2)]
    t = TCP(Limits(max_seq_intervals_per_flow=2, max_seq_intervals_total=2))
    (f,) = run(t, [tcp(0, 2), tcp(4, 2), tcp(2, 2)] + [tcp(0, 6)] * 3)
    assert f.count == 3 and t.intervals == 1 and not t.warnings


def test_arp_unsolicited_overrides_request() -> None:
    ips = [A, "192.0.2.2", A]
    for gratuitous in (True, False):
        packets = [arp(N, C, ip, 1) for ip in ips] + contest()[:2]
        packets.extend(
            arp(M, ip, ip if gratuitous else C, dst=N if gratuitous else "00:00:00:00:00:00")
            for ip in ips
        )
        check(packets, "arp_spoofing", "medium")


def test_window_capacity_reused() -> None:
    d = ARP(Limits(max_window_events=5))
    rows = run(d, [arp()] * 5 + [arp(N, ts=10 * S + 1)] * 5)
    assert [f.key for f in rows] == [M, N]
    assert not d.warnings


@given(
    st.lists(
        st.tuples(st.integers(0, 12), st.booleans(), st.integers(0, 6)), min_size=1, max_size=50
    )
)
def test_dns_against_direct_suppression(events: list[tuple[int, bool, int]]) -> None:
    pending: dict[int, tuple[int, int]] = {}
    suppressed: set[int] = set()
    packets = []
    ts = 0
    for i, (tx, answer, delay) in enumerate(events):
        ts += delay * S
        packets.append(dns(tx, ts, 0 if answer else None))
        if not answer:
            pending.setdefault(tx, (i, ts))
        elif tx in pending:
            index, sent = pending.pop(tx)
            suppressed.update(j for j, t in pending.values() if j < index and sent - t <= 10 * S)
    start = -11 * S
    count = 0
    for index, sent in pending.values():
        if index not in suppressed and sent - start > 10 * S:
            count += 1
            start = sent
    assert sum(f.count for f in run(DNS(Limits()), packets, ts + 5 * S)) == count


@pytest.mark.parametrize("address", ["224.0.0.251", "224.0.0.252", "ff02::fb", "ff02::1:3"])
def test_multicast_exclusions(address: str) -> None:
    client = "2001:db8::1" if ":" in address else A
    assert not run(DNS(Limits()), [replace(dns(), src_ip=client, dst_ip=address)], 10 * S)


def test_mirrors_do_not_close_or_extend_zero_window() -> None:
    copies = [replace(tcp(w=0), is_mirror_duplicate=True)] * 10
    assert not run(TCP(Limits()), copies, S)
    (f,) = run(TCP(Limits()), [tcp(w=0), replace(tcp(flags=4), is_mirror_duplicate=True)], S)
    assert f.evidence["unrecovered_at_end"] and f.evidence["total_duration_s"] == 1.0


def test_contention_can_arrive_after_replies() -> None:
    packets = contest()
    check(packets[2:] + packets[:2], "arp_spoofing", "medium")
    check([*packets, arp(N, A, C, 1), arp(N, "192.0.2.2", C, 1)], "arp_spoofing", "medium")
    assert (
        len([f for f in run(ARP(Limits()), packets + packets[:2]) if f.type == "arp_duplicate_ip"])
        == 2
    )
