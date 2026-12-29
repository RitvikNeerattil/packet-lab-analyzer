"""TCP scenarios: retransmission, zero window, reset storm (TEST_PLAN 3.1 to 3.3)."""

from scapy.layers.inet import TCP

from packetlab_testgen.capture import (
    LAN_A,
    LAN_B,
    MS,
    SECOND,
    Capture,
    Host,
    Side,
    Tcp,
    atomic_fragment,
    ethernet,
    fragments,
    ip_layer,
)
from packetlab_testgen.registry import Kind, scenario

RETRANS = "tcp_retransmission"
ZERO = "tcp_zero_window"
STORM = "tcp_rst_storm"
POS, NEG = Kind.POSITIVE, Kind.NEGATIVE
US = 1000


def flow(cap: Capture, **options: object) -> Tcp:
    client, server = cap.host(LAN_A), cap.host(LAN_B)
    return Tcp.between(cap, client, server, cap.rng.choice([80, 443, 8080]), **options)


def flow6(cap: Capture, **options: object) -> Tcp:
    return Tcp.between(cap, cap.host6(1), cap.host6(2), 443, **options)


def stream(tcp: Tcp, start: int, count: int, size: int, gap: int, jitter: int = 0) -> list[int]:
    """Send distinct contiguous client segments. Returns their sequence numbers."""
    seqs = []
    for i in range(count):
        seqs.append(tcp.client.next_seq)
        shift = tcp.cap.jitter(jitter) if jitter and i else 0
        tcp.send(start + i * gap + shift, tcp.client, "PA", tcp.payload(size))
    return seqs


def resend(tcp: Tcp, times: list[int], seqs: list[int], size: int) -> None:
    for t, seq in zip(times, seqs, strict=True):
        tcp.send(t, tcp.client, "PA", tcp.payload(size), seq=seq)


# Retransmission


@scenario("RETRANS-POS-01", POS, RETRANS)
def exact_threshold(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 297, 100, 50 * MS, jitter=5 * MS)
    for i in range(0, 297, cap.rng.randint(8, 15)):
        tcp.send(i * 50 * MS + 20 * MS, tcp.server, "A", ack=seqs[i] + 100)
    resend(tcp, [14_850 * MS, 14_900 * MS, 14_950 * MS], [seqs[k] for k in (10, 100, 200)], 100)
    cap.sort()
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-02", POS, RETRANS)
def subrange_ipv6_vlan(cap: Capture) -> None:
    tcp = flow6(cap, tags=((0x8100, cap.vid()),))
    seqs = stream(tcp, 0, 95, 1000, 100 * MS)
    whole = cap.frames[40]
    cap.frames.pop(40)
    raw = atomic_fragment(whole.data)
    cap.add(4000 * MS, raw)
    cap.sort()
    offset = cap.rng.randint(100, 400)
    chosen = cap.rng.sample(seqs, 5)
    resend(tcp, [(9500 + 100 * i) * MS for i in range(5)], [s + offset for s in chosen], 500)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-03", POS, RETRANS)
def merged_intervals(cap: Capture) -> None:
    tcp = flow(cap)
    c, s = tcp.client, tcp.server
    isn = c.isn
    tcp.send(0, c, "S", tcp.payload(100))
    tcp.send(20 * MS, s, "SA")
    tcp.send(200 * MS, c, "S", tcp.payload(100), seq=isn)
    base, t = c.next_seq, 300 * MS
    for i in range(20):
        start = base + 1000 * i
        tcp.send(t, c, "PA", tcp.payload(500), seq=start + 500)
        tcp.send(t + 10 * MS + cap.jitter(2 * MS), c, "PA", tcp.payload(500), seq=start)
        t += 50 * MS
    c.next_seq = base + 20_000
    stream(tcp, t, 39, 1000, 50 * MS)
    s.isn = (s.isn + cap.rng.randint(10_000, 90_000)) % 2**32
    tcp.send(4500 * MS, s, "SA", seq=s.isn)
    times = [5000 * MS + i * 100 * MS for i in range(19)]
    resend(tcp, times, [base + 1000 * i for i in range(19)], 1000)
    cap.expect(RETRANS, tcp.key(c))


@scenario("RETRANS-POS-04", POS, RETRANS)
def sequence_wraparound(cap: Capture) -> None:
    start = 2**32 - cap.rng.randint(1010, 1490)
    tcp = flow(cap, client_isn=start)
    seqs = stream(tcp, 0, 95, 500, 100 * MS)
    straddling = next(q for q in seqs if q < 2**32 < q + 500)
    k = seqs.index(straddling)
    chosen = [seqs[k - 2], seqs[k - 1], straddling, *cap.rng.sample(seqs[k + 1 :], 2)]
    resend(tcp, [(9500 + 100 * i) * MS for i in range(5)], chosen, 500)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-05", POS, RETRANS)
def headers_only_snaplen(cap: Capture) -> None:
    tcp = flow(cap, snaplen=54)
    size = cap.rng.randint(160, 960)
    seqs = stream(tcp, 0, 76, size, 100 * MS)
    resend(tcp, [(7600 + 100 * i) * MS for i in range(4)], cap.rng.sample(seqs, 4), size)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-06", POS, RETRANS)
def backwards_clock(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 96, 500, 100 * MS)
    resend(tcp, [(9600 + 100 * i) * MS for i in range(4)], cap.rng.sample(seqs, 4), 500)
    cap.rewind(20, 22, cap.rng.randint(300, 900) * MS)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-07", POS, RETRANS, nano=True)
def identical_but_later_than_mirror_window(cap: Capture) -> None:
    tcp = flow(cap)
    for k in range(76):
        t = k * 100 * MS
        raw = tcp.send(t, tcp.client, "PA", tcp.payload(200))
        if k in (10, 20, 30, 40):
            cap.add(t + 2 * MS + cap.rng.randint(1, 500_000), raw)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-08", POS, RETRANS)
def first_segment_has_one_byte(cap: Capture) -> None:
    tcp = flow(cap)
    stream(tcp, 0, 1, 1, 0)
    seqs = stream(tcp, 50 * MS, 96, 100, 50 * MS)
    resend(tcp, [4850 * MS, 4900 * MS, 4950 * MS], cap.rng.sample(seqs[5:90], 3), 100)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-09", POS, RETRANS)
def repeats_at_the_left_edge(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 10, 200, 50 * MS)
    resend(tcp, [500 * MS, 550 * MS, 600 * MS], [seqs[0]] * 3, 200)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-10", POS, RETRANS)
def repeats_between_gaps(cap: Capture) -> None:
    tcp = flow(cap)
    base = tcp.client.next_seq
    for i, offset in enumerate([0, 1000, 2000, *range(3000, 4400, 200)]):
        tcp.send(i * 50 * MS, tcp.client, "PA", tcp.payload(200), seq=base + offset)
    resend(tcp, [600 * MS, 650 * MS, 700 * MS], [base + 1000] * 3, 200)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-11", POS, RETRANS)
def full_segments_into_a_closed_window(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 10, 100, 20 * MS)
    tcp.send(200 * MS, tcp.server, "A", ack=seqs[5], window=0)
    resend(tcp, [210 * MS, 220 * MS, 230 * MS], [seqs[5]] * 3, 100)
    tcp.send(240 * MS, tcp.server, "A", window=32_768)
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-POS-12", POS, RETRANS)
def one_byte_with_fin_is_no_keep_alive(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 20, 1, 20 * MS)
    for i in range(3):
        tcp.send((400 + 20 * i) * MS, tcp.client, "FA", tcp.payload(1), seq=seqs[-1])
    cap.expect(RETRANS, tcp.key(tcp.client))


@scenario("RETRANS-NEG-01", NEG, RETRANS)
def below_rate(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 298, 200, 50 * MS)
    resend(tcp, [(15_000 + 50 * i) * MS for i in range(3)], cap.rng.sample(seqs, 3), 200)


@scenario("RETRANS-NEG-02", NEG, RETRANS)
def below_count(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 8, 200, 50 * MS)
    resend(tcp, [500 * MS, 600 * MS], cap.rng.sample(seqs, 2), 200)


@scenario("RETRANS-NEG-03", NEG, RETRANS)
def keep_alives(cap: Capture) -> None:
    tcp = flow(cap, client_isn=2**32 - 500)
    t = 0
    for sent in range(1, 51):
        tcp.send(t, tcp.client, "PA", tcp.payload(100))
        t += 50 * MS
        if sent == 5 or sent % 10 == 0:
            for size in (1, 1, 1, 0, 0, 0):
                t += SECOND
                byte = bytes([cap.rng.randint(0, 255)]) * size
                tcp.send(t, tcp.client, "A", byte, seq=tcp.client.next_seq - 1)
            t += 50 * MS


@scenario("RETRANS-NEG-04", NEG, RETRANS)
def out_of_order(cap: Capture) -> None:
    tcp = flow(cap)
    base = tcp.client.next_seq
    delay = cap.rng.randint(5, 20) * MS
    for pair in range(50):
        t = pair * 100 * MS
        first = base + pair * 400
        tcp.send(t, tcp.client, "PA", tcp.payload(200), seq=first + 200)
        tcp.send(t + delay, tcp.client, "PA", tcp.payload(200), seq=first)


@scenario("RETRANS-NEG-05", NEG, RETRANS, nano=True)
def mirrored_frames(cap: Capture) -> None:
    v4, v6 = flow(cap), flow6(cap)
    for i in range(50):
        t = i * 100 * MS
        raw = v4.send(t, v4.client, "PA", v4.payload(200))
        first = cap.rng.randint(100_000, 1_900_000)
        cap.add(t + first, raw)
        cap.add(t + first + 2 * MS, raw)
        raw = v6.send(t + 30 * MS, v6.client, "PA", v6.payload(200))
        cap.add(t + 32 * MS, raw)


@scenario("RETRANS-NEG-06", NEG, RETRANS)
def tuple_reuse(cap: Capture) -> None:
    tcp = flow(cap)
    t = 0
    for _connection in range(2):
        t = tcp.open(t) + 50 * MS
        for side in (tcp.client, tcp.server):
            for _ in range(20):
                tcp.send(t, side, "PA", tcp.payload(500))
                t += 50 * MS
        for side in (tcp.client, tcp.server):
            side.isn += 100
            side.next_seq = side.isn


@scenario("RETRANS-NEG-07", NEG, RETRANS)
def zero_window_probes(cap: Capture) -> None:
    tcp = flow(cap)
    stream(tcp, 0, 20, 200, 10 * MS)
    end = tcp.client.next_seq
    tcp.send(200 * MS, tcp.server, "A", window=0)
    for i, seq in enumerate((end, end, end, end - 1, end - 1)):
        byte = bytes([cap.rng.randint(0, 255)])
        tcp.send((210 + 10 * i) * MS, tcp.client, "A", byte, seq=seq)
    tcp.send(260 * MS, tcp.server, "A", window=32_768)


@scenario("RETRANS-NEG-08", NEG, RETRANS)
def control_segments(cap: Capture) -> None:
    tcp = flow(cap)
    seq, t = tcp.client.isn, 0
    for flags, count in (("S", 10), ("A", 50), ("FA", 5), ("R", 5)):
        for _ in range(count):
            tcp.send(t, tcp.client, flags, seq=seq + (flags != "S"))
            t += 10 * MS


@scenario("RETRANS-NEG-09", NEG, RETRANS)
def partial_overlap(cap: Capture) -> None:
    tcp = flow(cap)
    base = tcp.client.next_seq
    tcp.send(0, tcp.client, "PA", tcp.payload(500), seq=base)
    for i in range(19):
        tcp.send((i + 1) * 100 * MS, tcp.client, "PA", tcp.payload(1000), seq=base + 500 * i)


@scenario("RETRANS-NEG-10", NEG, RETRANS)
def fragmented_segments(cap: Capture) -> None:
    for index, tcp in enumerate((flow(cap), flow6(cap))):
        seq = tcp.client.isn + 1
        for i in range(10):
            t = (index * 1000 + i * 50) * MS
            raw = tcp.send(t, tcp.client, "PA", tcp.payload(200), seq=seq)
            cap.frames.pop()
            for n, part in enumerate(fragments(cap, raw)):
                cap.add(t + n * MS, part)


@scenario("RETRANS-NEG-11", NEG, RETRANS)
def truncated_headers(cap: Capture) -> None:
    tcp = flow(cap, snaplen=50)
    seq = tcp.client.isn
    for i in range(20):
        tcp.send(i * 50 * MS, tcp.client, "PA", tcp.payload(200), seq=seq)


@scenario("RETRANS-NEG-12", NEG, RETRANS)
def new_syn_ack(cap: Capture) -> None:
    tcp = flow(cap)
    server, t = tcp.server, 0
    for _ in range(2):
        tcp.send(t, server, "SA")
        for _ in range(20):
            t += 50 * MS
            tcp.send(t, server, "PA", tcp.payload(500))
        t += 50 * MS
        server.isn += 100
        server.next_seq = server.isn


@scenario("RETRANS-NEG-13", NEG, RETRANS)
def probes_below_the_highest_byte(cap: Capture) -> None:
    tcp = flow(cap)
    seqs = stream(tcp, 0, 20, 200, 10 * MS)
    edge = seqs[15]
    tcp.send(200 * MS, tcp.server, "A", ack=edge, window=0)
    for i, seq in enumerate([edge] * 3 + [edge - 1] * 3):
        tcp.send((210 + 10 * i) * MS, tcp.client, "A", tcp.payload(1), seq=seq)
    tcp.send(270 * MS, tcp.server, "A", window=32_768)


# Zero window


@scenario("ZW-POS-01", POS, ZERO)
def two_advertisements(cap: Capture) -> None:
    tcp = flow(cap)
    tcp.send(0, tcp.server, "A", window=0)
    tcp.client.next_seq += 100
    tcp.send(10 * MS, tcp.server, "A", window=0)
    tcp.send(40 * MS, tcp.server, "A", window=cap.rng.randint(8192, 65_535))
    cap.expect(ZERO, tcp.key(tcp.server))


@scenario("ZW-POS-02", POS, ZERO, nano=True)
def exactly_100_ms(cap: Capture) -> None:
    tcp = flow6(cap)
    t = cap.rng.randint(0, SECOND)
    tcp.send(t, tcp.server, "A", window=0)
    tcp.send(t + 100 * MS, tcp.server, "A", window=65_535)
    cap.expect(ZERO, tcp.key(tcp.server))


@scenario("ZW-POS-03", POS, ZERO)
def open_until_capture_end(cap: Capture) -> None:
    tcp = flow(cap, tags=((0x8100, cap.vid()),))
    other = flow(cap)
    tcp.send(SECOND, tcp.server, "A", window=0)
    other.send(SECOND + cap.rng.randint(2100, 5000) * MS, other.client, "A")
    cap.expect(ZERO, tcp.key(tcp.server))


@scenario("ZW-POS-04", POS, ZERO)
def closed_by_reset(cap: Capture) -> None:
    tcp = flow(cap)
    tcp.send(0, tcp.server, "A", window=0)
    tcp.send(cap.rng.randint(500, 1500) * MS, tcp.client, "RA")
    cap.expect(ZERO, tcp.key(tcp.server))


@scenario("ZW-POS-05", POS, ZERO)
def truncated_and_clamped(cap: Capture) -> None:
    tcp, other = flow(cap), flow(cap)
    tcp.snaplen = 54
    tcp.send(SECOND, tcp.server, "PA", tcp.payload(200), window=0)
    other.send(SECOND - cap.rng.randint(100, 500) * MS, other.client, "A")
    tcp.send(1150 * MS, tcp.server, "A", window=16_384)
    cap.expect(ZERO, tcp.key(tcp.server))


@scenario("ZW-NEG-01", NEG, ZERO, nano=True)
def just_under_100_ms(cap: Capture) -> None:
    tcp = flow(cap)
    tcp.send(SECOND, tcp.server, "A", window=0)
    tcp.send(SECOND + 100 * MS - 1, tcp.server, "A", window=32_768)
    tcp.send(2 * SECOND, tcp.client, "A")


@scenario("ZW-NEG-02", NEG, ZERO)
def tail_of_capture(cap: Capture) -> None:
    tcp, other = flow(cap), flow(cap)
    tcp.send(SECOND, tcp.server, "A", window=0)
    other.send(SECOND + cap.rng.randint(10, 95) * MS, other.client, "A")


@scenario("ZW-NEG-03", NEG, ZERO)
def zero_on_syn_and_reset(cap: Capture) -> None:
    tcp = flow(cap)
    t = 0
    for i in range(5):
        for side, flags in ((tcp.client, "S"), (tcp.server, "SA"), (tcp.server, "R")):
            tcp.send(t, side, flags, seq=side.isn + 1000 * i, window=0)
            t += 170 * MS


@scenario("ZW-NEG-04", NEG, ZERO)
def mirrored_advertisement(cap: Capture) -> None:
    tcp = flow(cap)
    raw = tcp.send(0, tcp.server, "A", window=0)
    cap.add(cap.rng.randint(100, 1900) * US, raw)
    tcp.send(50 * MS, tcp.server, "A", window=32_768)


@scenario("ZW-NEG-05", NEG, ZERO)
def discarded_by_new_connection(cap: Capture) -> None:
    tcp = flow(cap)
    server = tcp.server
    tcp.send(0, server, "A", window=0)
    server.next_seq = server.isn + cap.rng.randint(100_000, 900_000)
    tcp.send(50 * MS, server, "S", window=32_768)
    for i in range(1, 6):
        tcp.send((50 + 190 * i) * MS, server, "PA", tcp.payload(100), window=32_768)


# Reset storm


def reset(cap: Capture, t: int, src: Host, dst: Host, dport: int, **options: object) -> bytes:
    """One RST on a fresh source port, so that no two are mirror copies."""
    tcp = Tcp(cap, Side(src, cap.port(), cap.rng.randint(0, 2**31)), Side(dst, dport, 0))
    for name, value in options.items():
        setattr(tcp, name, value)
    return tcp.send(t, tcp.client, "R")


@scenario("RST-POS-01", POS, STORM, nano=True)
def twenty_in_exactly_ten_seconds(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    times = [0, *(500 * MS * i for i in range(1, 19)), 10 * SECOND]
    for t in times:
        reset(cap, t, src, dst, 443)
    cap.expect(STORM, src.ip)


@scenario("RST-POS-02", POS, STORM)
def many_ports_ipv6(cap: Capture) -> None:
    src = cap.host6(1)
    targets = [cap.host6(2) for _ in range(3)]
    for i, port in enumerate(cap.rng.sample(range(1000, 10_000), 45)):
        reset(cap, i * 100 * MS, src, targets[i % 3], port)
    cap.expect(STORM, src.ip)


@scenario("RST-POS-03", POS, STORM)
def flood_with_backwards_clock(cap: Capture) -> None:
    src, dst, tags = cap.host(LAN_A), cap.host(LAN_B), ((0x8100, cap.vid()),)
    for i in range(cap.rng.randint(100, 120)):
        reset(cap, i * 20 * MS, src, dst, 443, tags=tags)
    cap.rewind(50, 52, 200 * MS)
    cap.expect(STORM, src.ip)


@scenario("RST-POS-04", POS, STORM)
def repeated_bursts(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(200):
        burst, n = divmod(i, 20)
        reset(cap, burst * 12_190 * MS + n * 10 * MS, src, dst, 443)
    cap.expect(STORM, src.ip)


@scenario("RST-NEG-01", NEG, STORM)
def nineteen(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(19):
        reset(cap, i * 200 * MS, src, dst, 443)


@scenario("RST-NEG-02", NEG, STORM, nano=True)
def one_nanosecond_too_long(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for t in [0, *(500 * MS * i for i in range(1, 19)), 10 * SECOND + 1]:
        reset(cap, t, src, dst, 443)


@scenario("RST-NEG-03", NEG, STORM)
def spread_out(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(30):
        reset(cap, i * 2 * SECOND, src, dst, 443)


@scenario("RST-NEG-04", NEG, STORM)
def many_sources(cap: Capture) -> None:
    dst = cap.host(LAN_B)
    sources = [cap.host(LAN_A) for _ in range(4)]
    for i in range(60):
        reset(cap, i * 16 * MS, sources[i % 4], dst, 443)


@scenario("RST-NEG-05", NEG, STORM)
def mirrored_resets(cap: Capture) -> None:
    src, dst = cap.host(LAN_A), cap.host(LAN_B)
    for i in range(12):
        raw = reset(cap, i * 100 * MS, src, dst, 443)
        cap.add(i * 100 * MS + cap.rng.randint(100, 1900) * US, raw)


@scenario("RST-NEG-06", NEG, STORM)
def fragmented_resets(cap: Capture) -> None:
    pairs = ((cap.host(LAN_A), cap.host(LAN_B)), (cap.host6(1), cap.host6(2)))
    for i in range(50):
        src, dst = pairs[i % 2]
        segment = TCP(sport=cap.port(), dport=443, seq=i, flags="R")
        packet = ethernet(src.mac, dst.mac) / ip_layer(cap, src.ip, dst.ip) / segment / (b"x" * 200)
        for n, part in enumerate(fragments(cap, bytes(packet))):
            cap.add(i * 20 * MS + n * MS, part)
