# Packet Lab Analyzer — Detection Accuracy Test Plan

Normative reference: [SPEC.md](SPEC.md) Sections 6, 7, 10, and 11.
Target output of the generator built from this plan: paired `.pcap` / `.pcapng` captures and ground-truth JSON manifests asserting exact `(type, key)` matches against the 11 detectors.

---

## 1. Evaluation Method

### 1.1 Seeds, Splits, and Instance Counts
- **Splits**:
  - `dev`: Generated with `MASTER_SEED_DEV` (fixed constant, e.g. `20261229`). Used during detector and generator implementation and debugging.
  - `held-out`: Generated with `MASTER_SEED_HELDOUT` (separate constant, never inspected while tuning thresholds or debugging detectors).
- **Instance derivation**: For scenario `S`, split `P in {"dev", "held-out"}`, and instance `i in 0..N-1`, derive a deterministic PRNG seed `sha256(f"{master_seed}:{P}:{S}:{i}")`.
- **Instances per scenario**:
  - `dev`: `N_dev = 3` instances per scenario (`366` captures across `122` scenarios).
  - `held-out`: `N_heldout = 5` instances per scenario (`610` captures across `122` scenarios).
  - Only scores measured on the `held-out` run are reported.
- **Scale & state-limit discipline**: Every accuracy fixture stays well below SPEC Section 7.2 state limits (e.g. `<= 2,000` packets, `<= 100` hosts, `<= 100` connections, `<= 200` findings). State-limit overflow (`STATS_INCOMPLETE`, `DETECTOR_INCOMPLETE`) is tested separately and excluded from accuracy scoring.

### 1.2 Exact-Match Scoring on `(type, key)`
- Evaluation runs against the engine's full finding list **before** the API cap of `200` findings (SPEC Section 10.2).
- Verify uniqueness first: for every fixture, all emitted `(finding.type, finding.key)` pairs must be distinct (SPEC Section 6.1.1). Any duplicate `(type, key)` emitted for a single capture fails the run as a contract violation.
- For fixture `k`, let `P_k = {(f.type, f.key)}` be the predicted set and `G_k = {(e.type, e.key)}` be the manifest's `expected_findings` set:
  - `TP_k = |P_k ∩ G_k|`
  - `FP_k = |P_k \ G_k|`
  - `FN_k = |G_k \ P_k|`
- Hard-negative and pure-benign captures do not need special scoring logic: any emitted finding in `P_k` for an empty `G_k` contributes to `FP_k` (and to `FP_t` of the emitted finding's type `t`).

### 1.3 Aggregated Metrics and Zero-Prediction Handling
- **Per-type metrics** for each of the 11 detector types `t`:
  - `TP_t = sum_k |{p in P_k ∩ G_k : p.type == t}|`
  - `FP_t = sum_k |{p in P_k \ G_k : p.type == t}|`
  - `FN_t = sum_k |{g in G_k \ P_k : g.type == t}|`
  - `Precision_t = TP_t / (TP_t + FP_t)`
  - `Recall_t = TP_t / (TP_t + FN_t)`
  - `F1_t = 2 * TP_t / (2 * TP_t + FP_t + FN_t)`
- **Micro-averaged metrics** across all 11 types:
  - `TP = sum_t TP_t`, `FP = sum_t FP_t`, `FN = sum_t FN_t`
  - `Micro-Precision = TP / (TP + FP)`
  - `Micro-Recall = TP / (TP + FN)`
  - `Micro-F1 = 2 * TP / (2 * TP + FP + FN)`
- **Zero-prediction / zero-count rules**:
  - If `TP_t + FP_t == 0` (type `t` produced zero predictions across the suite), report `Precision_t = N/A (0/0)` — never silently substitute `1.0` or `0.0` — and fail the release gate because every type has positive fixtures in the suite.
  - If `TP_t + FN_t == 0`, report `Recall_t = N/A (0/0)`.
  - If `TP_t == 0` and `(FP_t + FN_t) > 0`, report `F1_t = 0.0`; if `TP_t == FP_t == FN_t == 0`, report `F1_t = N/A`.

### 1.4 Conformance Caveat
High Precision, Recall, and F1 on the `held-out` suite measure **conformance between the detector implementation and Section 6 of `docs/SPEC.md`** as encoded by the synthetic generator. They do **not** measure or predict real-world detection accuracy on production networks, middleboxes, or unmodeled traffic patterns (SPEC Section 10.6).

---

## 2. Generator Conventions

1. **Allowed Identifiers (SPEC Section 11)**:
   - **IPv4**: `192.0.2.0/24` (LAN A / clients), `198.51.100.0/24` (LAN B / servers), `203.0.113.0/24` (WAN / DNS / SNMP). Exceptions: `0.0.0.0` only for RFC 5227 ARP probes; `224.0.0.251` and `224.0.0.252` only in mDNS/LLMNR negative fixtures.
   - **IPv6**: `2001:db8:1::/48` (LAN A / clients), `2001:db8:2::/48` (LAN B / servers), `2001:db8:3::/48` (WAN / DNS / SNMP). Exceptions: `ff02::fb` and `ff02::1:3` only in mDNS/LLMNR negative fixtures; `::` only in negative IPv6 unspecified-source fixtures.
   - **MACs**: `00:00:5e:00:53:00` .. `00:00:5e:00:53:ff` (lowercase). `ff:ff:ff:ff:ff:ff` and `00:00:00:00:00:00` only where Ethernet/ARP protocol rules require.
   - **DNS Names**: `*.example.test`, `*.example.com`, `*.example.net`, `*.example.org`, `*.example` (`*.local` only in mDNS/LLMNR negative fixtures).
2. **Disjoint Role Allocation**: Within each scenario, draw distinct IPs, MACs, ports, VLANs, and DNS labels without replacement from disjoint ranges so separate roles cannot collide.
3. **Packet Defaults**:
   - Unless overridden, `ttl=64` (IPv4) / `hlim=64` (IPv6), `ip_id` strictly incrementing per IPv4 host, TCP `window` randomized in `[16384, 65535]`, and valid L3/L4 checksums computed by Scapy before any truncation.
   - Each flow stays on a single `vlan_ctx` unless a `VMIS-*` scenario tests cross-VLAN behavior.
   - Default container alternates between `.pcap` (microsecond) and `.pcapng` by `instance_idx % 2` unless a scenario specifies nanosecond precision (`pcapng` with `if_tsresol=9` or `.pcap` nanosecond magic `0xa1b23c4d`).
4. **Exact Timestamps and Safe Jitter**:
   - Base epoch `T0` is an integer randomized in `[1735430400, 1735516800]`.
   - Compute packet timestamps using exact integer nanoseconds (`Decimal(T0) + Decimal(dt_ns) / Decimal(1_000_000_000)`) so floating-point rounding never shifts a boundary packet across `2 ms`, `100 ms`, `2.0 s`, `5.0 s`, or `10.0 s`.
   - Threshold-exact scenarios set `0` jitter on boundary deltas.
5. **Truncation (`snaplen`)**:
   - Truncate the serialized wire bytes to `cap_len` while writing `orig_len = len(wire_bytes)` into the `pcap`/`pcapng` record header.

---

## 3. Scenario Catalogue

### 3.1 `tcp_retransmission` (`RETRANS`)

#### `RETRANS-POS-01`
- **Purpose**: Trigger `tcp_retransmission` (`low`) at the exact `3` segments and `1.00%` rate threshold mid-stream.
- **Sequence & Timing**: Untagged IPv4 TCP flow `C -> S` (no SYN handshake). `297` distinct `100`-byte payload segments (`ACK=1, PSH=1`) sent every `50 ms` (`t = 0.000 .. 14.800 s`) using contiguous `seq = isn + k*100`, followed by `3` exact retransmissions of earlier segments (`k in {10, 100, 200}`, exact `[s, s+100)` range) at `t = 14.850, 14.900, 14.950 s` (`> 2 ms` after predecessors). Total `data_segments = 300`, `retrans_segments = 3` (`3/300 = 0.0100` exact).
- **Seed Randomizes**: `C` in `192.0.2.10..50`, `S` in `198.51.100.10..50`, `sport` in `49152..60000`, `dport` in `{80, 443, 8080}`, `isn` in `100000..5000000`, `S->C` ACK pace, jitter `±5 ms` on non-boundary gaps.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-02`
- **Purpose**: Trigger `tcp_retransmission` (`medium`) via smaller sub-range containment over IPv6 + 802.1Q VLAN, including an IPv6 atomic fragment.
- **Sequence & Timing**: IPv6 TCP flow `C -> S` on `VLAN vid` (`0x8100`). Send `95` distinct `1000`-byte segments (`t = 0.000 .. 9.400 s`, every `100 ms`), including 1 segment wrapped in an IPv6 atomic Fragment header (`next_header=44, frag_offset=0, M=0`, which is NOT excluded by 6.1.3). Then send `5` `500`-byte retransmissions (`[s+200, s+700)` inside 5 prior segments) at `t = 9.500 .. 9.900 s`. `5/100 = 5.0%` (`medium`).
- **Seed Randomizes**: `C` in `2001:db8:1::10..50`, `S` in `2001:db8:2::10..50`, `vid` in `1..4094`, ports, `isn`, sub-range offset in `100..400`.
- **Expected Findings**: `[("tcp_retransmission", f"[{C}]:{sport}>[{S}]:{dport}")]`.

#### `RETRANS-POS-03`
- **Purpose**: Trigger `tcp_retransmission` (`high`) on merged out-of-order intervals, SYN-with-payload, repeated SYN, and verify SYN-ACK new-ISN isolation across directions.
- **Sequence & Timing**: IPv4 `C -> S`:
  1. `SYN=1, ACK=0` (`seq=isn_c`) carrying `100` bytes (`[isn_c+1, isn_c+101)`). `S -> C` replies `SYN=1, ACK=1` (`seq=isn_s`).
  2. Repeated `SYN=1, ACK=0` (`seq=isn_c`, same ISN, keeps state!) carrying the same `100` bytes (`retrans #1`).
  3. `C -> S` sends `20` pairs of out-of-order `500`-byte segments (`[s+500, s+1000)` before `[s, s+500)`), merging into 20 contiguous `1000`-byte intervals, plus `39` normal `1000`-byte segments.
  4. `S -> C` sends a `SYN=1, ACK=1` with `seq = isn_s_2 != isn_s` (clears `S -> C` only; must NOT clear `C -> S`!).
  5. `C -> S` sends `19` `1000`-byte merged retransmissions spanning `[s, s+1000)` at `t = 5.0 .. 6.8 s`. Total `retrans = 20`, `data_segments = 100` (`high`).
- **Seed Randomizes**: `C`, `S`, ports, `isn_c`, `isn_s`, `isn_s_2`, `t` jitter `±2 ms`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-04`
- **Purpose**: Trigger `tcp_retransmission` across 32-bit sequence wraparound (`2^32 - 1 -> 0`).
- **Sequence & Timing**: IPv4 `C -> S` starting mid-stream at `seq = (2**32) - 1024` (`0xFFFF_FC00`). Send `95` contiguous `500`-byte segments (`t = 0.0 .. 9.4 s`) wrapping across `0`, then retransmit `5` `500`-byte segments (`2` pre-wrap, `1` straddling `2^32`, `2` post-wrap) at `t = 9.5 .. 9.9 s`. `5/100 = 5%`.
- **Seed Randomizes**: `C`, `S`, ports, starting offset in `800..1500` below `2^32`, segment indices retransmitted.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-05`
- **Purpose**: Trigger `tcp_retransmission` when `snaplen` truncates TCP payload bytes (`cap_len = 54`) while full TCP/IP headers remain.
- **Sequence & Timing**: IPv4 `C -> S`, `ipv4.len = 540` (`tcp_payload_len = 500`), captured with `cap_len = 54` (`14` Eth + `20` IPv4 + `20` TCP). `76` distinct segments + `4` exact retransmissions (`4/80 = 5%`), `100 ms` spacing.
- **Seed Randomizes**: `C`, `S`, ports, `isn`, `ipv4.len` payload size in `200..1000`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-06`
- **Purpose**: Trigger `tcp_retransmission` when capture contains backwards timestamps.
- **Sequence & Timing**: IPv4 `C -> S`, `96` distinct `500`-byte segments (`t = 0.0 .. 9.5 s`, every `100 ms`), with packets `20..22` timestamped `-0.5 s` before packet `19` (`pkt.ts < prev_effective_ts`), followed by `4` retransmissions (`t = 9.6 .. 9.9 s`).
- **Seed Randomizes**: `C`, `S`, ports, `isn`, backward jump magnitude in `100..900 ms`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-07`
- **Purpose**: Trigger `tcp_retransmission` when identical-header duplicates arrive `> 2 ms` apart (`2.000001 s` / `2.001 ms`), bypassing the port-mirror guard.
- **Sequence & Timing**: Nanosecond capture. IPv4 `C -> S`, `76` distinct `200`-byte segments (`t = 0.0 .. 7.5 s`). For `4` of those segments (`k in {10, 20, 30, 40}`), emit an identical packet (same `ip_id`, `ttl`, `flags`, `seq`, `ack`, `window`, `checksum`, `len`) exactly `+2_000_001 ns` (`2.000001 ms`) after the original. `4/80 = 5%`.
- **Seed Randomizes**: `C`, `S`, ports, `isn`, excess nanoseconds above `2_000_000` in `[1, 500_000]`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.

#### `RETRANS-POS-08`
- **Purpose**: Trigger `tcp_retransmission` when the very first payload-bearing segment in a direction is a `1`-byte `ACK=1` segment (`max_seq_end` and `peer.probe_ack` both uninitialized).
- **Sequence & Timing**: IPv4 `C -> S` (no SYN handshake): `C` sends `1` `1`-byte `PA` segment at `t=0.0` (`seq=isn`), `96` contiguous `100`-byte `PA` segments (`t=0.05..4.80 s`), and `3` `100`-byte `PA` retransmissions (`seqs[10..12]`, `t=4.85..4.95 s`). `3/100 = 3.0%`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.
- **Spec Sentence**: `SPEC.md` §6.1.5 & §6.2.1 (`tcp_retransmission`): *"The first payload-bearing segment seen in a direction initialises that direction and is not a retransmission."*

#### `RETRANS-POS-09`
- **Purpose**: Trigger `tcp_retransmission` when all `3` retransmissions match the first interval `ranges[0]` starting at its exact left boundary `ranges[0][0]`.
- **Sequence & Timing**: IPv4 `C -> S` (no SYN handshake): `10` contiguous `200`-byte `PA` segments (`[isn .. isn+2000)`, `t=0.00..0.45 s`), followed by `3` exact retransmissions of segment `0` (`seq=isn, len=200`, `t=0.50, 0.55, 0.60 s`). `3/13 = 23.1%`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.
- **Spec Sentence**: `SPEC.md` §6.2.1 (`tcp_retransmission`, Exact Trigger Rule): *"If one interval already contains `[s, e)` entirely, increment `retrans_segments` and add to `retrans_bytes`."*

#### `RETRANS-POS-10`
- **Purpose**: Trigger `tcp_retransmission` when `3` retransmissions hit an odd-indexed disjoint interval (`ranges[1]`) separated by gaps from neighboring intervals.
- **Sequence & Timing**: IPv4 `C -> S`: `3` non-adjacent `200`-byte `PA` segments (`[isn, isn+200)`, `[isn+1000, isn+1200)`, `[isn+2000, isn+2200)` at `t=0.00, 0.05, 0.10 s`), `7` `200`-byte segments (`[isn+3000 .. isn+4400)`, `t=0.15..0.45 s`), then `3` retransmissions of the middle gap-bounded interval (`seq=isn+1000, len=200`, `t=0.60, 0.65, 0.70 s`). `3/13 = 23.1%`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.
- **Spec Sentence**: `SPEC.md` §6.2.1 (`tcp_retransmission`, Exact Trigger Rule): *"If one interval already contains `[s, e)` entirely, increment `retrans_segments` and add to `retrans_bytes`."*

#### `RETRANS-POS-11`
- **Purpose**: Trigger `tcp_retransmission` for `> 1`-byte retransmissions starting at `peer.probe_ack` while `peer.window == 0` (must not be mistaken for a zero-window probe).
- **Sequence & Timing**: IPv4 `C <-> S`: `C` sends `10` contiguous `100`-byte `PA` segments (`[isn .. isn+1000)`, `t=0.00..0.18 s`). `S` sends `ACK` (`window=0, ack=isn+500`, `t=0.20 s`). `C` sends `3` `100`-byte `PA` retransmissions at `seq=isn+500` (`t=0.21, 0.22, 0.23 s`). `S` sends `ACK` (`window=32768, ack=isn+1000`, `t=0.24 s`, duration `0.04 s < 0.1 s` so no `tcp_zero_window`). `3/13 = 23.1%`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.
- **Spec Sentence**: `SPEC.md` §6.2.1 (`tcp_retransmission`, Zero-window probe exclusion): *"While the peer's window is 0, skip a segment with `ACK=1`, `SYN=FIN=RST=0`, `tcp_payload_len == 1` and `seq` equal to the peer's last ACK number or that number minus 1."*

#### `RETRANS-POS-12`
- **Purpose**: Trigger `tcp_retransmission` for `1`-byte `FIN=1, ACK=1` retransmissions at `max_seq_end - 1` (must not be excluded as a keep-alive because `FIN=1`).
- **Sequence & Timing**: IPv4 `C -> S`: `20` contiguous `1`-byte `PA` segments (`[isn .. isn+20)`, `t=0.00..0.38 s`, `max_seq_end = isn+20`), followed by `3` `1`-byte `FA` (`FIN=1, ACK=1`) retransmissions at `seq = isn+19 == max_seq_end - 1` (`t=0.40, 0.42, 0.44 s`). `3/23 = 13.0%`.
- **Expected Findings**: `[("tcp_retransmission", f"{C}:{sport}>{S}:{dport}")]`.
- **Spec Sentence**: `SPEC.md` §6.2.1 (`tcp_retransmission`, Keep-alive exclusion): *"skip a segment with `ACK=1`, `SYN=FIN=RST=0`, `tcp_payload_len <= 1` and `seq == (max_seq_end - 1) mod 2^32`, compared as 32-bit wire values."*

#### `RETRANS-NEG-01`
- **Purpose**: Hard negative just below rate threshold (`3 / 301 = 0.9967% < 1%`).
- **Sequence & Timing**: IPv4 `C -> S`, `298` distinct `200`-byte segments + `3` exact retransmissions (`301` total `data_segments`, `3 / 301 < 0.01` unrounded).
- **Seed Randomizes**: `C`, `S`, ports, `isn`, retransmitted indices.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-02`
- **Purpose**: Hard negative just below count threshold (`2` retransmissions in `10` data segments = `20%`, `< 3`).
- **Sequence & Timing**: IPv4 `C -> S`, `8` distinct `200`-byte segments + `2` exact retransmissions (`> 2 ms` later).
- **Seed Randomizes**: `C`, `S`, ports, `isn`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-03`
- **Purpose**: Hard negative for TCP keep-alives (`0`-byte and `1`-byte at `(max_seq_end - 1) mod 2^32`), including across wraparound.
- **Sequence & Timing**: IPv4 `C -> S` starting at `seq = (2**32) - 500`. Send `50` `100`-byte segments (`max_seq_end` wraps cleanly past `0`). After segments `10, 20, 30, 40, 50` (including right when `max_seq_end == 2**32`, so `(max_seq_end - 1) mod 2^32 == 0xFFFF_FFFF`), send `3` `1`-byte keep-alives (`ACK=1, len=1, seq=(max_seq_end - 1) mod 2^32`) and `3` `0`-byte keep-alives at `1.0 s` spacing.
- **Seed Randomizes**: `C`, `S`, ports, keep-alive payload byte in `0..255`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-04`
- **Purpose**: Hard negative for out-of-order arrival filling unseen sequence gaps.
- **Sequence & Timing**: IPv4 `C -> S`, `100` `200`-byte segments emitted in swapped pairs (`k+1` at `t`, `k` at `t + 10 ms`) so every even segment fills an unseen gap.
- **Seed Randomizes**: `C`, `S`, ports, `isn`, pair delay in `5..20 ms`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-05`
- **Purpose**: Hard negative for port-mirroring exact duplicates (`<= 2 ms`), covering IPv4, IPv6, and a chain of 3 copies.
- **Sequence & Timing**: Nanosecond capture.
  - Flow 1 (IPv4): `50` `200`-byte segments (`100 ms` apart), each followed by `copy1` at `+500_000 ns` (`0.5 ms`) and `copy2` at `+2_000_000 ns` (`2.000000 ms` after `copy1`, `2.5 ms` after original!) with identical `ip_id`, `ttl`, `flags`, `seq`, `ack`, `window`, `checksum`, `len`.
  - Flow 2 (IPv6): `50` `200`-byte segments, each followed by `1` copy at `+2_000_000 ns` (`2.000000 ms` exact) with identical `hlim`, `flags`, `seq`, `ack`, `window`, `checksum`, `len`.
- **Seed Randomizes**: `C1, S1`, `C2, S2`, ports, `isn`, `copy1` offset in `100_000..1_900_000 ns`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-06`
- **Purpose**: Hard negative for 4-tuple connection reuse via bare `SYN` with a new ISN clearing state in both directions.
- **Sequence & Timing**: IPv4 `C <-> S`:
  1. Handshake `SYN` (`seq=isn_1`), `SYN-ACK` (`seq=isn_s1`), `ACK`. `C -> S` sends `20` `500`-byte segments (`[isn_1+1 .. isn_1+10001)`). `S -> C` sends `20` `500`-byte segments (`[isn_s1+1 .. isn_s1+10001)`).
  2. New connection on same 4-tuple: `C -> S` sends bare `SYN` (`SYN=1, ACK=0`, `seq = isn_2 = isn_1 + 100`, `isn_2 != isn_1`), `S -> C` sends `SYN-ACK` (`seq = isn_s2 = isn_s1 + 100`).
  3. `C -> S` sends `20` `500`-byte segments (`[isn_2+1 .. isn_2+10001)`, overlapping wire seqs of Connection 1) and `S -> C` sends `20` `500`-byte segments (`[isn_s2+1 .. isn_s2+10001)`).
- **Seed Randomizes**: `C`, `S`, ports, `isn_1`, `isn_s1`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-07`
- **Purpose**: Hard negative for repeated TCP zero-window probes (`seq == peer_ack` and `peer_ack - 1`).
- **Sequence & Timing**: IPv4 `C <-> S`: `C -> S` sends `20` `200`-byte segments (`t = 0.000 .. 0.190 s`, `seq` up to `A`). At `t = 0.200 s`, `S -> C` sends `ACK` (`SYN=0, RST=0, window=0, ack=A`). At `t = 0.210, 0.220, 0.230, 0.240, 0.250 s` (`> 2 ms` apart), `C -> S` sends `5` `1`-byte probes (`3` with `seq=A`, `2` with `seq=A-1`). At `t = 0.260 s` (`0.060 s < 0.1 s` total zero-window duration!), `S -> C` sends `ACK` (`window=32768, ack=A`).
- **Seed Randomizes**: `C`, `S`, ports, `isn`, probe payload byte.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-08`
- **Purpose**: Hard negative for pure control segments (`tcp_payload_len == 0`: `ACK`, `SYN`, `FIN`, `RST`).
- **Sequence & Timing**: IPv4 `C -> S`: `10` duplicate `SYN`s (`same ISN, len=0`), `50` duplicate `ACK`s (`same seq/ack, len=0`, `10 ms` apart), `5` `FIN+ACK` (`len=0`), `5` `RST` (`len=0`).
- **Seed Randomizes**: `C`, `S`, ports, `isn`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-09`
- **Purpose**: Hard negative for partial-overlap / coalesced retransmissions (documented blind spot).
- **Sequence & Timing**: IPv4 `C -> S`: Send `[s, s+500)` (`t=0`), then `[s, s+1000)` (`t=0.1`), `[s+500, s+1500)` (`t=0.2`), ..., advancing by `500` bytes for `20` segments. Each segment overlaps half of the previous one without being wholly contained.
- **Seed Randomizes**: `C`, `S`, ports, `isn`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-10`
- **Purpose**: Hard negative for fragmented IPv4 and IPv6 TCP data packets (6.1.3 exclusion).
- **Sequence & Timing**:
  - Flow 1 (IPv4): `10` identical TCP data segments (`seq=isn+1, len=200`) carried in `2`-fragment IPv4 datagrams (`MF=1, frag_offset=0` and `MF=0, frag_offset=20`).
  - Flow 2 (IPv6): `10` identical TCP data segments carried with IPv6 Fragment header (`next_header=44`, `M=1, frag_offset=0` and `M=0, frag_offset=20`).
- **Seed Randomizes**: `C1, S1`, `C2, S2`, ports, `isn`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-11`
- **Purpose**: Hard negative for `snaplen`-truncated TCP headers (`cap_len < l4_off + 20`).
- **Sequence & Timing**: IPv4 `C -> S`: `20` identical `200`-byte TCP data segments truncated at `cap_len = 50` (`14` Eth + `20` IPv4 + `16` TCP, missing last 4 bytes of TCP header).
- **Seed Randomizes**: `C`, `S`, ports, `isn`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-12`
- **Purpose**: Hard negative for `SYN-ACK` with a new ISN clearing sequence state in its own direction only.
- **Sequence & Timing**: IPv4 `C <-> S`: `S -> C` sends `SYN-ACK` (`isn_s1`), sends `20` `500`-byte segments (`[isn_s1+1 .. isn_s1+10001)`), then sends a new `SYN-ACK` (`isn_s2 = isn_s1 + 100`) and sends `20` `500`-byte segments (`[isn_s2+1 .. isn_s2+10001)`).
- **Seed Randomizes**: `C`, `S`, ports, `isn_s1`.
- **Expected Findings**: `[]`.

#### `RETRANS-NEG-13`
- **Purpose**: Strengthened hard negative for repeated zero-window probes verifying both `seq == peer_ack` (with `max_seq_end > peer_ack + 1` so keep-alive cannot mask it) and `seq == peer_ack - 1` at `>= 3` probes each.
- **Sequence & Timing**: IPv4 `C <-> S`: `C` sends `20` `200`-byte `PA` segments (`[isn .. isn+4000)`, `t=0.00..0.19 s`). `S` sends `ACK` (`SYN=0, RST=0, window=0, ack=isn+3000`, `t=0.20 s`, leaving `1000` bytes ahead of `ack`). `C` sends `3` `1`-byte `A` probes at `seq=isn+3000` (`t=0.21..0.23 s`) and `3` `1`-byte `A` probes at `seq=isn+2999` (`t=0.24..0.26 s`). `S` sends `ACK` (`window=32768, ack=isn+4000`, `t=0.27 s`, duration `0.07 s < 0.1 s` and `zero_window_count = 1 < 2`).
- **Expected Findings**: `[]`.
- **Spec Sentence**: `SPEC.md` §6.2.1 (`tcp_retransmission`, Zero-window probe exclusion): *"While the peer's window is 0, skip a segment with `ACK=1`, `SYN=FIN=RST=0`, `tcp_payload_len == 1` and `seq` equal to the peer's last ACK number or that number minus 1."*

---

### 3.2 `tcp_zero_window` (`ZW`)

#### `ZW-POS-01`
- **Purpose**: Trigger `tcp_zero_window` (`low`) at the exact count threshold (`zero_window_count == 2`) with duration `< 0.1 s`.
- **Sequence & Timing**: IPv4 `S -> C` (`SYN=0, RST=0`): `window=0` at `t=0.000`, second `window=0` (different `ack` or `+10 ms` `> 2 ms`) at `t=0.010`, recovery `window=32768` at `t=0.040`. `zero_window_count = 2`, `max_duration_s = 0.040 < 0.1`.
- **Seed Randomizes**: `C`, `S`, ports, `seq`/`ack`, recovery window in `8192..65535`.
- **Expected Findings**: `[("tcp_zero_window", f"{S}:{dport}>{C}:{sport}")]`.

#### `ZW-POS-02`
- **Purpose**: Trigger `tcp_zero_window` (`low`) at the exact duration threshold (`max_duration_s == 0.100000 s`) over IPv6.
- **Sequence & Timing**: Nanosecond capture. IPv6 `S -> C`: single `ACK` (`SYN=0, RST=0, window=0`) at `t = 1.000000000 s`, recovery `ACK` (`window=65535`) at `t = 1.100000000 s` (`100_000_000 ns` exact).
- **Seed Randomizes**: `C`, `S` in `2001:db8::/32`, ports, `seq`/`ack`, start offset `t_start`.
- **Expected Findings**: `[("tcp_zero_window", f"[{S}]:{dport}>[{C}]:{sport}")]`.

#### `ZW-POS-03`
- **Purpose**: Trigger `tcp_zero_window` (`high`) on an unrecovered zero-window episode closed at `capture_end_ts` over 802.1Q VLAN.
- **Sequence & Timing**: VLAN-tagged IPv4 `S -> C` (mid-stream): `window=0` at `t=1.0`, `1` unrelated benign packet on another flow at `t=3.5` (`capture_end_ts = 3.5`, `max_duration_s = 2.5 >= 2.0` -> `high`).
- **Seed Randomizes**: `C`, `S`, `vid` in `1..4094`, ports, duration in `2.1..5.0 s`.
- **Expected Findings**: `[("tcp_zero_window", f"{S}:{dport}>{C}:{sport}")]`.

#### `ZW-POS-04`
- **Purpose**: Trigger `tcp_zero_window` (`medium`) when an open episode is closed by `RST` (`>= 0.5 s`).
- **Sequence & Timing**: IPv4 `S -> C`: `window=0` at `t=0.0`, `C -> S` sends `RST=1` at `t=0.6` (`max_duration_s = 0.6 >= 0.5` -> `medium`).
- **Seed Randomizes**: `C`, `S`, ports, RST delay in `0.500..1.500 s`.
- **Expected Findings**: `[("tcp_zero_window", f"{S}:{dport}>{C}:{sport}")]`.

#### `ZW-POS-05`
- **Purpose**: Trigger `tcp_zero_window` (`low`) with `snaplen`-truncated TCP payload and backwards timestamp.
- **Sequence & Timing**: IPv4 `S -> C`: `ACK` (`window=0`, `ipv4.len=240`, `cap_len=54`) at `t=1.0`, unrelated backwards-ts packet at `t=0.7` (clamped to `effective_ts=1.0`), recovery `ACK` (`window=16384`) at `t=1.15` (`0.15 s >= 0.1 s`).
- **Seed Randomizes**: `C`, `S`, ports, backward jump in `0.1..0.5 s`.
- **Expected Findings**: `[("tcp_zero_window", f"{S}:{dport}>{C}:{sport}")]`.

#### `ZW-NEG-01`
- **Purpose**: Hard negative just below duration threshold (`max_duration_s == 0.099999999 s < 0.1 s`).
- **Sequence & Timing**: Nanosecond capture. IPv4 `S -> C`: single `ACK` (`window=0`) at `t = 1.000000000 s`, recovery `ACK` (`window=32768`) at `t = 1.099999999 s` (`99_999_999 ns`).
- **Seed Randomizes**: `C`, `S`, ports, `seq`/`ack`.
- **Expected Findings**: `[]`.

#### `ZW-NEG-02`
- **Purpose**: Hard negative for single `window == 0` occurring `< 0.1 s` before `capture_end_ts`.
- **Sequence & Timing**: IPv4 `S -> C`: single `ACK` (`window=0`) at `t=1.000`, last packet in capture at `t=1.095` (`0.095 s < 0.1 s`).
- **Seed Randomizes**: `C`, `S`, ports, tail gap in `0.010..0.095 s`.
- **Expected Findings**: `[]`.

#### `ZW-NEG-03`
- **Purpose**: Hard negative for `window == 0` on `SYN`, `SYN-ACK`, and `RST` segments.
- **Sequence & Timing**: IPv4 `C <-> S`: `5` `SYN` (`window=0`), `5` `SYN-ACK` (`window=0`), and `5` `RST` (`window=0`) packets spaced `0.5 s` apart (`2.5 s` span).
- **Seed Randomizes**: `C`, `S`, ports, `seq`.
- **Expected Findings**: `[]`.

#### `ZW-NEG-04`
- **Purpose**: Hard negative for port-mirroring duplicate of a single transient `window == 0` packet.
- **Sequence & Timing**: IPv4 `S -> C`: `ACK` (`window=0`) at `t=0.000`, identical mirror copy at `t=0.001` (`<= 2 ms`), recovery `ACK` (`window=32768`) at `t=0.050`. Duplicate discarded -> `count=1`, `dur=0.050 < 0.1`.
- **Seed Randomizes**: `C`, `S`, ports, mirror offset in `100_000..1_900_000 ns`.
- **Expected Findings**: `[]`.

#### `ZW-NEG-05`
- **Purpose**: Hard negative for open zero-window episode discarded by a bare `SYN` (new ISN) within `< 0.1 s`.
- **Sequence & Timing**: IPv4 `S -> C` sends single `ACK` (`window=0`) at `t=0.000`, then `S -> C` sends bare `SYN=1, ACK=0` (`seq = new_isn`) at `t=0.050` (same direction, so unambiguous across Section 6 readings), followed by normal traffic (`window=32768`) up to `t=1.000`.
- **Seed Randomizes**: `C`, `S`, ports, `new_isn`.
- **Expected Findings**: `[]`.

---

### 3.3 `tcp_rst_storm` (`RST`)

#### `RST-POS-01`
- **Purpose**: Trigger `tcp_rst_storm` (`low`) at the exact threshold of `20` RSTs in an inclusive `10.000000 s` window.
- **Sequence & Timing**: Nanosecond capture. IPv4 `src` sends `20` `RST` packets (`seq` incrementing so not mirror copies) to `dst:dport`: packet `0` at `t = 0.000000000 s`, packets `1..18` spaced evenly at `0.5 s`..`9.5 s`, packet `19` at `t = 10.000000000 s`. `peak_10s_count = 20`.
- **Seed Randomizes**: `src` in `192.0.2.10..50`, `dst` in `198.51.100.10..50`, `dport`, `sport`s.
- **Expected Findings**: `[("tcp_rst_storm", src)]`.

#### `RST-POS-02`
- **Purpose**: Trigger `tcp_rst_storm` (`medium`) across multiple destination ports and hosts over IPv6.
- **Sequence & Timing**: IPv6 `src` sends `45` `RST` packets (`100 ms` apart, `4.4 s` total) across `45` distinct `dports` and `3` `dsts` (`2001:db8:2::10..12`). `peak_10s_count = 45` (`medium`).
- **Seed Randomizes**: `src` in `2001:db8:1::10..50`, `dports` in `1000..9999`.
- **Expected Findings**: `[("tcp_rst_storm", src)]`. (Bare IPv6, no brackets.)

#### `RST-POS-03`
- **Purpose**: Trigger `tcp_rst_storm` (`high`) with `>= 100` RSTs in `10 s`, 802.1Q VLAN tags, and backwards timestamps.
- **Sequence & Timing**: VLAN-tagged IPv4 `src` sends `105` `RST` packets (`20 ms` apart, `t = 0.00 .. 2.08 s`), with packets `50..52` timestamped `-0.2 s` backwards (`effective_ts` clamps them inside the `10 s` window).
- **Seed Randomizes**: `src`, `dst`, `vid` in `1..4094`, count in `100..120`.
- **Expected Findings**: `[("tcp_rst_storm", src)]`.

#### `RST-POS-04`
- **Purpose**: Trigger `tcp_rst_storm` (`high` via `total_rst_count >= 200` while `peak_10s_count` is `20..39`).
- **Sequence & Timing**: IPv4 `src` sends `10` bursts of `20` `RST`s (`10 ms` spacing inside each burst), with `12.0 s` idle gap between bursts (`200` total RSTs, `peak_10s_count = 20`, `total_rst_count = 200` -> `high`).
- **Seed Randomizes**: `src`, `dst`, `dport`s.
- **Expected Findings**: `[("tcp_rst_storm", src)]`.

#### `RST-NEG-01`
- **Purpose**: Hard negative just below count threshold (`19` RSTs in `10.0 s`).
- **Sequence & Timing**: IPv4 `src` sends `19` distinct `RST`s spaced `200 ms` apart (`3.6 s` total).
- **Seed Randomizes**: `src`, `dst`, `sport`s.
- **Expected Findings**: `[]`.

#### `RST-NEG-02`
- **Purpose**: Hard negative just outside the `10.0 s` inclusive window (`20` RSTs spanning `10.000000001 s`).
- **Sequence & Timing**: Nanosecond capture. IPv4 `src` sends `RST` `0` at `t = 0.000000000 s`, `RST` `1..18` at `t = 1.0..9.5 s`, and `RST` `19` at `t = 10.000000001 s`. Every `10.0 s` inclusive window contains at most `19` RSTs.
- **Seed Randomizes**: `src`, `dst`, `dport`.
- **Expected Findings**: `[]`.

#### `RST-NEG-03`
- **Purpose**: Hard negative for spread-out RSTs (`30` RSTs at `1` every `2.0 s` = max `6` per `10 s`).
- **Sequence & Timing**: IPv4 `src` sends `30` `RST`s spaced `2.000 s` apart (`t = 0.0 .. 58.0 s`).
- **Seed Randomizes**: `src`, `dst`, `sport`s.
- **Expected Findings**: `[]`.

#### `RST-NEG-04`
- **Purpose**: Hard negative for distributed RSTs across multiple source IPs (`4` IPs x `15` RSTs each).
- **Sequence & Timing**: `4` distinct `src` IPs in `192.0.2.10..13` each send `15` `RST`s within `1.0 s` (`60` total RSTs, max `15 < 20` per `src`).
- **Seed Randomizes**: `src`s, `dst`, `dport`s.
- **Expected Findings**: `[]`.

#### `RST-NEG-05`
- **Purpose**: Hard negative for port-mirroring duplicates inflating a `12`-RST burst to `24` packets.
- **Sequence & Timing**: IPv4 `src` sends `12` distinct `RST`s (`100 ms` apart), each immediately followed at `+1 ms` by an identical mirror copy (`ip_id`, `ttl`, `flags`, `seq`, `ack`, `window`, `checksum`, `len=0`). Only `12 < 20` survive mirror guard.
- **Seed Randomizes**: `src`, `dst`, `sport`s, mirror offset in `100_000..1_900_000 ns`.
- **Expected Findings**: `[]`.

#### `RST-NEG-06`
- **Purpose**: Hard negative for `RST` packets inside IPv4/IPv6 fragments (6.1.3 exclusion).
- **Sequence & Timing**: `25` fragmented IPv4 TCP `RST` packets (`MF=1, frag_offset=0` + `MF=0, frag_offset=20`) and `25` fragmented IPv6 TCP `RST` packets (`next_header=44, M=1` + `M=0, frag_offset=20`) within `1.0 s`.
- **Seed Randomizes**: `src1`, `src2`, `dst1`, `dst2`.
- **Expected Findings**: `[]`.

---

### 3.4 `arp_duplicate_ip` (`ARPDUP`)

#### `ARPDUP-POS-01`
- **Purpose**: Trigger `arp_duplicate_ip` (`medium`) at exact threshold (`alternation_count == 1` via `A -> B -> A`).
- **Sequence & Timing**: Untagged ARP replies (`opcode=2`, `psrc=ip1`, `pdst=ip_gw != ip1`): `MAC_A` (`t=0.0`), `MAC_B` (`t=1.0`), `MAC_A` (`t=2.0`).
- **Seed Randomizes**: `ip1` in `192.0.2.10..50`, `ip_gw` in `192.0.2.1..5`, `MAC_A`, `MAC_B` from RFC 7042 pool.
- **Expected Findings**: `[("arp_duplicate_ip", ip1)]`.

#### `ARPDUP-POS-02`
- **Purpose**: Trigger `arp_duplicate_ip` (`high`) via `>= 3` distinct MACs claiming the same IP using mixed ARP requests and GARPs on a VLAN.
- **Sequence & Timing**: On `VLAN vid`, `MAC_A` sends ARP request (`opcode=1, psrc=ip1, pdst=ip_other`) at `t=0.0`, `MAC_B` sends GARP (`opcode=2, psrc=pdst=ip1`) at `t=1.0`, `MAC_C` sends ARP reply (`opcode=2, psrc=ip1, pdst=ip_other`) at `t=2.0`, `MAC_A` sends ARP request (`psrc=ip1`) at `t=3.0`. (`3` distinct MACs, `alternation_count=1`, `high` via `distinct_macs >= 3`; `MAC_B` sends only `1` GARP so no `arp_gratuitous`, only `1` IP so no `arp_spoofing`).
- **Seed Randomizes**: `ip1`, `ip_other`, `MAC_A..C`, `vid` in `1..4094`.
- **Expected Findings**: `[("arp_duplicate_ip", ip1)]`.

#### `ARPDUP-POS-03`
- **Purpose**: Trigger `arp_duplicate_ip` (`high`) via `alternation_count >= 5` between `2` MACs.
- **Sequence & Timing**: `7` alternating ARP requests (`opcode=1, psrc=ip1, pdst=ip_other`) `A, B, A, B, A, B, A` spaced `0.5 s` apart (`5` alternations).
- **Seed Randomizes**: `ip1`, `ip_other`, `MAC_A`, `MAC_B`.
- **Expected Findings**: `[("arp_duplicate_ip", ip1)]`.

#### `ARPDUP-NEG-01`
- **Purpose**: Hard negative just below threshold (`A -> A -> B -> B -> B`, one-way failover / DHCP reassignment, `alternation_count == 0`).
- **Sequence & Timing**: ARP claims for `ip1`: `MAC_A` (`t=0.0, 0.5`), `MAC_B` (`t=1.0, 1.5, 2.0`).
- **Seed Randomizes**: `ip1`, `MAC_A`, `MAC_B`.
- **Expected Findings**: `[]`.

#### `ARPDUP-NEG-02`
- **Purpose**: Hard negative for same IP claimed by different MACs on different VLANs, interleaved.
- **Sequence & Timing**: `MAC_A` claims `ip1` on `VLAN 10` (`t=0.0, 2.0, 4.0`); `MAC_B` claims `ip1` on `VLAN 20` (`t=1.0, 3.0, 5.0`).
- **Seed Randomizes**: `ip1`, `MAC_A`, `MAC_B`, two distinct `vid`s in `1..4094`.
- **Expected Findings**: `[]`.

#### `ARPDUP-NEG-03`
- **Purpose**: Hard negative for RFC 5227 ARP probes (`psrc == 0.0.0.0`) from alternating MACs.
- **Sequence & Timing**: `MAC_A` (`t=0.0, 2.0`) and `MAC_B` (`t=1.0, 3.0`) send ARP requests with `psrc = "0.0.0.0"` and `pdst = ip1`.
- **Seed Randomizes**: `ip1`, `MAC_A`, `MAC_B`.
- **Expected Findings**: `[]`.

#### `ARPDUP-NEG-04`
- **Purpose**: Hard negative for invalid `hwsrc` (`00:00:00:00:00:00` and `ff:ff:ff:ff:ff:ff`) alternating with a valid MAC.
- **Sequence & Timing**: ARP replies for `ip1`: `MAC_A` (`t=0`), `00:00:00:00:00:00` (`t=1`), `MAC_A` (`t=2`), `ff:ff:ff:ff:ff:ff` (`t=3`), `MAC_A` (`t=4`).
- **Seed Randomizes**: `ip1`, `MAC_A`.
- **Expected Findings**: `[]`.

#### `ARPDUP-NEG-05`
- **Purpose**: Hard negative for truncated ARP frames (`cap_len < l3_off + 28`).
- **Sequence & Timing**: Untagged ARP replies for `ip1`: `MAC_A` full (`t=0`), `MAC_B` truncated at `cap_len = 41` (`14 + 27`, `t=1`), `MAC_A` full (`t=2`).
- **Seed Randomizes**: `ip1`, `MAC_A`, `MAC_B`.
- **Expected Findings**: `[]`.

---

### 3.5 `arp_gratuitous` (`GARP`)

#### `GARP-POS-01`
- **Purpose**: Trigger `arp_gratuitous` (`low`) at the exact threshold of `5` GARP requests (`opcode=1`) in an inclusive `10.000000 s` window.
- **Sequence & Timing**: Nanosecond capture. `MAC_A` sends `5` ARP requests (`opcode=1, psrc=pdst=ip1`) at `t = 0.0, 2.5, 5.0, 7.5, 10.000000 s`.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[("arp_gratuitous", MAC_A)]`.

#### `GARP-POS-02`
- **Purpose**: Trigger `arp_gratuitous` (`medium`) on a VLAN-tagged HA failover announcing `10` distinct virtual IPs via `opcode=2` GARP replies.
- **Sequence & Timing**: On `VLAN vid`, `MAC_A` sends `10` GARP replies (`opcode=2`, `psrc=pdst=vip_i` for `i=0..9` distinct IPs) at `100 ms` intervals (`t = 0.0 .. 0.9 s`). No other MAC claims `vip_i`.
- **Seed Randomizes**: `MAC_A`, `10` distinct IPs in `192.0.2.10..100`, `vid` in `1..4094`.
- **Expected Findings**: `[("arp_gratuitous", MAC_A)]`.

#### `GARP-POS-03`
- **Purpose**: Trigger `arp_gratuitous` (`high`) via `>= 20` mixed `opcode=1/2` GARPs with backwards timestamps.
- **Sequence & Timing**: `MAC_A` sends `10` `opcode=1` GARPs + `10` `opcode=2` GARPs for `ip1` (`200 ms` spacing, `t = 0.0 .. 3.8 s`), with packets `8..10` timestamped `-0.3 s` backwards (`effective_ts` keeps all `20` inside `10 s`).
- **Seed Randomizes**: `MAC_A`, `ip1`, count in `20..25`.
- **Expected Findings**: `[("arp_gratuitous", MAC_A)]`.

#### `GARP-NEG-01`
- **Purpose**: Hard negative just below count threshold (`4` GARPs in `5.0 s`).
- **Sequence & Timing**: `MAC_A` sends `4` GARP replies (`psrc=pdst=ip1`) `1.0 s` apart.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[]`.

#### `GARP-NEG-02`
- **Purpose**: Hard negative just outside the `10.0 s` inclusive window (`5` GARPs spanning `10.000000001 s`).
- **Sequence & Timing**: Nanosecond capture. `MAC_A` sends `5` GARPs at `t = 0.0, 2.5, 5.0, 7.5, 10.000000001 s`. Every `10.0 s` window has `<= 4`.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[]`.

#### `GARP-NEG-03`
- **Purpose**: Hard negative for `3` boot GARPs followed by periodic HA keepalives spaced `> 2.5 s` apart (`1` every `3.0 s`).
- **Sequence & Timing**: `MAC_A` sends `3` GARPs at `t = 0.0, 0.2, 0.4 s`, then `10` GARPs at `t = 12.0, 15.0, ..., 39.0 s`. Max `4` in any `10.0 s` window.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[]`.

#### `GARP-NEG-04`
- **Purpose**: Hard negative for RFC 5227 ARP probes (`psrc == 0.0.0.0, pdst == ip1`) and `psrc == pdst == 0.0.0.0`.
- **Sequence & Timing**: `MAC_A` sends `6` ARP probes (`psrc=0.0.0.0, pdst=ip1`) and `6` `0.0.0.0 == 0.0.0.0` ARP requests within `1.0 s`.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[]`.

#### `GARP-NEG-05`
- **Purpose**: Hard negative for high-rate normal non-gratuitous ARP requests/replies (`psrc != pdst`).
- **Sequence & Timing**: `MAC_A` sends `20` normal ARP requests (`psrc=ip1, pdst=192.0.2.20..39`) within `1.0 s`.
- **Seed Randomizes**: `MAC_A`, `ip1`.
- **Expected Findings**: `[]`.

---

### 3.6 `arp_spoofing` (`ARPSPOOF`)

#### `ARPSPOOF-POS-01`
- **Purpose**: Trigger `arp_spoofing` (`medium`) at exact thresholds (`2` contested IPs, `3` unsolicited non-GARP replies) without triggering `arp_duplicate_ip` or `arp_gratuitous`.
- **Sequence & Timing**: Untagged. `MAC_A` claims `ip_a` (`opcode=2, pdst=ip_gw`, `t=0.0`), `MAC_B` claims `ip_b` (`opcode=2, pdst=ip_other`, `t=0.1`). Attacker `MAC_M` sends `2` unsolicited replies (`psrc=ip_a, pdst=ip_b, hwdst=MAC_B`) and `1` unsolicited reply (`psrc=ip_b, pdst=ip_a, hwdst=MAC_A`) at `t=1.0, 1.5, 2.0` (no prior ARP requests). Victims never reclaim afterward.
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `MAC_M`, `ip_a`, `ip_b`, `ip_gw`, `ip_other`.
- **Expected Findings**: `[("arp_spoofing", MAC_M)]`.

#### `ARPSPOOF-POS-02`
- **Purpose**: Trigger `arp_spoofing` (`high`) in bidirectional MITM poisoning (`A -> M -> A` and `B -> M -> B`), legitimately triggering secondary `arp_duplicate_ip` on both victim IPs.
- **Sequence & Timing**: `MAC_A` claims `ip_a` (`t=0.0`), `MAC_B` claims `ip_b` (`t=0.1`). Attacker `MAC_M` sends `5` unsolicited non-GARP replies (`psrc=ip_a, pdst=ip_b, hwdst=MAC_B`) and `5` (`psrc=ip_b, pdst=ip_a, hwdst=MAC_A`) at `t=1.0..2.8` (`10` unsolicited replies -> `high`). At `t=3.5, 3.6`, `MAC_A` reclaims `ip_a` and `MAC_B` reclaims `ip_b`.
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `MAC_M`, `ip_a`, `ip_b`.
- **Expected Findings**: `[("arp_spoofing", MAC_M), ("arp_duplicate_ip", ip_a), ("arp_duplicate_ip", ip_b)]`.

#### `ARPSPOOF-POS-03`
- **Purpose**: Trigger `arp_spoofing` (`high`) via GARP replies (`psrc == pdst`) and `hwdst == 00:00:00:00:00:00` across `5` contested IPs on a VLAN, legitimately triggering secondary `arp_gratuitous`.
- **Sequence & Timing**: On `VLAN vid`, `5` victims `MAC_1..5` claim `ip_1..5` once at `t=0.0..0.4`. Even with real requests present (`MAC_1` asks for `ip_2` at `t=0.8`), `MAC_M` sends `6` GARP replies (`psrc=pdst=ip_i` for `i=1..5`, `2` on `ip_5`) plus `1` reply with `psrc=ip_1, pdst=ip_2, hwdst=00:00:00:00:00:00` at `t=1.0..2.2` (rule 1: always unsolicited). Victims never reclaim.
- **Seed Randomizes**: `MAC_1..5`, `MAC_M`, `ip_1..5`, `vid` in `1..4094`.
- **Expected Findings**: `[("arp_spoofing", MAC_M), ("arp_gratuitous", MAC_M)]`.

#### `ARPSPOOF-POS-04`
- **Purpose**: Trigger `arp_spoofing` (`medium`) when attacker replies arrive `> 2.0 s` after the matching ARP request (`2.000000001 s` stale window).
- **Sequence & Timing**: Nanosecond capture. `MAC_A` claims `ip_a` (`t=0.0`) and requests `ip_b` (`t=0.0`). `MAC_B` claims `ip_b` (`t=0.2`). Attacker `MAC_M` replies for `ip_b` to `MAC_A` at `t=2.000000001` (`> 2.0 s` -> unsolicited!) and sends `2` unsolicited replies for `ip_a` (`t=2.5, 2.6`, no request).
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `MAC_M`, `ip_a`, `ip_b`.
- **Expected Findings**: `[("arp_spoofing", MAC_M)]`.

#### `ARPSPOOF-POS-05`
- **Purpose**: Trigger `arp_spoofing` (`medium`) when second contested IP is claimed via `opcode=1` while all `3` unsolicited `opcode=2` replies target the first contested IP.
- **Sequence & Timing**: `MAC_A` claims `ip_a` (`t=0.0`), `MAC_B` claims `ip_b` (`t=0.1`). `MAC_M` sends `1` ARP request (`opcode=1, psrc=ip_b, pdst=ip_other`) at `t=1.0` and `3` unsolicited ARP replies (`opcode=2, psrc=ip_a, pdst=ip_other, hwdst=MAC_X`) at `t=1.2..1.6`. (`contested_ips_count=2`, `unsolicited_replies_on_contested_ips=3`).
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `MAC_M`, `MAC_X`, `ip_a`, `ip_b`, `ip_other`.
- **Expected Findings**: `[("arp_spoofing", MAC_M)]`.

#### `ARPSPOOF-NEG-01`
- **Purpose**: Hard negative just below `contested_ips_count` threshold (`1` contested IP with `10` unsolicited replies + `1` uncontested IP).
- **Sequence & Timing**: `MAC_A` claims `ip_a` once (`t=0.0`). `MAC_M` sends `10` unsolicited non-GARP replies for `ip_a` (`t=1.0..3.0`, `MAC_A` never reclaims) and `2` unsolicited replies for `ip_uncontested` (no other MAC claims `ip_uncontested`).
- **Seed Randomizes**: `MAC_A`, `MAC_M`, `ip_a`, `ip_uncontested`.
- **Expected Findings**: `[]`.

#### `ARPSPOOF-NEG-02`
- **Purpose**: Hard negative just below `unsolicited_replies` threshold (`2` contested IPs, `2` unsolicited replies + `4` solicited replies).
- **Sequence & Timing**: `MAC_A` claims `ip_a`, `MAC_B` claims `ip_b`. `MAC_M` sends `1` unsolicited reply for `ip_a`, `1` unsolicited reply for `ip_b`, and `4` replies each answering a real request from `MAC_C` (`0.5 s` prior).
- **Seed Randomizes**: `MAC_A..C`, `MAC_M`, `ip_a`, `ip_b`.
- **Expected Findings**: `[]`.

#### `ARPSPOOF-NEG-03`
- **Purpose**: Hard negative for Proxy-ARP router / multi-homed server claiming `>= 5` uncontested IPs (`contested_ips_count == 0`).
- **Sequence & Timing**: `MAC_R` sends `10` unsolicited non-GARP replies across `5` distinct IPs (`ip_1..5`). No other MAC claims `ip_1..5`.
- **Seed Randomizes**: `MAC_R`, `ip_1..5`.
- **Expected Findings**: `[]`.

#### `ARPSPOOF-NEG-04`
- **Purpose**: Hard negative for solicited ARP replies (including exact `2.000000 s` boundary, broadcast Ethernet `dst`, and RFC 5227 probe answer).
- **Sequence & Timing**: Nanosecond capture. `MAC_A` requests `ip_b` (`t=0.000000000`); `MAC_M` replies at `t=2.000000000` (exact `2.0 s` inclusive, `eth.dst=ff:ff:ff:ff:ff:ff`, `hwdst=MAC_A`). `MAC_C` sends RFC 5227 probe (`psrc=0.0.0.0, pdst=ip_d, hwsrc=MAC_C`) at `t=3.0`; `MAC_M` replies twice at `t=3.5, 3.6` (`psrc=ip_d, pdst=0.0.0.0, hwdst=MAC_C`). `MAC_B` claims `ip_b` (`t=4.0`) and `MAC_D` claims `ip_d` (`t=4.1`). All `MAC_M` replies are solicited.
- **Seed Randomizes**: `MAC_A..D`, `MAC_M`, `ip_b`, `ip_d`.
- **Expected Findings**: `[]`.

#### `ARPSPOOF-NEG-05`
- **Purpose**: Hard negative for cross-VLAN claims (`MAC_M` on VLAN 10, `MAC_A` & `MAC_B` on VLAN 20 -> `contested_ips_count == 0`).
- **Sequence & Timing**: On `VLAN 10`, `MAC_M` sends `4` unsolicited replies for `ip_a` and `ip_b`. On `VLAN 20`, `MAC_A` claims `ip_a` and `MAC_B` claims `ip_b`.
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `MAC_M`, `ip_a`, `ip_b`, two distinct `vid`s.
- **Expected Findings**: `[]`.

#### `ARPSPOOF-NEG-06`
- **Purpose**: Hard negative for `3` solicited replies across `2` contested IPs all arriving at the exact `2.000000000 s` request-window boundary (`<= 2.0 s`), using distinct requesters so later requests do not mask earlier expirations.
- **Sequence & Timing**: Nanosecond capture. `MAC_A` claims `ip_a` (`t=0.0`), `MAC_B` claims `ip_b` (`t=0.1`). Distinct hosts `MAC_C`, `MAC_D`, `MAC_E` send ARP requests (`opcode=1`): `MAC_C` for `ip_a` (`t=1.000000000`), `MAC_D` for `ip_a` (`t=1.100000000`), `MAC_E` for `ip_b` (`t=1.200000000`). `MAC_M` sends `3` replies (`opcode=2`) at exact `+2.000000000 s`: `t=3.000000000` (`psrc=ip_a, pdst=ip_c, hwdst=MAC_C`), `t=3.100000000` (`psrc=ip_a, pdst=ip_d, hwdst=MAC_D`), `t=3.200000000` (`psrc=ip_b, pdst=ip_e, hwdst=MAC_E`).
- **Expected Findings**: `[]`.
- **Spec Sentence**: `SPEC.md` §6.2.6 (`arp_spoofing`, Exact Trigger Rule #2) & §6.1.6b: *"Solicited if a request on the same `vlan_ctx` in the inclusive window `[reply_ts - 2.0 s, reply_ts]` has `req.pdst == reply.psrc` and (`req.psrc == reply.pdst` or `req.hwsrc == reply.hwdst`)."*

#### `ARPSPOOF-NEG-07`
- **Purpose**: Hard negative verifying each half of the solicited-reply `or` condition (`req.psrc == reply.pdst` alone, and `req.hwsrc == reply.hwdst` alone) independently marks a reply solicited.
- **Sequence & Timing**: Untagged. `MAC_A` claims `ip_a` (`t=0.0`), `MAC_B` claims `ip_b` (`t=0.1`). `MAC_C` (`ip_c`) sends `2` requests for `ip_a` (`t=1.0, 1.5`) and `2` for `ip_b` (`t=2.0, 2.5`). `MAC_M` sends `2` replies for `ip_a` (`t=1.1, 1.6`, `pdst=ip_c, hwdst=MAC_D` with `MAC_D != MAC_C`) and `2` replies for `ip_b` (`t=2.1, 2.6`, `pdst=ip_other != ip_c, ip_other != ip_b, hwdst=MAC_C`).
- **Expected Findings**: `[]`.
- **Spec Sentence**: `SPEC.md` §6.2.6 (`arp_spoofing`, Exact Trigger Rule #2): *"Solicited if a request on the same `vlan_ctx` in the inclusive window `[reply_ts - 2.0 s, reply_ts]` has `req.pdst == reply.psrc` and (`req.psrc == reply.pdst` or `req.hwsrc == reply.hwdst`)."*

---

### 3.7 `vlan_double_tag` (`DTAG`)

#### `DTAG-POS-01`
- **Purpose**: Trigger `vlan_double_tag` (`medium`) at exact threshold (`frame_count == 1`) with `0x8100>0x8100`.
- **Sequence & Timing**: `1` IPv4/UDP frame with outer `TPID=0x8100, vid=v1` and inner `TPID=0x8100, vid=v2` (`1..4094`).
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[("vlan_double_tag", f"{v1}>{v2}")]`.

#### `DTAG-POS-02`
- **Purpose**: Trigger `vlan_double_tag` (`high`, `10` frames) with outer priority tag `VID=0` over inner `VID=v2` over IPv6.
- **Sequence & Timing**: `10` IPv6/UDP frames with outer `TPID=0x8100, vid=0` and inner `TPID=0x8100, vid=v2` (`1..4094`).
- **Seed Randomizes**: `v2` in `1..4094`, MACs, IPv6 addrs.
- **Expected Findings**: `[("vlan_double_tag", f"0>{v2}")]`.

#### `DTAG-POS-03`
- **Purpose**: Trigger `vlan_double_tag` (`medium`) on 3-tag frames (`0x8100>0x8100>0x8100`) and `22`-byte L3-truncated double-tag frames while verifying 3rd tag `4095` is ignored.
- **Sequence & Timing**: `2` frames with `0x8100(v1)>0x8100(v2)>0x8100(4095)>0x0800` + `2` frames with `0x8100(v1)>0x8100(v2)>0x0800` truncated at `cap_len = 22` bytes. (`4` frames total, 3rd tag ignored -> no `vlan_reserved_id`, no L3+).
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs.
- **Expected Findings**: `[("vlan_double_tag", f"{v1}>{v2}")]`.

#### `DTAG-POS-04`
- **Purpose**: Trigger `vlan_double_tag` (`medium`) when inner `0x8100` tag uses `VID=4095`, legitimately triggering secondary `vlan_reserved_id`.
- **Sequence & Timing**: `2` IPv4/UDP frames with `0x8100(v1)>0x8100(4095)`.
- **Seed Randomizes**: `v1` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[("vlan_double_tag", f"{v1}>4095"), ("vlan_reserved_id", "4095")]`.

#### `DTAG-NEG-01`
- **Purpose**: Hard negative for IEEE 802.1ad QinQ (`0x88A8>0x8100` and `0x88A8>0x88A8`).
- **Sequence & Timing**: `10` IPv4 frames with `0x88A8(v1)>0x8100(v2)` and `10` IPv6 frames with `0x88A8(v1)>0x88A8(v2)`.
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[]`.

#### `DTAG-NEG-02`
- **Purpose**: Hard negative for `0x8100>0x88A8` stacked tags (inner TPID is `0x88A8`, not `0x8100`).
- **Sequence & Timing**: `10` IPv4 frames with `0x8100(v1)>0x88A8(v2)`.
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[]`.

#### `DTAG-NEG-03`
- **Purpose**: Hard negative for single-tagged 802.1Q frames (`VID=1..4094` and `VID=0` priority tag).
- **Sequence & Timing**: `10` IPv4 frames with single `0x8100(v1)` and `10` with single `0x8100(0)`.
- **Seed Randomizes**: `v1` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[]`.

#### `DTAG-NEG-04`
- **Purpose**: Hard negative for truncated 2nd VLAN tag (`cap_len = 21` bytes on `0x8100>0x8100`).
- **Sequence & Timing**: `5` `0x8100(v1)>0x8100(v2)>0x0800` frames truncated at `cap_len = 21`.
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs.
- **Expected Findings**: `[]`.

---

### 3.8 `vlan_mismatch` (`VMIS`)

#### `VMIS-POS-01`
- **Purpose**: Trigger `vlan_mismatch` (`medium`) at exact threshold (`1` overlapping IP across `VLAN vid` and `untagged`, no ARP).
- **Sequence & Timing**: `MAC_A` sends `2` IPv4/UDP packets (`ip.src = ip1`) on `VLAN vid` (`0x8100`) and `2` IPv4/UDP packets (`ip.src = ip1`) untagged. (`interface_vlan_count == 0 < 2`).
- **Seed Randomizes**: `MAC_A`, `ip1`, `dst_ip`, `vid` in `1..4094`.
- **Expected Findings**: `[("vlan_mismatch", MAC_A)]`.

#### `VMIS-POS-02`
- **Purpose**: Trigger `vlan_mismatch` (`high`) via `arp_overlap == True` even when router-on-a-stick has `interface_vlan_count == 2`.
- **Sequence & Timing**: `MAC_R` sends distinct interface ARPs (`psrc=ip_if1` on `v1`, `psrc=ip_if2` on `v2`, `arp.hwsrc == eth.src == MAC_R`), AND sends ARP (`psrc=ip_shared`) on both `v1` and `v2`. (No other MAC claims `ip_shared`, so no `arp_duplicate_ip`).
- **Seed Randomizes**: `MAC_R`, `ip_if1`, `ip_if2`, `ip_shared`, distinct `v1, v2` in `1..4094`.
- **Expected Findings**: `[("vlan_mismatch", MAC_R)]`.

#### `VMIS-POS-03`
- **Purpose**: Trigger `vlan_mismatch` (`high`) over IPv6 spanning `>= 3` VLANs (`v1, v2, v3`).
- **Sequence & Timing**: `MAC_A` sends `1` IPv6/UDP packet (`ipv6.src = ip6_1`) on each of `v1`, `v2`, `v3`.
- **Seed Randomizes**: `MAC_A`, `ip6_1` in `2001:db8:1::/48`, distinct `v1, v2, v3` in `1..4094`.
- **Expected Findings**: `[("vlan_mismatch", MAC_A)]`.

#### `VMIS-POS-04`
- **Purpose**: Trigger `vlan_mismatch` (`medium`) between priority tag `VID=0` (`vlan_ctx="untagged"`) and `VLAN vid`.
- **Sequence & Timing**: `MAC_A` sends `2` IPv4/UDP packets (`ip.src = ip1`) with `0x8100(0)` and `2` with `0x8100(vid)`.
- **Seed Randomizes**: `MAC_A`, `ip1`, `vid` in `1..4094`.
- **Expected Findings**: `[("vlan_mismatch", MAC_A)]`.

#### `VMIS-NEG-01`
- **Purpose**: Hard negative for router-on-a-stick with `2` interface ARPs forwarding external IPv4 traffic onto `2` VLANs (`interface_vlan_count == 2`, `arp_overlap == False`).
- **Sequence & Timing**: `MAC_R` sends ARP (`hwsrc=MAC_R, psrc=ip_if1`) on `v1` and ARP (`hwsrc=MAC_R, psrc=ip_if2`) on `v2`. `MAC_R` then forwards `10` IPv4/UDP packets (`ip.src = ip_wan`) onto `v1` and `10` onto `v2`.
- **Seed Randomizes**: `MAC_R`, `ip_if1` (`192.0.2.x`), `ip_if2` (`198.51.100.x`), `ip_wan` (`203.0.113.x`), `v1, v2`.
- **Expected Findings**: `[]`.

#### `VMIS-NEG-02`
- **Purpose**: Hard negative just below overlap threshold (`len(overlapping_ips) == 0`: same MAC uses disjoint IPs per VLAN).
- **Sequence & Timing**: `MAC_A` sends ARP + `5` IPv4 packets with `ip1` on `v1`, and ARP + `5` IPv4 packets with `ip2` on `v2`.
- **Seed Randomizes**: `MAC_A`, `ip1`, `ip2`, `v1, v2`.
- **Expected Findings**: `[]`.

#### `VMIS-NEG-03`
- **Purpose**: Hard negative for pure L2 control frames (LLDP `0x88CC` / custom EtherType `0x88B5`) across multiple VLANs.
- **Sequence & Timing**: `MAC_S` sends `5` frames with EtherType `0x88CC` on `v1`, `5` on `v2`, and `5` untagged.
- **Seed Randomizes**: `MAC_S`, `v1, v2`.
- **Expected Findings**: `[]`.

#### `VMIS-NEG-04`
- **Purpose**: Hard negative for unspecified IPs (`0.0.0.0` ARP probes, `::` IPv6) across VLANs, plus `VID=0` paired with `untagged` (both `"untagged"`).
- **Sequence & Timing**: `MAC_A` sends `0.0.0.0` ARP probes and `::` IPv6 packets on `v1` and `v2`, AND sends `ip1` on `0x8100(0)` and untagged Ethernet.
- **Seed Randomizes**: `MAC_A`, `ip1`, `v1, v2`.
- **Expected Findings**: `[]`.

#### `VMIS-NEG-05`
- **Purpose**: Hard negative when `arp.hwsrc != eth.src` across VLANs and for IP frames inside 3-tag headers.
- **Sequence & Timing**: `MAC_A` sends ARP (`eth.src=MAC_A, arp.hwsrc=MAC_B, psrc=ip1`) on `v1` and `v2`, plus `1` IPv4 packet (`eth.src=MAC_A, ip.src=ip1`) with 3 `0x88A8` tags (`10, 20, 30`, not decoded above L2).
- **Seed Randomizes**: `MAC_A`, `MAC_B`, `ip1`, `v1, v2`.
- **Expected Findings**: `[]`.

---

### 3.9 `vlan_reserved_id` (`VRES`)

#### `VRES-POS-01`
- **Purpose**: Trigger `vlan_reserved_id` (`medium`) at exact threshold (`frame_count == 1`) on single `0x8100` tag with `VID=4095`.
- **Sequence & Timing**: `1` IPv4/UDP frame with `0x8100(4095)`.
- **Seed Randomizes**: MACs, IPs.
- **Expected Findings**: `[("vlan_reserved_id", "4095")]`.

#### `VRES-POS-02`
- **Purpose**: Trigger `vlan_reserved_id` (`high`, `10` frames) via `0x88A8(4095)>0x8100(v2)` without triggering `vlan_double_tag`.
- **Sequence & Timing**: `10` IPv4/UDP frames with outer `TPID=0x88A8, vid=4095` and inner `TPID=0x8100, vid=v2` (`1..4094`).
- **Seed Randomizes**: `v2` in `1..4094`, MACs, IPs.
- **Expected Findings**: `[("vlan_reserved_id", "4095")]`.

#### `VRES-POS-03`
- **Purpose**: Trigger `vlan_reserved_id` (`medium`) when both tags carry `VID=4095` (`0x88A8>0x8100`, counting once per frame) plus L3-truncated `cap_len = 18` frame.
- **Sequence & Timing**: `2` frames with `0x88A8(4095)>0x8100(4095)` + `1` frame with `0x8100(4095)>0x0800` truncated at `cap_len = 18`.
- **Seed Randomizes**: MACs, IPs.
- **Expected Findings**: `[("vlan_reserved_id", "4095")]`.

#### `VRES-NEG-01`
- **Purpose**: Hard negative just below/around `4095` (`VID=0`, `VID=1`, `VID=4094`) on both `0x8100` and `0x88A8`.
- **Sequence & Timing**: `5` frames each of `0x8100(0)`, `0x8100(1)`, `0x8100(4094)`, `0x88A8(0)`, `0x88A8(1)`, `0x88A8(4094)`.
- **Seed Randomizes**: MACs, IPs.
- **Expected Findings**: `[]`.

#### `VRES-NEG-02`
- **Purpose**: Hard negative when `VID=4095` sits in a 3rd stacked VLAN tag (ignored per 6.1.6a).
- **Sequence & Timing**: `5` frames with `0x88A8(v1)>0x8100(v2)>0x8100(4095)>0x0800` (`v1, v2 in 1..4094`).
- **Seed Randomizes**: `v1`, `v2` in `1..4094`, MACs.
- **Expected Findings**: `[]`.

#### `VRES-NEG-03`
- **Purpose**: Hard negative when `VID=4095` is inside an incomplete tag (`cap_len = 17` single tag, `cap_len = 21` 2nd tag).
- **Sequence & Timing**: `5` `0x8100(4095)>0x0800` frames at `cap_len = 17` + `5` `0x88A8(v1)>0x8100(4095)>0x0800` frames at `cap_len = 21`.
- **Seed Randomizes**: `v1` in `1..4094`, MACs.
- **Expected Findings**: `[]`.

---

### 3.10 `snmp_trap` (`SNMP`)

#### `SNMP-POS-01`
- **Purpose**: Trigger `snmp_trap` at exact threshold (`trap_count == 1`) via SNMPv1 `Trap-PDU` (`generic-trap` `0..5`), verifying key uses `ip.src` rather than PDU `agent-addr`.
- **Sequence & Timing**:
  - `1` UDP packet (`ip.src = agent1, dst = mgr, dport = 162`) carrying SNMPv1 `Trap-PDU` (`community="public"`, `generic-trap=2` -> `linkDown`, `agent-addr=192.0.2.99 != agent1`).
  - `1` UDP packet (`ip.src = agent2, dport = 162`) carrying SNMPv1 `Trap-PDU` (`community="labsecret"`, `generic-trap=0` -> `coldStart`).
- **Seed Randomizes**: `agent1`, `agent2` in `192.0.2.10..50`, `mgr` in `203.0.113.10..50`, `sport`s.
- **Expected Findings**: `[("snmp_trap", f"{agent1}|linkDown"), ("snmp_trap", f"{agent2}|coldStart")]`.

#### `SNMP-POS-02`
- **Purpose**: Trigger `snmp_trap` via SNMPv1 enterprise-specific trap (`generic-trap=6`) and SNMPv2c `SNMPv2-Trap` over IPv6 + VLAN (`authenticationFailure` and custom OID).
- **Sequence & Timing**:
  - `1` IPv4 UDP/162 SNMPv1 `Trap-PDU` (`ip.src = agent1`, `generic-trap=6`, `enterprise=1.3.6.1.4.1.32473`, `specific=7`).
  - `1` VLAN-tagged IPv6 UDP/162 SNMPv2c `SNMPv2-Trap` (`ipv6.src = agent6`, `snmpTrapOID.0 = 1.3.6.1.4.1.32473.1.0.2`, `community="private"`).
  - `1` VLAN-tagged IPv6 UDP/162 SNMPv2c `SNMPv2-Trap` (`ipv6.src = agent6`, `snmpTrapOID.0 = 1.3.6.1.6.3.1.1.5.5` -> `authenticationFailure`).
- **Seed Randomizes**: `agent1`, `agent6` in `2001:db8:2::/48`, `mgr4`, `mgr6`, `vid`, `specific` in `1..99`.
- **Expected Findings**: `[("snmp_trap", f"{agent1}|1.3.6.1.4.1.32473.0.{specific}"), ("snmp_trap", f"{agent6}|1.3.6.1.4.1.32473.1.0.2"), ("snmp_trap", f"{agent6}|authenticationFailure")]`. (Bare IPv6, no brackets.)

#### `SNMP-POS-03`
- **Purpose**: Trigger `snmp_trap` via SNMPv2c `InformRequest` (including missing `snmpTrapOID.0` -> `"unknown"`, and ignoring `Response-PDU` ack from `sport=162`).
- **Sequence & Timing**:
  - `1` IPv4 UDP/162 SNMPv2c `InformRequest` (`ip.src = agent1`, varbind `1.3.6.1.2.1.1.3.0` only, no `snmpTrapOID.0`), followed by `1` `Response-PDU` from `mgr:162 -> agent1:sport` (ignored).
  - `1` IPv4 UDP/162 SNMPv2c `InformRequest` (`ip.src = agent1`, `snmpTrapOID.0 = 1.3.6.1.6.3.1.1.5.2` -> `warmStart`).
- **Seed Randomizes**: `agent1`, `mgr`, `sport`, `req_id`.
- **Expected Findings**: `[("snmp_trap", f"{agent1}|unknown"), ("snmp_trap", f"{agent1}|warmStart")]`.

#### `SNMP-NEG-01`
- **Purpose**: Hard negative for non-trap SNMP PDUs (`GetRequest`, `GetNextRequest`, `GetBulkRequest`, `SetRequest`, `Response`, including `Response` sent TO `dport=162`).
- **Sequence & Timing**: Send all `5` non-trap SNMPv1/v2c PDUs to `dport=161`, plus `GetRequest` and `Response-PDU` to `dport=162` and `Response-PDU` from `sport=162`.
- **Seed Randomizes**: `agent`, `mgr`, `community` in `{"public", "lab"}`.
- **Expected Findings**: `[]`.

#### `SNMP-NEG-02`
- **Purpose**: Hard negative for SNMPv3 (`version == 3`) packets on `UDP/162`.
- **Sequence & Timing**: Send `5` SNMPv3 USM packets to `UDP dport=162`.
- **Seed Randomizes**: `agent`, `mgr`, `msg_id`.
- **Expected Findings**: `[]`.

#### `SNMP-NEG-03`
- **Purpose**: Hard negative for invalid `generic-trap` (`7`), non-standard UDP port (`1162`), and TCP port `162`.
- **Sequence & Timing**: `2` SNMPv1 `Trap-PDU` with `generic-trap=7` on `UDP/162`, `2` valid SNMPv2c traps on `UDP/1162`, and `2` valid SNMPv2c traps over `TCP/162`.
- **Seed Randomizes**: `agent`, `mgr`.
- **Expected Findings**: `[]`.

#### `SNMP-NEG-04`
- **Purpose**: Hard negative for `snaplen`-truncated UDP/162 (`cap_len < l7_end`) and fragmented IPv4/IPv6 UDP/162 traps.
- **Sequence & Timing**: `3` valid SNMPv2c traps truncated at `cap_len = 50` (mid-ASN.1), `3` in IPv4 2-fragment datagrams, `3` in IPv6 Fragment-header datagrams.
- **Seed Randomizes**: `agent4`, `agent6`, `mgr4`, `mgr6`.
- **Expected Findings**: `[]`.

---

### 3.11 `dns_failure` (`DNS`)

#### `DNS-POS-01`
- **Purpose**: Trigger `dns_failure` at exact threshold (`failure_count == 1`) for `NXDOMAIN`, `SERVFAIL`, and `REFUSED` over UDP/53, plus `NXDOMAIN` `medium` (`5`), `qname` normalization, and unique `qdcount == 0` response matching.
- **Sequence & Timing**: IPv4 `C <-> DNS_S`:
  - `1` query `API.Example.TEST.` (`A`) -> `NXDOMAIN` (`low`, key `f"{C}|api.example.test|NXDOMAIN"`).
  - `5` sequential query/response pairs for `Bad.Example.Test.` (`A`, distinct `txid`s) -> `5` `NXDOMAIN` (`medium`, key `f"{C}|bad.example.test|NXDOMAIN"`).
  - `1` query `Fail.Example.Test` (`AAAA`) -> `SERVFAIL` response with `qdcount == 0` on unique `(5-tuple, txid)` (`high`, key `f"{C}|fail.example.test|SERVFAIL"`).
  - `1` query `Deny.Example.Test` (`TXT`) -> `REFUSED` (`high`, key `f"{C}|deny.example.test|REFUSED"`).
- **Seed Randomizes**: `C`, `DNS_S` in `203.0.113.53`, `sport`s, `txid`s, `rtt` in `5..50 ms`.
- **Expected Findings**: `[("dns_failure", f"{C}|api.example.test|NXDOMAIN"), ("dns_failure", f"{C}|bad.example.test|NXDOMAIN"), ("dns_failure", f"{C}|fail.example.test|SERVFAIL"), ("dns_failure", f"{C}|deny.example.test|REFUSED")]`.

#### `DNS-POS-02`
- **Purpose**: Trigger `dns_failure` (`TIMEOUT`, `medium` and `high`) over IPv6 + VLAN with exact `5.000000 s` age threshold and `10.000000 s` non-chaining event grouping.
- **Sequence & Timing**: Nanosecond capture. IPv6 `C6` on `VLAN vid`:
  - `slow.example.test` (`AAAA`): unanswered queries at `t = 0.0, 9.0, 18.0 s` (`[0.0, 9.0]` -> event 1; `[18.0]` -> event 2 since `18.0 - 0.0 > 10.0`).
  - `dead.example.test` (`A`): unanswered queries at `t = 0.0, 10.000000001, 20.000000002 s` (`3` separate events -> `high`).
  - Benign `NOERROR` packet at `t = 25.000000002 s` sets `capture_end_ts` so `dead.example.test` last query age is exact `5.000000000 s` (`>= 5.0 s`) and `slow.example.test` last query age is `7.000000002 s`.
- **Seed Randomizes**: `C6`, `DNS_S6`, `vid`, `sport`s, `txid`s.
- **Expected Findings**: `[("dns_failure", f"{C6}|slow.example.test|TIMEOUT"), ("dns_failure", f"{C6}|dead.example.test|TIMEOUT")]`.

#### `DNS-POS-03`
- **Purpose**: Trigger `dns_failure` via TCP/53 pipelined length-prefixed messages (up to `16` per segment), `10.000000001 s` un-suppressed retry, and backwards timestamp.
- **Sequence & Timing**: Nanosecond capture. IPv4 `C <-> DNS_S`:
  - Over established TCP/53 stream: client sends `1` TCP segment containing `16` length-prefixed queries (`q0..q14` benign `*.example.net`, `q15` = `tcpfail.example.test`). Server responds in `1` TCP segment containing `16` length-prefixed responses (`q0..q14` `NOERROR`, `q15` `SERVFAIL`).
  - Over UDP/53: `C` sends unanswered query for `late.example.test` (`A`) at `t = 0.0`, retries with new `txid` at `t = 10.000000001 s` (`> 10.0 s`, does NOT suppress `t = 0.0`!), receives `NOERROR` at `t = 11.0`, plus a backwards-ts benign packet (`t = 10.5` after `t = 11.0`), ending with benign packet at `t = 16.0`.
- **Seed Randomizes**: `C`, `DNS_S`, ports, `txid`s.
- **Expected Findings**: `[("dns_failure", f"{C}|tcpfail.example.test|SERVFAIL"), ("dns_failure", f"{C}|late.example.test|TIMEOUT")]`.

#### `DNS-POS-04`
- **Purpose**: Verify retry suppression isolation by `qtype` (`(client_ip, qname, qtype)`): answering `AAAA` does not suppress unanswered `A` for the same `qname`.
- **Sequence & Timing**: IPv4 `C <-> DNS_S`: `C` sends unanswered `A` query for `split.example.test` at `t = 0.0`, sends `AAAA` query for `split.example.test` at `t = 1.0` which gets `NOERROR` at `t = 1.05`, capture ends with benign packet at `t = 6.0`.
- **Seed Randomizes**: `C`, `DNS_S`, `sport`s, `txid`s.
- **Expected Findings**: `[("dns_failure", f"{C}|split.example.test|TIMEOUT")]`.

#### `DNS-POS-05`
- **Purpose**: Trigger `dns_failure` when a client sends a DNS query from source port `53` (`sport=53, dport=53`).
- **Sequence & Timing**: IPv4 `C <-> DNS_S` over UDP: `C` sends `1` query (`qr=0, sport=53, dport=53`, `A` for `port53.example.test`) at `t=0.0`; `DNS_S` replies `SERVFAIL` (`qr=1, sport=53, dport=53`, matching `txid` and question) at `t=20 ms`.
- **Expected Findings**: `[("dns_failure", f"{C}|port53.example.test|SERVFAIL")]`.
- **Spec Sentence**: `SPEC.md` §6.2.11 (`dns_failure`, Exact Trigger Rule): *"Query tracking (`qr == 0`, `dport == 53`, `qdcount >= 1`) ... Response matching (`qr == 1`, `sport == 53`)"*.

#### `DNS-POS-06`
- **Purpose**: Trigger `dns_failure` (`TIMEOUT`, `medium`) for a single unanswered query at the exact `5.000000000 s` age boundary.
- **Sequence & Timing**: Nanosecond capture. IPv4 `C <-> DNS_S` over UDP/53: `C` sends `1` unanswered query (`A` for `exact5s.example.test`) at `t=1.000000000 s`, followed by a `NOERROR` lookup (`ok.example.test`) whose response arrives at `t=6.000000000 s` (`capture_end_ts - q.ts == 5.000000000 s` exact).
- **Expected Findings**: `[("dns_failure", f"{C}|exact5s.example.test|TIMEOUT")]`.
- **Spec Sentence**: `SPEC.md` §6.2.11 (`dns_failure`, Exact Trigger Rule — Timeouts) & §6.1.6b: *"Timeouts, at `capture_end_ts`: take the pending, unsuppressed queries that are at least `5.0 s` old, in capture order."*

#### `DNS-NEG-01`
- **Purpose**: Hard negative for `NOERROR` (with answers), `NODATA` (`NOERROR` + `ancount == 0`), `FORMERR` (`rcode=1`), and `NOTIMP` (`rcode=4`), including `FORMERR` suppressing an earlier unanswered query.
- **Sequence & Timing**: IPv4 `C <-> DNS_S`: `ok.example.test` (`NOERROR`, `ancount=1`), `empty.example.test` (`NOERROR`, `ancount=0`), `badfmt.example.test` (unanswered query at `t=0`, retry at `t=2` answered with `FORMERR` at `t=2.1` -> suppresses `t=0`!), `unimp.example.test` (`NOTIMP`), capture ends at `t=8.0`.
- **Seed Randomizes**: `C`, `DNS_S`, `sport`s, `txid`s.
- **Expected Findings**: `[]`.

#### `DNS-NEG-02`
- **Purpose**: Hard negative just below timeout age threshold (`4.999999999 s < 5.0 s` before `capture_end_ts`).
- **Sequence & Timing**: Nanosecond capture. Unanswered query at `t = 1.000000000 s`, last packet in capture at `t = 5.999999999 s` (`age = 4.999999999 s < 5.0 s`).
- **Seed Randomizes**: `C`, `DNS_S`, `qname`, `txid`.
- **Expected Findings**: `[]`.

#### `DNS-NEG-03`
- **Purpose**: Hard negative for answered retries: same `(5-tuple, txid)` retry AND new-`txid`/new-port retry at exact `10.000000000 s` answered late (`NOERROR`).
- **Sequence & Timing**: Nanosecond capture. IPv4 `C <-> DNS_S`:
  - Group 1 (`same.example.test`, `A`): query at `t=0.0`, identical `(5-tuple, txid)` repeat at `t=2.0`, `NOERROR` at `t=15.0`.
  - Group 2 (`retry.example.test`, `A`): unanswered query (`txid1, sport1`) at `t=0.000000000`, retry (`txid2, sport2`) at `t=10.000000000` (exact `10.0 s` inclusive), late `NOERROR` matching `txid2` at `t=25.0`, capture ends at `t=30.0`.
- **Seed Randomizes**: `C`, `DNS_S`, `sport1, sport2`, `txid1, txid2`.
- **Expected Findings**: `[]`.

#### `DNS-NEG-04`
- **Purpose**: Hard negative for mDNS (`5353`, `224.0.0.251`, `ff02::fb`), LLMNR (`5355`, `224.0.0.252`, `ff02::1:3`), and NetBIOS-NS (`137`).
- **Sequence & Timing**: `NXDOMAIN`, `SERVFAIL`, and `> 10 s` unanswered queries on mDNS (IPv4 & IPv6), LLMNR (IPv4 & IPv6), and NetBIOS-NS (`UDP/137`).
- **Seed Randomizes**: `C4`, `C6`, `*.local` names, `txid`s.
- **Expected Findings**: `[]`.

#### `DNS-NEG-05`
- **Purpose**: Hard negative for mid-capture orphaned error responses (no query) and ambiguous `qdcount == 0` responses (`2` pending queries sharing `(5-tuple, txid)`).
- **Sequence & Timing**: IPv4 `C <-> DNS_S`:
  - `3` `SERVFAIL`/`NXDOMAIN`/`REFUSED` responses from `DNS_S:53 -> C:sport_x` with no prior query.
  - At `t = 5.0`, `C` sends `2` queries (`a.example.test` and `b.example.test`) sharing the same `(5-tuple, txid)`, followed at `t = 5.1` by a `qdcount == 0` `SERVFAIL` response (ambiguous -> ignored). Capture ends at `t = 8.0` (`age = 3.0 < 5.0 s`).
- **Seed Randomizes**: `C`, `DNS_S`, `sport_x`, `txid`.
- **Expected Findings**: `[]`.

#### `DNS-NEG-06`
- **Purpose**: Hard negative for DoT (`TCP/853`), DoH (`TCP/443`), truncated UDP/53, fragmented DNS, and the 17th message in a single TCP/53 segment.
- **Sequence & Timing**:
  - `5` `SERVFAIL`-like payloads on `TCP/853` and `TCP/443` (not DNS ports).
  - `5` UDP/53 `SERVFAIL` responses truncated at `cap_len < l7_end`.
  - `5` UDP/53 `SERVFAIL` responses in IPv4/IPv6 fragments.
  - `1` TCP/53 segment with `16` `NOERROR` query/response pairs followed by a `17th` `SERVFAIL` query/response in the same TCP segment (17th ignored per 16-message segment cap).
- **Seed Randomizes**: `C`, `DNS_S`, `txid`s.
- **Expected Findings**: `[]`.

#### `DNS-NEG-07`
- **Purpose**: Hard negative for direction-mismatched DNS packets (`qr=1` sent to `dport=53` from `sport != 53`, and `qr=0` sent from `sport=53` to `dport != 53`).
- **Sequence & Timing**: IPv4 `H1 <-> H2` over UDP: at `t=0.0`, `H1:sport1` sends `1` DNS response (`qr=1, rcode=NOERROR, dport=53`, `A` for `wrongdir.example.test`) to `H2:53`; at `t=0.5`, `H2:53` sends `1` DNS query (`qr=0, sport=53, dport=sport2`, `A` for `replyport.example.test`) to `H1:sport2`; benign UDP packet at `t=7.0 s`.
- **Expected Findings**: `[]`.
- **Spec Sentence**: `SPEC.md` §6.2.11 (`dns_failure`, Exact Trigger Rule): *"Query tracking (`qr == 0`, `dport == 53`, `qdcount >= 1`) ... Response matching (`qr == 1`, `sport == 53`)"*.

---

### 3.12 Mixed Multi-Fault + Background Captures (`MIX`)

#### `MIX-01`
- **Purpose**: Realistic IPv4 enterprise capture mixing `tcp_retransmission`, `dns_failure` (`SERVFAIL`, `NXDOMAIN`), and `snmp_trap` (`linkDown`) with clean background HTTP/TLS, DNS `NOERROR`, and solicited ARP.
- **Sequence & Timing** (`t = 0 .. 20 s`):
  - **Background**: `2` clean TCP bulk flows (`150` segments each, `0` retransmissions, `2` TCP keep-alives, `2` OOO gap-fills); `10` clean UDP/53 `NOERROR` queries; `4` normal solicited ARP request/reply pairs (`rtt < 10 ms`); `2` SNMPv2c `GetRequest`/`Response` on `UDP/161`.
  - **Fault 1**: TCP flow `C1:p1 -> S1:443` with `100` segments + `6` retransmissions (`tcp_retransmission`).
  - **Fault 2**: DNS `C2 -> DNS_S` (`api.example.test` `SERVFAIL` x2, `missing.example.test` `NXDOMAIN` x1).
  - **Fault 3**: SNMPv1 `Trap-PDU` (`ip.src = agent1`, `linkDown`, `community="public"`).
- **Seed Randomizes**: All IPs (disjoint subnets), MACs, ports, `txid`s, background counts (`±20%`), jitter (`±5 ms`).
- **Expected Findings**:
  `[("tcp_retransmission", f"{C1}:{p1}>{S1}:443"), ("dns_failure", f"{C2}|api.example.test|SERVFAIL"), ("dns_failure", f"{C2}|missing.example.test|NXDOMAIN"), ("snmp_trap", f"{agent1}|linkDown")]`.

#### `MIX-02`
- **Purpose**: Multi-fault L2/VLAN/ARP incident mixing bidirectional ARP MITM spoofing (with secondary `arp_duplicate_ip` and `arp_gratuitous`), `vlan_double_tag`, and `vlan_reserved_id` alongside a benign router-on-a-stick and clean TCP/DNS traffic.
- **Sequence & Timing** (`t = 0 .. 15 s`):
  - **Background**: Router `MAC_R` doing benign router-on-a-stick (`VLAN 10` ARP `ip_r1`, `VLAN 20` ARP `ip_r2`, forwarding `ip_wan` onto `10` & `20`); `2` clean single-tagged `VLAN 10` TCP flows + `5` `NOERROR` DNS lookups.
  - **Fault 1 (ARP MITM + GARP)**: On `VLAN 30`, `MAC_A` claims `ip_a`, `MAC_B` claims `ip_b`; `MAC_M` sends `6` GARP replies (`3` for `ip_a`, `3` for `ip_b`) in `2.0 s` (`arp_spoofing`, `arp_gratuitous`), then `MAC_A` and `MAC_B` reclaim (`arp_duplicate_ip`).
  - **Fault 2 (VLAN)**: Using dedicated MACs `MAC_D1, MAC_D2` and IPs `ip_d1, ip_d2` (disjoint from background), `3` `0x8100(v1)>0x8100(v2)` frames (`vlan_double_tag`, `v1,v2 in 100..200`) and `2` `0x88A8(4095)>0x8100(v1)` frames (`vlan_reserved_id`).
- **Seed Randomizes**: All IPs, MACs, `v1, v2`, ports, jitter.
- **Expected Findings**:
  `[("arp_spoofing", MAC_M), ("arp_gratuitous", MAC_M), ("arp_duplicate_ip", ip_a), ("arp_duplicate_ip", ip_b), ("vlan_double_tag", f"{v1}>{v2}"), ("vlan_reserved_id", "4095")]`.

#### `MIX-03`
- **Purpose**: Dual-stack capture combining IPv6 `tcp_zero_window`, IPv6 `tcp_rst_storm`, IPv6 `dns_failure` (`TIMEOUT`), and IPv6 `snmp_trap` (`InformRequest`) with backwards timestamps and port-mirrored benign TCP background.
- **Sequence & Timing** (`t = 0 .. 15 s`):
  - **Background**: Clean IPv4 and IPv6 TCP flows with port-mirrored copies (`<= 1 ms` apart), `1` transient `< 50 ms` zero-window recovery, `5` `NOERROR` DNSv6 queries, `2` backwards timestamps on benign packets.
  - **Fault 1**: IPv6 TCP flow `S1:443 -> C1:p1` `window=0` unrecovered from `t=2.0` to `t=15.0` (`tcp_zero_window`).
  - **Fault 2**: IPv6 host `C2` sends `25` `RST`s over `3.0 s` (`tcp_rst_storm`).
  - **Fault 3**: IPv6 host `C3` sends `1` unanswered `AAAA` query for `stale.example.test` at `t=1.0` (`TIMEOUT`).
  - **Fault 4**: IPv6 agent `agent6` sends `1` SNMPv2c `InformRequest` (`linkUp`) to `UDP/162` (`snmp_trap`).
- **Seed Randomizes**: All IPv6/IPv4 addresses, MACs, ports, `txid`s, jitter.
- **Expected Findings**:
  `[("tcp_zero_window", f"[{S1}]:443>[{C1}]:{p1}"), ("tcp_rst_storm", C2), ("dns_failure", f"{C3}|stale.example.test|TIMEOUT"), ("snmp_trap", f"{agent6}|linkUp")]`.

---

### 3.13 Pure Benign Captures (`BEN`)

#### `BEN-01`
- **Purpose**: Pure benign dual-stack enterprise capture (`expected_findings: []`).
- **Sequence & Timing**: Clean IPv4 + IPv6 TCP flows (with handshakes, `2` keep-alives, OOO gap-fill, `2` isolated retransmissions `< 3`, `1` transient `< 50 ms` `window=0`, `4` scattered `RST`s across `20 s`), UDP/53 & TCP/53 `NOERROR`/`NODATA` DNS + mDNS/LLMNR, solicited ARP + `2` boot GARPs, SNMPv2c Get/Response + SNMPv3.
- **Seed Randomizes**: All IPs, MACs, ports, `txid`s, jitter.
- **Expected Findings**: `[]`.

#### `BEN-02`
- **Purpose**: Pure benign trunked L2/L3 network capture (`expected_findings: []`).
- **Sequence & Timing**: Router-on-a-stick forwarding external IPv4 onto `VLAN 10` & `VLAN 20` (with interface ARPs on both), 802.1ad QinQ `0x88A8>0x8100` frames, `VID=0` priority-tagged frames, `VID=1` & `VID=4094` frames, LLDP multi-VLAN frames, one-way VRRP MAC failover (`A -> B`), and HA keepalive GARPs spaced `3.0 s` apart.
- **Seed Randomizes**: All IPs, MACs, VLANs in `2..4093`, jitter.
- **Expected Findings**: `[]`.

#### `BEN-03`
- **Purpose**: Pure benign capture exercising hostile capture artifacts (`expected_findings: []`).
- **Sequence & Timing**: Port-mirrored benign TCP burst (`<= 2 ms` copies including `10` mirrored `RST`s and `1` mirrored `window=0` recovering in `20 ms`), backwards timestamps across benign flows, `snaplen`-truncated frames (`cap_len = 10` Eth `< 14`, `cap_len = 30` IPv4 `< 34`, `cap_len = 46` TCP `< 54`, truncated DNS query/response pairs and orphaned `SERVFAIL` responses `< l7_end`, truncated SNMP `Trap-PDU`), and fragmented IPv4/IPv6 packets (`MF=1`/`frag_offset>0`, IPv6 `nh=44` `M=1`/`frag_offset>0`) carrying repeated TCP/UDP payloads.
- **Seed Randomizes**: All IPs, MACs, ports, backward offsets, jitter.
- **Expected Findings**: `[]`.

---

## 4. Traceability Table

Every rule, threshold, look-alike, and boundary in [SPEC.md](SPEC.md) Section 6 is mapped below.

### 4.1 Global Rules (Section 6.1)

| Spec Ref | Rule / Boundary / Edge Case | Scenario IDs | Status |
| --- | --- | --- | --- |
| 6.1.1 | IPv4 dotted-quad & RFC 5952 IPv6 (`[ip]:port` vs bare `ip`) | `RETRANS-POS-02`, `ZW-POS-02`, `RST-POS-02`, `SNMP-POS-02`, `DNS-POS-02` | Covered |
| 6.1.1 | Lowercase colon-separated MAC, DNS lowercase & strip trailing `.` | `ARPDUP-POS-01`, `DNS-POS-01`, `MIX-02` | Covered |
| 6.1.1 | VID `0` omitted from `vlan_ctx`; at most one finding per `(type, key)` | `DTAG-POS-02`, `VMIS-POS-04`, `VMIS-NEG-04`, `MIX-01` | Covered |
| 6.1.2 | `snaplen`: Eth `< 14`, 802.1Q `< 18`, 2-tag `< 22` | `BEN-03`, `VRES-NEG-03`, `DTAG-NEG-04` | Covered |
| 6.1.2 | `snaplen`: IPv4/IPv6 header, TCP `< l4+20`, UDP `< l4+8`, ARP `< l3+28` | `RETRANS-NEG-11`, `ARPDUP-NEG-05`, `SNMP-NEG-04`, `BEN-03` | Covered |
| 6.1.2 | `snaplen`: `tcp_payload_len` from IP len participates in TCP detectors | `RETRANS-POS-05`, `ZW-POS-05` | Covered |
| 6.1.2 | `snaplen`: L7 DNS/SNMP skipped when `cap_len < l7_end` | `SNMP-NEG-04`, `DNS-NEG-06`, `BEN-03` | Covered |
| 6.1.3 | IPv4 (`frag_offset>0` or `MF=1`) & IPv6 (`nh=44`, `frag_offset>0` or `M=1`) excluded | `RETRANS-NEG-10`, `RST-NEG-06`, `SNMP-NEG-04`, `DNS-NEG-06`, `BEN-03` | Covered |
| 6.1.3 | IPv6 atomic fragment (`nh=44, frag_offset=0, M=0`) NOT excluded | `RETRANS-POS-02` | Covered |
| 6.1.4 | Backwards timestamps clamped to `effective_ts` in all detectors | `RETRANS-POS-06`, `ZW-POS-05`, `RST-POS-03`, `GARP-POS-03`, `DNS-POS-03`, `BEN-03` | Covered |
| 6.1.5 | Mid-capture start (no handshake), repeated SYN keeps state | `RETRANS-POS-01`, `RETRANS-POS-03`, `ZW-POS-03` | Covered |
| 6.1.5 | Bare SYN new ISN clears both dirs & discards ZW; SYN-ACK new ISN clears own dir | `RETRANS-NEG-06`, `RETRANS-NEG-12`, `RETRANS-POS-03`, `ZW-NEG-05` | Covered |
| 6.1.6 | Port-mirroring guard (`<= 2 ms` vs `> 2 ms`, chain of 3 copies, IPv6 hlim) | `RETRANS-NEG-05`, `RETRANS-POS-07`, `ZW-NEG-04`, `RST-NEG-05`, `BEN-03` | Covered |
| 6.1.6a | Max 2 complete tags (`0x8100`, `0x88a8`); 3rd tag ignored; incomplete tag blocks L3+ | `DTAG-POS-03`, `DTAG-NEG-04`, `VRES-NEG-02`, `VRES-NEG-03`, `VMIS-NEG-05` | Covered |
| 6.1.6b | Inclusive integer-ns boundaries & earliest-window tie-breaking | `RST-POS-01`, `RST-NEG-02`, `GARP-POS-01`, `GARP-NEG-02`, `DNS-POS-02`, `DNS-NEG-03` | Covered |
| 7.2 | State-limit overflow (`50,000` connections, `128` intervals, etc.) | — | Not covered (tested separately per SPEC §7.2) |

### 4.2 Detector Rules, Thresholds, Look-Alikes, and Boundaries (Section 6.2)

| Type | Rule / Threshold / Look-Alike / Blind Spot | Scenario IDs | Status |
| --- | --- | --- | --- |
| `tcp_retransmission` | Trigger `retrans >= 3` AND `rate >= 0.01` (exact `3/300`); `< 3` (`2/10`) and `< 0.01` (`3/301`) | `RETRANS-POS-01`, `RETRANS-NEG-01`, `RETRANS-NEG-02` | Covered |
| `tcp_retransmission` | Sub-range containment, merged OOO intervals, SYN-with-payload, wraparound | `RETRANS-POS-02`, `RETRANS-POS-03`, `RETRANS-POS-04` | Covered |
| `tcp_retransmission` | Look-alikes: keep-alives, OOO fill, mirror `<= 2 ms`, 4-tuple reuse, ZWP, `len==0` | `RETRANS-NEG-03..08` | Covered |
| `tcp_retransmission` | Blind spot: partial-overlap / coalesced retransmission | `RETRANS-NEG-09` | Covered |
| `tcp_retransmission` | First segment of 1 byte; repeats at the left edge and between gaps; full or `FIN` segments that resemble probes; probes below `max_seq_end` | `RETRANS-POS-08..12`, `RETRANS-NEG-13` | Covered |
| `tcp_zero_window` | Trigger `count >= 2` OR `max_duration_s >= 0.1`; below (`0.099999999 s`, `< 0.1 s` tail) | `ZW-POS-01`, `ZW-POS-02`, `ZW-NEG-01`, `ZW-NEG-02` | Covered |
| `tcp_zero_window` | End-of-capture `unrecovered_at_end`, closed by `RST`, `SYN`/`RST` `window=0` ignored | `ZW-POS-03`, `ZW-POS-04`, `ZW-NEG-03` | Covered |
| `tcp_zero_window` | Mirror guard & new-connection discard | `ZW-NEG-04`, `ZW-NEG-05` | Covered |
| `tcp_rst_storm` | Trigger `peak_10s >= 20` (exact `20` in `10.0 s`); below (`19`, `20` in `10.000000001 s`) | `RST-POS-01`, `RST-NEG-01`, `RST-NEG-02` | Covered |
| `tcp_rst_storm` | Multi-port IPv6, `>= 100` in 10s, `total >= 200`, spread-out, multi-IP, mirror guard | `RST-POS-02..04`, `RST-NEG-03..05` | Covered |
| `tcp_rst_storm` | Blind spot: distributed multi-IP RST burst | `RST-NEG-04` | Covered |
| `arp_duplicate_ip` | Trigger `alternation >= 1` (`A->B->A`); 3 MACs (`high`); `>= 5` alternations (`high`) | `ARPDUP-POS-01..03` | Covered |
| `arp_duplicate_ip` | Look-alikes: `A->A->B->B`, cross-VLAN same IP, `0.0.0.0` probes, `00:`/`ff:` `hwsrc` | `ARPDUP-NEG-01..04` | Covered |
| `arp_gratuitous` | Trigger `peak_10s >= 5` (exact `5` in `10.0 s`); below (`4`, `5` in `10.000000001 s`) | `GARP-POS-01`, `GARP-NEG-01`, `GARP-NEG-02` | Covered |
| `arp_gratuitous` | Multi-VIP failover (`opcode=2`), `>= 20` flood, boot GARPs + HA `3 s`, probes, normal ARP | `GARP-POS-02`, `GARP-POS-03`, `GARP-NEG-03..05` | Covered |
| `arp_spoofing` | Trigger `contested >= 2` AND `unsolicited >= 3`; below (`1` IP, `2` unsolicited) | `ARPSPOOF-POS-01`, `ARPSPOOF-NEG-01`, `ARPSPOOF-NEG-02` | Covered |
| `arp_spoofing` | Secondary `arp_duplicate_ip` (`A->M->A`) vs none (`A->M`); secondary `arp_gratuitous` | `ARPSPOOF-POS-01..03`, `MIX-02` | Covered |
| `arp_spoofing` | `2.0 s` request window (`<= 2.0 s` vs `> 2.0 s`), broadcast `eth.dst`, probe reply, proxy-ARP, cross-VLAN | `ARPSPOOF-POS-04`, `ARPSPOOF-POS-05`, `ARPSPOOF-NEG-03..05` | Covered |
| `arp_spoofing` | Blind spot: single-IP spoofing (`contested_ips_count == 1`) / silent victim | `ARPSPOOF-NEG-01` | Covered |
| `arp_spoofing` | Three replies at exactly `2.0 s`; `psrc` and `hwsrc` halves of the request match separately | `ARPSPOOF-NEG-06`, `ARPSPOOF-NEG-07` | Covered |
| `vlan_double_tag` | Trigger `frame_count >= 1` (`0x8100>0x8100`), `0>v2`, 3-tag & 22B cap, `v1>4095` | `DTAG-POS-01..04` | Covered |
| `vlan_double_tag` | Look-alikes: `0x88A8>0x8100`, `0x88A8>0x88A8`, `0x8100>0x88A8`, single tag, `21` B cap | `DTAG-NEG-01..04` | Covered |
| `vlan_mismatch` | Trigger `overlapping >= 1` AND (`arp_overlap` OR `interface_vlan_count < 2`); `>= 3` VLANs | `VMIS-POS-01..04` | Covered |
| `vlan_mismatch` | Look-alikes: router-on-a-stick, `0` overlap, pure L2 (LLDP), `0.0.0.0`/`::`, `hwsrc != eth.src` | `VMIS-NEG-01..05` | Covered |
| `vlan_mismatch` | Blind spot: IPv6-only router-on-a-stick false positive (no ARP interface IPs) | — | Not covered (known FP blind spot per SPEC §6.2.8) |
| `vlan_reserved_id` | Trigger `frame_count >= 1` (`VID=4095` in `0x8100`/`0x88A8`); `VID=0,1,4094`, 3rd tag, truncated | `VRES-POS-01..03`, `VRES-NEG-01..03` | Covered |
| `snmp_trap` | Trigger `trap_count >= 1`: v1 generic & enterprise (`ip.src` vs `agent-addr`), v2c Trap & Inform, missing OID -> `unknown` | `SNMP-POS-01..03` | Covered |
| `snmp_trap` | Look-alikes: Get/GetNext/GetBulk/Set/Response, SNMPv3, `generic-trap=7`, non-162/TCP, truncated/frag | `SNMP-NEG-01..04` | Covered |
| `dns_failure` | Trigger `failure_count >= 1`: `NXDOMAIN`/`SERVFAIL`/`REFUSED`, `qdcount=0`, normalization, TCP/53 (16-msg cap) | `DNS-POS-01`, `DNS-POS-03`, `DNS-NEG-06` | Covered |
| `dns_failure` | `TIMEOUT` (`>= 5.0 s` vs `< 5.0 s`), `10.0 s` non-chaining grouping, `qtype` isolation, retry suppression (`<= 10.0 s` vs `> 10.0 s`) | `DNS-POS-02..04`, `DNS-NEG-02`, `DNS-NEG-03` | Covered |
| `dns_failure` | Look-alikes: `NOERROR`/`NODATA`/`FORMERR`/`NOTIMP`, mDNS/LLMNR/NetBIOS-NS, orphaned/ambiguous, DoT/DoH | `DNS-NEG-01`, `DNS-NEG-04..06` | Covered |
| `dns_failure` | Client port 53, query exactly `5.0 s` old, wrong-direction messages | `DNS-POS-05`, `DNS-POS-06`, `DNS-NEG-07` | Covered |

---

## 5. Remaining Ambiguities in SPEC Section 6

All of them have been settled since. The readings that count are in `SPEC.md` section 13.2.

1. **Sections 6.1.5 & 6.2.2 — Direction scope of zero-window discard on bare `SYN`**:
   - *Reading A*: A bare `SYN` (`SYN=1, ACK=0`) with a new ISN starts a new connection on the 4-tuple and discards open zero-window episodes in **both** directions (symmetric with clearing sequence state in both directions and `RST` closing both directions).
   - *Reading B*: It discards an open zero-window episode **only** in the bare `SYN`'s own direction, leaving an open episode in the reverse direction until a `SYN-ACK` or `RST` arrives.
   - *(Mitigation in plan: `ZW-NEG-05` puts the zero-window packet and the bare `SYN` in the same direction so both readings agree.)*

2. **Sections 6.1.5 & 6.2.2 — Whether a `SYN-ACK` with a new ISN discards an open zero-window episode**:
   - *Reading A*: Only a bare `SYN` ("starts a **new connection**") triggers the zero-window discard rule; a `SYN-ACK` with a new ISN clears sequence state in its own direction only and leaves any open zero-window episode intact.
   - *Reading B*: A `SYN-ACK` with a new ISN also resets direction state including discarding any open zero-window episode in its own direction.

3. **Sections 6.1.2 & 6.1.6a — Incomplete second VLAN tag and VLAN detectors**:
   - *Reading A*: Per 6.1.6a ("only complete ones: the first needs 18 captured Ethernet bytes and the second 22... its first two tags are still inspected by the VLAN detectors"), if `cap_len` is `18..21` with `0x8100(4095)>0x8100(20)`, the complete first tag still triggers `vlan_reserved_id` while the incomplete second tag is ignored.
   - *Reading B*: Per 6.1.2 ("skip the frame for all L2+ detectors"), any truncated Ethernet/VLAN header skips all VLAN detectors on that frame.
   - *(Mitigation in plan: `VRES-NEG-03` tests `cap_len=17` and `cap_len=21` where the `4095` tag itself is incomplete, avoiding `cap_len=18..21` on a complete `4095` tag followed by a 2nd tag.)*

4. **Section 6.2.1 — Keep-alive check before any normal payload segment is seen**:
   - *Reading A*: Until a payload-bearing segment initializes `max_seq_end` in a direction, `max_seq_end` is `None`, so an initial 1-byte TCP keep-alive (`ACK=1, tcp_payload_len=1`) initializes the direction (`data_segments = 1`) rather than being skipped.
   - *Reading B*: A preceding bare `SYN` (or `SYN-ACK`) initializes `max_seq_end = isn + 1`, so an immediate 1-byte keep-alive with `seq == isn` is treated as `max_seq_end - 1` and skipped.

5. **Section 6.2.5 — `arp_gratuitous` handling of zero/broadcast `arp.hwsrc`**:
   - *Reading A*: Section 6.2.5 omits the `hwsrc in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}` exclusion present in 6.2.4 and 6.2.6, so `>= 5` GARPs with `hwsrc = 00:00:00:00:00:00` in `10 s` trigger `arp_gratuitous`.
   - *Reading B*: The invalid-`hwsrc` filter applies across all ARP detectors, ignoring `00:00:00:00:00:00` and `ff:ff:ff:ff:ff:ff`.

6. **Section 6.2.6 — Whether GARP requests (`opcode == 1, psrc == pdst != 0.0.0.0`) enter the 2.0 s request index**:
   - *Reading A*: Every valid `opcode == 1` ARP packet (including GARP requests) enters the `2.0 s` request index, so a subsequent reply (`psrc == req.pdst, hwdst == req.hwsrc`) from another MAC can match Rule 2 as solicited.
   - *Reading B*: Only non-gratuitous ARP requests (`psrc != pdst`) and RFC 5227 probes (`psrc == 0.0.0.0`) enter the request index.

7. **Section 6.2.8 — Scope of "used in no other `vlan_ctx`" for `interface_vlan_count`**:
   - *Reading A*: Uniqueness of an ARP `psrc` is checked against `vlans_for_ip[psrc]` (all ARP, IPv4, and IPv6 traffic from `mac`).
   - *Reading B*: Uniqueness is checked only against `arp_vlans_for_ip[psrc]` (other ARP claims from `mac`).

8. **Section 6.2.11 — Multicast mDNS/LLMNR IP exclusion on port 53**:
   - *Reading A*: Packets to/from `224.0.0.251`, `ff02::fb`, `224.0.0.252`, or `ff02::1:3` are excluded even if sent on UDP/TCP port `53`.
   - *Reading B*: Those multicast addresses are listed alongside ports `5353` and `5355` as protocol identifiers for mDNS/LLMNR, and only ports `5353`/`5355`/`137` (implicitly outside port `53`) are excluded.
