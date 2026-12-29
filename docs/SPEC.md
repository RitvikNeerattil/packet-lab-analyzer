# Packet Lab Analyzer — Product and Technical Specification

## 1. Overview

Packet Lab Analyzer is a web application that accepts a packet capture (`pcap` or `pcapng`), extracts traffic summaries and deterministic network anomaly findings inside an isolated parser sandbox, and produces plain-English explanations and troubleshooting guidance through a pseudonymized LLM layer with a rule-based fallback.

### 1.1 Goals

- Provide rapid, browser-based triage of small-to-medium packet captures (up to 50 MB and 1,000,000 packets by default).
- Present protocol breakdowns, top talkers, L4 conversations, and a time-bucketed traffic timeline.
- Detect 11 specific L2–L7 network anomalies using deterministic, reproducible rules.
- Generate plain-English explanations and actionable troubleshooting steps from structured findings without exposing raw payloads or unredacted network identifiers to external LLM providers.
- Enforce strict isolation between untrusted capture parsing, persistent storage, and outbound LLM requests.

### 1.2 Non-Goals

- **Not an IDS/IPS**: Does not perform signature matching, malware detection, or real-time alerting.
- **No live capture**: Does not attach to network interfaces or sniff live traffic.
- **No payload reconstruction**: Does not reassemble TCP byte streams for application inspection, HTTP body viewing, or file carving.
- **No decryption**: Does not decrypt TLS, SSH, IPsec, or SNMPv3 traffic, and does not accept TLS keylogs or private keys.
- **No user accounts or multi-tenant RBAC**: Access to an analysis is governed solely by an unguessable capability ID and a per-analysis delete token.

---

## 2. Personas and User Stories

### 2.1 Personas

1. **Network / Systems Administrator**: Investigates application slowness, intermittent disconnects, VLAN misconfigurations, or DNS outages from captures taken on servers or switch mirror ports.
2. **Security / SOC Analyst (Triage)**: Checks captures for ARP spoofing, RST storms, VLAN hopping attempts, or unencrypted SNMP traps using default community strings.
3. **Lab / Networking Student**: Uploads small captures from home labs or virtual topologies to understand protocol behavior and verify why a connection failed.

### 2.2 User Stories and Acceptance Criteria

#### US-1: Upload and Triage a Capture
- **As a** Network Administrator, **I want to** upload a `.pcap` or `.pcapng` file and track analysis progress **so that** I can inspect traffic breakdowns and anomalies without installing desktop tools.
- **Acceptance Criteria**:
  - Uploading a valid capture up to the configured size limit returns an unguessable capability URL and begins asynchronous processing.
  - The UI polls job status approximately once per second and displays the current stage and completion percentage.
  - Once complete, the UI displays summary metrics, protocol breakdown, top talkers, conversations, timeline buckets, findings, and plain-English explanations.
  - The raw uploaded file is deleted from disk immediately when the job reaches `done` or `failed`.

#### US-2: Privacy-Preserving Explanation
- **As a** Security Analyst, **I want** explanations generated strictly from pseudonymized structured findings **so that** packet payloads, internal IP addresses, MAC addresses, and DNS names are not leaked to third-party LLM APIs.
- **Acceptance Criteria**:
  - Only structured finding summaries with `HOST_n`, `MAC_n`, and `NAME_n` pseudonyms are transmitted to the configured LLM provider.
  - Raw packet payloads and SNMP community strings never leave the parser or enter the database.
  - If no LLM API key is configured or the provider fails, the analysis still completes in `done` state using deterministic rule-based explanations.

#### US-3: Capability-Based Access and Manual Deletion
- **As a** user without an account, **I want** my recent analyses remembered in my browser and the ability to delete an analysis immediately **so that** my work stays private on shared deployments.
- **Acceptance Criteria**:
  - No server-side endpoint lists analyses.
  - The browser stores `{ id, filename, created_at, expires_at, delete_token }` in `localStorage`.
  - Clicking Delete sends `DELETE /api/v1/analyses/{id}` with the `X-Delete-Token` header and removes the record from Postgres, Redis cache, and `localStorage`.

#### US-4: Explore Synthetic Demos
- **As a** new user, **I want to** run built-in synthetic demo captures **so that** I can evaluate the analyzer without supplying my own capture file.
- **Acceptance Criteria**:
  - Demo captures use only RFC-reserved documentation addresses, MACs, and domain names.
  - Selecting a demo triggers an analysis through the standard pipeline and opens the result view.

---

## 3. Fixed Architecture Decisions

These decisions are fixed constraints for implementation:

```mermaid
flowchart LR
    UI["React + Vite + TS UI"] -->|HTTPS / REST + Poll ~1s| API["FastAPI API"]
    API -->|Enqueue Job JSON| Redis["Redis + RQ"]
    API -->|Store / Read Metadata & Results| PG["Postgres"]
    API -->|Write Raw Upload| Vol["Shared Upload Volume"]
    Redis -->|Parse Job| RQ_P["Parse Worker"]
    RQ_P -->|Open read-only, then delete| Vol
    RQ_P -->|Unix socket: one read-only file descriptor| Parser["Parser Container (No Network, RO Rootfs, Non-Root, No Caps)"]
    Redis -->|Explainer Job| Explainer["Explainer Worker (Internet Egress, No Upload Access)"]
    Explainer -->|Pseudonymized Findings| LLM["Anthropic / OpenAI-Compatible / Gemini API"]
    Explainer -->|Read/Write Cached Explanations| PG
```

1. **Stack**: FastAPI (Python) backend API, PostgreSQL database, Redis + RQ using JSON serialization (`JSONSerializer`, never `pickle`), React + Vite + TypeScript frontend, orchestrated via Docker Compose.
2. **Isolated Parser Container (`parser`)**:
   - Runs with **no network access** (`network_mode: none`), no secrets/env credentials, read-only root filesystem, all Linux capabilities dropped (`cap_drop: ALL`), non-root UID/GID, and container memory/PID limits.
   - Reached solely via a Unix domain socket on a volume that holds nothing else. It has **no access to the upload volume**: the worker opens the capture and passes one read-only file descriptor over the socket.
   - Executes each parse job in a dedicated child process enforcing OS `rlimits` (address space / CPU / file descriptors) and a hard wall-clock timeout (default `120 s`).
   - Parsing engine is Python: `scapy` for reading `pcap`/`pcapng` containers and decoding DNS/SNMP payloads; bounded `struct`-based decoders for L2–L4 headers.
3. **Isolated Explainer Worker (`explainer`)**:
   - Has outbound internet egress to reach LLM providers, and **zero filesystem access** to the raw upload volume.
   - Receives only structured findings. Before outbound transmission, replaces all IP addresses (`HOST_1`, `HOST_2`, ...), MAC addresses (`MAC_1`, `MAC_2`, ...), and DNS names (`NAME_1`, `NAME_2`, ...) with sequential pseudonyms, then maps pseudonyms back to the original strings in the stored explanation. No attacker-controlled raw string reaches the LLM.
   - Supports pluggable providers: Anthropic, OpenAI-compatible, and Gemini. Caches explanations by normalized finding structure; falls back cleanly to deterministic rule-based text when no API key is configured or on any provider error/timeout.
4. **Data Lifecycle**:
   - Raw capture files are deleted as soon as parsing ends, whether it succeeded or failed, and always before a terminal state (`done` or `failed`) is recorded.
   - Analysis metadata and results auto-delete after `RETENTION_DAYS` (default `7`).
5. **Access Control and Limits**:
   - No user accounts. Each analysis uses an unguessable capability `id` (128 bits from a CSPRNG, encoded as 32 lowercase hex characters) and a separate `delete_token` returned once at creation.
   - No server-side analysis listing endpoint. Browser `localStorage` maintains recent analyses.
   - Optional deployment-wide `ACCESS_KEY` (`X-Access-Key` header) for private instances.
   - Per-IP upload rate limiting enforced at the API layer.
   - Configurable default limits: `50 MB` (`52,428,800` bytes) max file size, `1,000,000` max packets, `120 s` max wall-clock parse time.

---

## 4. Functional Requirements

| ID | Requirement | Verification Criteria |
| --- | --- | --- |
| FR-1 | Accept `pcap` (microsecond and nanosecond magic `0xa1b2c3d4`, `0xd4c3b2a1`, `0xa1b23c4d`, `0x4d3cb2a1`) and `pcapng` (`0x0a0d0d0a`) files via `POST /api/v1/analyses`. | Valid `pcap`/`pcapng` returns `202`; non-matching magic bytes return `415`. |
| FR-2 | Enforce configurable upload size limit (default `52,428,800` bytes), packet limit (default `1,000,000` packets), and parse wall-clock timeout (default `120 s`). | Oversized upload returns `413`; captures exceeding the packet limit are analysed up to the limit and marked truncated (Section 4.1); parse exceeding timeout transitions to `failed` with `PARSE_TIMEOUT`. |
| FR-3 | Compute capture summary: packet count, wire byte count, capture duration, first/last timestamp, link-layer types, and timestamp anomaly count. | Summary matches ground-truth counts on reference captures. |
| FR-4 | Compute protocol breakdown (L2/L3/L4/detected L7 packet and byte counts + share). | Protocol totals reconcile with packet/wire-byte counts within truncation bounds. |
| FR-5 | Compute top talkers (by IP) and top L4 conversations (by 5-tuple), capped per Section 7. | Sorted descending by wire bytes; truncation flags set when distinct count exceeds cap. |
| FR-6 | Compute time-bucketed traffic and anomaly timeline (up to `120` buckets). | Bucket counts sum to total parsed packets; anomaly counts match finding timestamps. |
| FR-7 | Execute all 11 detectors defined in Section 6 and emit at most one finding per distinct `(type, key)` pair. | Exact match on `(type, key)` against synthetic ground-truth suite. |
| FR-8 | Pseudonymize IPs, MACs, and DNS names to `HOST_n`, `MAC_n`, `NAME_n` prior to LLM calls and restore them in the final explanation. | Outbound LLM HTTP mock captures contain zero real IPs, MACs, or DNS names; stored explanation contains original identifiers. |
| FR-9 | Support Anthropic, OpenAI-compatible, and Gemini providers via configuration, cache results by normalized finding signature, and fall back to rule-based text if unconfigured or on failure. | Disabling API key or injecting HTTP 500/timeout produces `done` state with `explanation.source = "rule_based"`. |
| FR-10 | Delete raw capture file immediately upon reaching `done` or `failed`. | Upload directory contains zero capture files for any terminal job. |
| FR-11 | Support immediate manual deletion via `DELETE /api/v1/analyses/{id}` with `X-Delete-Token` header, and scheduled expiration after `RETENTION_DAYS` (default `7`). | Valid token deletes DB/cache rows and returns `204`; invalid token returns `403`; expired jobs return `410` (or `404` after purge). |
| FR-12 | Provide built-in synthetic demo listing (`GET /api/v1/demos`) and execution (`POST /api/v1/demos/{name}`). | Demo runs complete end-to-end without uploading a file. |
| FR-13 | Enforce optional `ACCESS_KEY` (`X-Access-Key`) when configured, and per-IP upload rate limiting. | Missing/wrong access key returns `401`; excess uploads return `429` with `Retry-After`. |

### 4.1 Packet Limit Behavior
When a capture contains more than `MAX_PACKETS` (default `1,000,000`) packets, the parser stops reading after packet `1,000,000`, sets `summary.packets_truncated = true`, and continues to detection and explanation on the first `1,000,000` packets. This ensures bounded memory and predictable completion for large valid captures while disclosing truncation to the user.

---

## 5. Non-Functional Requirements

### 5.1 Security
- **NFR-SEC-1**: The `parser` container shall have no network interfaces other than loopback (`lo`), read-only root filesystem, dropped Linux capabilities, non-root user execution, memory limit (default `1200 MB`), and PID limit (default `64`).
- **NFR-SEC-2**: Each parse job runs in a fresh child process (a new program image, not a bare fork) with `RLIMIT_AS` (default `1 GB`), `RLIMIT_CPU` (default `120 s`), and a parent-enforced wall-clock kill timeout (`120 s` default).
- **NFR-SEC-3**: RQ workers shall use `JSONSerializer` exclusively; `pickle` deserialization is forbidden.
- **NFR-SEC-4**: SNMP community strings are treated as credentials and shall never be persisted to disk/DB, emitted in API responses, logged, or passed to the LLM.
- **NFR-SEC-5**: Frontend rendering shall rely on standard React text binding (no `dangerouslySetInnerHTML`) to prevent XSS from mapped-back DNS names or filenames.

### 5.2 Privacy
- **NFR-PRIV-1**: Raw captures are deleted immediately upon terminal state (`done` or `failed`) and never backed up or logged.
- **NFR-PRIV-2**: Raw packet payloads are never stored in Postgres, Redis, or logs, and never sent to the `explainer` worker.
- **NFR-PRIV-3**: No server-side listing of past analyses exists; user history resides solely in browser `localStorage`.

### 5.3 Performance
- **NFR-PERF-1**: Parsing and detection of `1,000,000` packets completes within the `120 s` default wall-clock budget using bounded streaming state.
- **NFR-PERF-2**: `GET /api/v1/analyses/{id}` polling responds in `< 50 ms` p95 under normal single-node load by reading lightweight status state from Postgres/Redis.
- **NFR-PERF-3**: Serialized result JSON size is bounded under `2 MB` via explicit section caps (Section 7).

### 5.4 Accessibility and Responsiveness
- **NFR-ACC-1**: The web UI shall conform to **WCAG 2.2 Level AA**, including keyboard-only navigation for all controls, visible focus indicators, semantic landmarks, minimum `4.5:1` text contrast (`3:1` for graphical elements/focus rings), and `aria-live="polite"` announcements for job stage changes.
- **NFR-ACC-2**: Severity indicators and chart series shall never rely on color alone (always paired with text labels, icons, or patterns), and charts shall provide accessible data tables or text summaries.
- **NFR-RESP-1**: All pages and visualizations shall render cleanly without horizontal page-level overflow from **`360 px`** mobile viewports through desktop (`>= 1280 px`), using responsive grids and horizontally scrollable data tables where needed.

---

## 6. Detection Contract

This section defines the normative contract between the **detector implementation** and the **synthetic test-suite generator**. Both engineers must adhere strictly to every rule, threshold, canonical formatting convention, and edge-case rule below.

### 6.1 Global Canonicalization and Edge-Case Rules

#### 6.1.1 Canonical String Formatting
- **IPv4**: Dotted-quad without leading zeros (e.g. `192.0.2.10`).
- **IPv6**: Lowercase RFC 5952 compressed form (e.g. `2001:db8::1`). When combined with a port in a flow key, enclose in square brackets: `[2001:db8::1]:443`.
- **MAC address**: Lowercase colon-separated 6-octet hex (e.g. `00:00:5e:00:53:01`).
- **VLAN ID (`vid`)**: 12-bit integer `0..4095`. VID `0` is a priority tag and is left out of `vlan_ctx` (6.1.6a).
- **DNS query name (`qname`)**: ASCII/punycode lowercased with any single trailing dot stripped (e.g. `api.example.test`). Inside a label, bytes outside `33..126` and the characters `.`, `|` and `\` are written as `\DDD` (decimal, RFC 1035), so a key can always be taken apart again.
- **Finding uniqueness**: At most **one finding per distinct `(type, key)` pair** per capture.

#### 6.1.2 Truncated Frames (`snaplen`)
- Each packet has wire length `orig_len` (`wirelen`) and captured length `cap_len` (`caplen`).
- Byte counters (summary, protocols, talkers, conversations, timeline buckets) use `orig_len`.
- Bounds check before decoding every header:
  - If `cap_len` truncates an Ethernet header (`< 14` bytes, or `< 18` with 802.1Q tag), skip the frame for all L2+ detectors. A complete first tag in front of an incomplete second one is still inspected (6.1.6a).
  - If `cap_len` truncates the IPv4 header (`< l3_off + 20` or `< l3_off + ihl*4`) or IPv6 base header (`< l3_off + 40`) or an IPv6 extension header, skip L3+ detectors for that frame.
  - If `cap_len` truncates the L4 header (TCP `< l4_off + 20` or `< l4_off + tcp_data_offset`; UDP `< l4_off + 8`; ARP `< l3_off + 28`), skip L4/ARP detectors for that frame.
  - **Crucial rule for TCP payload length**: Compute `tcp_payload_len` from the IP length field (`ipv4.total_len - ihl*4 - tcp_data_offset` or `ipv6.payload_len - ext_hdrs_len - tcp_data_offset`), **never** from `cap_len`. A TCP data packet whose payload was truncated by `snaplen` still has its full header `seq` and `tcp_payload_len > 0` and participates normally in `tcp_retransmission` and `tcp_zero_window`.
  - An IPv4 `total_len` of `0` means `orig_len - l3_off`. Hosts with segmentation offload write it into captures of their own large packets.
  - For L7 (DNS, SNMP): if `cap_len < l7_end` (or Scapy raises/truncates the L7 layer), skip L7 decoding for that frame.

#### 6.1.3 IPv4 Fragmentation and IPv6 Fragment Extension Header
- Do **not** perform IP fragment reassembly in the bounded parser.
- Count all IPv4/IPv6 packets (including fragments) in L3 protocol totals, top talkers, and timeline buckets.
- For IPv4 packets where `(frag_offset > 0)` OR `(MF_flag == 1)`, and for IPv6 packets containing a Fragment extension header (`next_header == 44`) where `frag_offset > 0` OR `M_flag == 1`: **exclude** the packet from L4 conversation port attribution, TCP state detectors (`tcp_retransmission`, `tcp_zero_window`, `tcp_rst_storm`), and UDP L7 detectors (`snmp_trap`, `dns_failure`). Documented as a shared blind spot.

#### 6.1.4 Timestamps Going Backwards
- Packet arrival order in the capture file is preserved (packets are not re-sorted, avoiding memory buffering and preserving sequence order on sub-millisecond bursts).
- Maintain a monotonic effective timestamp across the stream:
  - Initialize `prev_effective_ts = pkt_0.ts`, `capture_start_ts = pkt_0.ts`.
  - For each packet `i >= 1`: if `pkt_i.ts < prev_effective_ts`, increment `summary.out_of_order_timestamps`, set `effective_ts = prev_effective_ts` (clamped); otherwise `effective_ts = pkt_i.ts` and `prev_effective_ts = effective_ts`.
  - `capture_end_ts = prev_effective_ts`.
- All detector sliding windows, intervals, and duration calculations use `effective_ts`, guaranteeing non-negative durations and deterministic O(1)-memory streaming behavior.

#### 6.1.5 Connection Lifetime and Mid-Capture Start
- TCP detectors never require a handshake. The first payload-bearing segment seen in a direction initialises that direction and is not a retransmission.
- A bare SYN (`SYN=1, ACK=0`) whose sequence number differs from the last bare SYN on that directional flow, or that is the first one seen, starts a **new connection**: sequence state is cleared in **both** directions. A repeated SYN with the same ISN keeps state.
- A SYN-ACK whose sequence number differs from the last SYN-ACK in its direction clears sequence state in **its own direction only**.
- Capture-level counters (`data_segments`, `retrans_segments`, zero-window totals) are never cleared, because the finding key is the 4-tuple.
- An open zero-window episode is discarded, in both directions, when a new connection starts; it is not extended into the new connection. A SYN-ACK does not start a connection and leaves episodes alone.

#### 6.1.6 Port-Mirroring Duplicate Guard (TCP)
- A TCP packet is a capture-artifact copy if it matches the **immediately preceding decoded TCP packet on the same directional 4-tuple** on all of: `ip_id` (IPv4 only), TTL or hop limit, flags, `seq`, `ack`, window, checksum and `tcp_payload_len`, **and** the time between them is `<= 2 ms`.
- The predecessor is always the previous packet in that direction, **including one that was itself a copy**. A run of copies each within 2 ms of the last is therefore discarded in full.
- Copies are discarded by all three TCP detectors before any state changes. They still count in traffic statistics.

#### 6.1.6a VLAN Tags and VLAN Context
- At most two tags are read, and only complete ones: the first needs 18 captured Ethernet bytes and the second 22, including the EtherType that follows. A missing VID is never inferred. TPIDs `0x8100`, `0x88a8` are recognised. A frame with an incomplete tag, or with a third tag, is not decoded above L2; its first two tags are still inspected by the VLAN detectors.
- `vlan_ctx` is the ordered path of non-zero VIDs joined with `.` (for example `10`, or `10.20` for customer VLAN 20 inside service VLAN 10), or `untagged` when there is none.

#### 6.1.6b Time Arithmetic
Timestamps are integer nanoseconds inside the engine, and every comparison in this section is exact and inclusive where written `<=` or `>=`. A sliding window of `10 s` contains two events when their times differ by at most `10 s`. When several windows tie for the peak, the earliest is reported, bounded by its first and last actual events.

#### 6.1.7 Severity Scale
Every finding uses one of three severity levels: `high`, `medium`, `low`.

---

### 6.2 Detector Specifications

#### 1. `tcp_retransmission`
- **Meaning**: A TCP sender transmitted payload bytes whose sequence range had already been transmitted in that same direction, indicating packet loss, severe path reordering, or spurious RTOs.
- **Key**: Directional flow `"<srcip>:<sport>><dstip>:<dport>"` (e.g. `"192.0.2.10:54321>198.51.100.20:443"` or `"[2001:db8::1]:54321>[2001:db8::2]:443"`).
- **Exact Trigger Rule**:
  - Skip copies (6.1.6) and apply connection resets (6.1.5).
  - Per direction keep `seen_intervals` (sorted, disjoint, half-open byte ranges in absolute sequence space), `max_seq_end`, `data_segments`, `retrans_segments`, `retrans_bytes`.
  - **Absolute sequence numbers**: the first sequence number seen in a direction is used as is. Each later one becomes the value congruent to it modulo `2^32` that is nearest to `max_seq_end` (or to the initial value while there is no payload yet). An exact half-space tie resolves downward.
  - A SYN occupies one sequence number, so payload carried on a SYN starts at `seq + 1`. Payload on a repeated SYN is processed like any other.
  - **Keep-alive exclusion**: skip a segment with `ACK=1`, `SYN=FIN=RST=0`, `tcp_payload_len <= 1` and `seq == (max_seq_end - 1) mod 2^32`, compared as 32-bit wire values.
  - **Zero-window probe exclusion**: track the peer's last window and ACK number from its non-SYN, non-RST segments. While the peer's window is 0, skip a segment with `ACK=1`, `SYN=FIN=RST=0`, `tcp_payload_len == 1` and `seq` equal to the peer's last ACK number or that number minus 1. Probe state clears when the peer reopens its window, on RST, and on a new connection.
  - Skipped segments change no counter and no interval.
  - For every other segment with `tcp_payload_len > 0`, covering `[s, e)`: increment `data_segments`. If one interval already contains `[s, e)` entirely, increment `retrans_segments` and add to `retrans_bytes`. Otherwise merge `[s, e)` in, joining overlapping and adjacent intervals, and update `max_seq_end`. Only after merging, if there are more than 128 intervals, drop the lowest.
  - **Trigger**, evaluated once at end of capture on unrounded values: `retrans_segments >= 3` **AND** `retrans_segments / data_segments >= 0.01`.
- **Severity Rule**:
  - `high`: `retrans_segments >= 20` OR `(retrans_segments / data_segments) >= 0.10`
  - `medium`: `retrans_segments >= 5` OR `(retrans_segments / data_segments) >= 0.03`
  - `low`: otherwise
- **Evidence Fields**:
  - `retransmitted_segments` (int)
  - `total_data_segments` (int)
  - `retransmission_rate` (float, ratio `0.0..1.0`, rounded to 4 decimal places)
  - `retransmitted_bytes` (int)
  - `first_retrans_ts` (float)
  - `last_retrans_ts` (float)
  - `sample_seqs` (list of up to 5 int raw TCP sequence numbers)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - TCP keep-alives (`0` or `1` byte payload at `snd_nxt - 1`).
  - Out-of-order arrival filling a previously unseen sequence gap.
  - Exact duplicate frames from port mirroring within `<= 2 ms` matching 6.1.6.
  - New TCP connection reusing the same 4-tuple after a `SYN` with a different ISN.
  - Zero-window probes, including repeated ones.
  - Pure `ACK`/`SYN`/`FIN`/`RST` control segments with `tcp_payload_len == 0`.
  - Fewer than `3` retransmissions, or retransmission rate `< 1%` (e.g., 3 retransmissions in 500 data segments = `0.6%`).
- **Known Blind Spots**:
  - Partial overlap / TCP re-segmentation (coalesced retransmission extending past previously sent `seq + len`) is not counted because `[s, e)` is not *entirely* contained in `seen_intervals`.
  - IPv4/IPv6 fragmented packets.
  - A genuine one-byte retransmission while the peer's window is zero looks the same as a probe and is not counted.
  - Two genuine retransmissions occurring faster than `2 ms` with identical IP ID and checksum (rare).

---

#### 2. `tcp_zero_window`
- **Meaning**: A TCP endpoint advertised a receive window of `0` bytes, signaling buffer exhaustion and stalling incoming data in the reverse direction.
- **Key**: Directional flow `"<srcip>:<sport>><dstip>:<dport>"` of the host **advertising** `window == 0` (i.e., `srcip:sport` is the sender of the packet with `tcp.window == 0`).
- **Exact Trigger Rule**:
  - Skip copies (6.1.6). An `RST` closes open episodes in both directions **before** any other filtering. After that, consider only TCP packets with `SYN == 0` and `RST == 0`.
  - Maintain per directional flow: `zw_open_ts: float | None`, `zero_window_count: int`, `episodes: int`, `total_duration_s: float`, `max_duration_s: float`, `unrecovered_at_end: bool`.
  - If `tcp.window == 0`:
    - Increment `zero_window_count`.
    - If `zw_open_ts is None`: set `zw_open_ts = effective_ts` and increment `episodes`.
  - If `tcp.window > 0` and `zw_open_ts is not None`:
    - Compute `dur = effective_ts - zw_open_ts`.
    - Add `dur` to `total_duration_s`; `max_duration_s = max(max_duration_s, dur)`.
    - Set `zw_open_ts = None`.
  - If a packet with `RST == 1` arrives (in either direction on the 4-tuple) while `zw_open_ts is not None`: close the episode at `effective_ts` (`dur = effective_ts - zw_open_ts`, update `total_duration_s`/`max_duration_s`, `zw_open_ts = None`).
  - At end of capture (`capture_end_ts`), if `zw_open_ts is not None`: close the episode at `capture_end_ts` (`dur = capture_end_ts - zw_open_ts`, update totals, set `unrecovered_at_end = True`).
  - **Trigger**: `zero_window_count >= 2` **OR** `max_duration_s >= 0.1` (`100 ms`).
- **Severity Rule**:
  - `high`: `max_duration_s >= 2.0` OR `zero_window_count >= 10`
  - `medium`: `max_duration_s >= 0.5` OR `zero_window_count >= 3`
  - `low`: otherwise
- **Evidence Fields**:
  - `zero_window_count` (int)
  - `episodes` (int)
  - `total_duration_s` (float, rounded to 4 decimal places)
  - `max_duration_s` (float, rounded to 4 decimal places)
  - `unrecovered_at_end` (bool)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - `window == 0` on `RST` or `SYN` segments.
  - A single transient `window == 0` segment that recovers to `window > 0` in `< 0.1 s` (or occurs `< 0.1 s` before capture end with no repeat).
- **Known Blind Spots**:
  - If zero-window state began before capture start, measured duration begins at the first captured `window == 0` packet.
  - Capture ends `< 0.1 s` after a single `window == 0` packet.

---

#### 3. `tcp_rst_storm`
- **Meaning**: A single source IP emitted a high-rate burst of TCP `RST` packets, as seen with a restarting service, a middlebox resetting flows, or a port scan. It can also be routine (a host refusing many connections), so the text describes the burst and does not assert a fault.
- **Key**: `"<srcip>"` (canonical IPv4 or compressed lowercase IPv6 without brackets).
- **Exact Trigger Rule**:
  - Exclude port-mirror duplicates per 6.1.6.
  - For every TCP packet with `RST == 1`, append `effective_ts` to a sliding deque per `srcip`, evicting timestamps `< effective_ts - 10.0`.
  - Track `peak_10s_count`, `peak_window_start_ts`, and `peak_window_end_ts`.
  - **Trigger**: `peak_10s_count >= 20` (at least `20` RSTs from the same `srcip` within any `10.0 s` inclusive sliding window).
- **Severity Rule**:
  - `high`: `peak_10s_count >= 100` OR `total_rst_count >= 200`
  - `medium`: `peak_10s_count >= 40` OR `total_rst_count >= 50`
  - `low`: otherwise (`20..39` in 10 s)
- **Evidence Fields**:
  - `total_rst_count` (int)
  - `peak_10s_count` (int)
  - `peak_window_start_ts` (float)
  - `peak_window_end_ts` (float)
  - `distinct_dst_ips` (int)
  - `distinct_dst_ports` (int)
  - `sample_dsts` (list of up to 5 `"<dstip>:<dport>"` strings)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - `<= 19` RSTs in any 10 s window.
  - `>= 20` RSTs spread evenly over a longer period (e.g., 30 RSTs at 1 every 2 seconds = max 6 per 10 s window).
  - Scattered normal application/browser aborts.
- **Known Blind Spots**:
  - Distributed reset bursts spread across multiple source IPs where each source stays below 20 RSTs / 10 s.
  - Off-path spoofed RSTs are attributed to the apparent `srcip`.

---

#### 4. `arp_duplicate_ip`
- **Meaning**: Two or more distinct MAC addresses on the same L2 broadcast domain (VLAN context) actively contest the same IPv4 address by alternating claims.
- **Key**: `"<ip>"` (canonical IPv4 string, e.g. `"192.0.2.50"`).
- **Exact Trigger Rule**:
  - Inspect ARP packets (`ethertype == 0x0806`, `hwtype == 1`, `ptype == 0x0800`, `hlen == 6`, `plen == 4`, `opcode in {1, 2}`).
  - Extract `psrc` (claimed IPv4) and `hwsrc` (claiming MAC).
  - Ignore packets where `psrc == "0.0.0.0"` (RFC 5227 ARP probes) or `hwsrc in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}`.
  - Determine `vlan_ctx` (6.1.6a).
  - Track state per `(vlan_ctx, psrc)`: `seen_macs: set[str]`, `last_mac: str | None`, `alternation_count: int`.
  - When `(vlan_ctx, psrc)` is claimed by `hwsrc`:
    - If `last_mac is not None` and `hwsrc != last_mac` and `hwsrc in seen_macs`: increment `alternation_count` (a previously seen MAC claimed the IP again after another MAC claimed it).
    - Add `hwsrc` to `seen_macs`; set `last_mac = hwsrc`.
  - Aggregate across `vlan_ctx` values per `psrc` (because `key = ip`).
  - **Trigger**: At least one `(vlan_ctx, psrc)` has `alternation_count >= 1` (equivalently, `>= 2` distinct MACs on the same `vlan_ctx` where a prior MAC reclaims the IP after a different MAC).
- **Severity Rule**:
  - `high`: `total_alternation_count >= 5` OR `distinct_macs_in_conflict >= 3`
  - `medium`: `total_alternation_count >= 1`
- **Evidence Fields**:
  - `ip` (str)
  - `macs` (list of up to 10 str)
  - `alternation_count` (int)
  - `claim_counts_by_mac` (dict mapping MAC str to int, up to 10 entries)
  - `vlan_contexts` (list of str, e.g. `["10"]` or `["untagged"]`)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - One-way MAC change (`A, A, B, B, B`) such as VRRP/HSRP failover, NIC replacement, or DHCP reassignment.
  - Same IP used on different VLANs (e.g. `192.0.2.1` on VLAN 10 with MAC A and `192.0.2.1` on VLAN 20 with MAC B), even when interleaved.
  - RFC 5227 ARP probes (`psrc == 0.0.0.0`).
- **Known Blind Spots**:
  - Capture stops before the original MAC sends another claim (`A -> B` only).

---

#### 5. `arp_gratuitous`
- **Meaning**: A MAC address transmitted an excessive burst of Gratuitous ARP (GARP) frames in a short window, as seen with a flapping HA service, a conflict loop, or cache poisoning. A failover announcing several virtual IPs can also reach the threshold and **is** reported; the text describes the burst and does not assert a fault.
- **Key**: `"<mac>"` (sender `arp.hwsrc`, lowercase colon-separated).
- **Exact Trigger Rule**:
  - Inspect ARP packets (`hwtype == 1`, `ptype == 0x0800`, `hlen == 6`, `plen == 4`, `opcode in {1, 2}`).
  - A packet is a Gratuitous ARP iff `arp.psrc == arp.pdst` **AND** `arp.psrc != "0.0.0.0"`.
  - Track sliding `10.0 s` window (`effective_ts`) of GARP packets per `arp.hwsrc`.
  - **Trigger**: `peak_10s_count >= 5` (`>= 5` GARP frames from the same `arp.hwsrc` within any `10.0 s` inclusive window).
- **Severity Rule**:
  - `high`: `peak_10s_count >= 20`
  - `medium`: `peak_10s_count >= 10`
  - `low`: `peak_10s_count >= 5`
- **Evidence Fields**:
  - `mac` (str)
  - `total_garp_count` (int)
  - `peak_10s_count` (int)
  - `peak_window_start_ts` (float)
  - `peak_window_end_ts` (float)
  - `ips_announced` (list of up to 10 str)
  - `opcodes` (dict `{"request": int, "reply": int}`)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - `1–3` GARPs at host boot, interface link-up, or DHCP lease acquisition.
  - Periodic HA keepalive GARPs spaced `> 2.5 s` apart (e.g. `<= 4` in 10 s).
  - ARP probes (`psrc == 0.0.0.0`, `pdst != psrc`).
- **Known Blind Spots**:
  - Low-rate continuous GARP floods (`< 5` per 10 s).

---

#### 6. `arp_spoofing`
- **Meaning**: A single MAC address appears to impersonate multiple distinct IPv4 hosts by sending unsolicited ARP replies for IPv4 addresses also claimed by other MACs on the same VLAN.
- **Key**: `"<mac>"` (attacker `arp.hwsrc`, lowercase colon-separated).
- **Exact Trigger Rule**:
  - Inspect ARP packets (`hwtype == 1`, `ptype == 0x0800`, `hlen == 6`, `plen == 4`, `opcode in {1, 2}`), ignoring `psrc == "0.0.0.0"` and `hwsrc in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}`.
  - **Request index**: valid ARP requests, **including** RFC 5227 probes with sender `0.0.0.0`, are remembered for 2.0 s for matching only. Probes are never claims.
  - **Unsolicited reply** (`opcode == 2`), first matching rule wins:
    1. `psrc == pdst` (gratuitous) or `hwdst == 00:00:00:00:00:00`: always unsolicited.
    2. Solicited if a request on the same `vlan_ctx` in the inclusive window `[reply_ts - 2.0 s, reply_ts]` has `req.pdst == reply.psrc` and (`req.psrc == reply.pdst` or `req.hwsrc == reply.hwdst`). The Ethernet destination is irrelevant, so a broadcast answer to a real request is solicited.
    3. Otherwise unsolicited.
  - Unsolicited replies are counted per `(vlan_ctx, ip, mac)` while streaming. Contention is decided at end of capture.
  - **Contested IP definition**: For a given `vlan_ctx` and MAC `M`, an IPv4 address `ip` claimed (`opcode in {1, 2}`) by `M` is **contested** iff at least one other MAC `M' != M` also claimed `ip` (`psrc == ip`) on the same `vlan_ctx` anywhere in the capture.
  - **Trigger**: For MAC `M`:
    - `contested_ips_count >= 2` (at least 2 distinct `(vlan_ctx, ip)` pairs claimed by `M` are contested by another MAC), **AND**
    - `unsolicited_replies_on_contested_ips >= 3` (`M` sent at least 3 unsolicited ARP replies across those contested IPs).
- **Interaction with `arp_duplicate_ip` (Normative)**:
  - In a bidirectional MITM ARP spoofing capture where victim `A` and gateway `B` both claim their IPs before and again after attacker `M` spoofs them (`A -> M -> A`), **`arp_duplicate_ip` IS ALSO EXPECTED** on each victim IP whose owner alternates with `M`.
  - If a victim IP was claimed by its legitimate owner only once before `M` spoofed it and never reclaimed afterward (`A -> M -> M`), `arp_duplicate_ip` **will NOT** trigger on that IP. `arp_spoofing` triggers on `M` only if both of its thresholds are met; `A -> M -> M` on one IP is never enough.
- **Severity Rule**:
  - `high`: `unsolicited_replies_on_contested_ips >= 10` OR `contested_ips_count >= 5`
  - `medium`: otherwise (`contested_ips_count >= 2` and `unsolicited_replies_on_contested_ips >= 3`)
- **Evidence Fields**:
  - `attacker_mac` (str)
  - `contested_ips` (list of up to 10 str)
  - `legitimate_peer_macs` (list of up to 10 str)
  - `unsolicited_reply_count` (int, unsolicited replies on contested IPs)
  - `total_claims_by_mac` (int)
  - `vlan_contexts` (list of str)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - Proxy-ARP router, NAT gateway, or multi-homed server legitimately claiming `>= 2` IPs that no other MAC claims (`contested_ips_count == 0`).
  - Solicited ARP replies answering real ARP requests within `2.0 s`.
  - Single-IP conflict (`contested_ips_count == 1`).
- **Known Blind Spots**:
  - One-way spoofing targeting only a single IP (e.g. only the default gateway).
  - Victim hosts that send zero ARP packets during the capture window (so their IPs appear uncontested).

---

#### 7. `vlan_double_tag`
- **Meaning**: Frames carry two stacked 802.1Q tags where the outer EtherType (TPID) is `0x8100` (and inner TPID is `0x8100`), indicating a VLAN-hopping double-tag injection or misconfigured `0x8100`-on-`0x8100` trunk.
- **Key**: `"<outer_vid>><inner_vid>"` (decimal IDs, e.g. `"10>20"`).
- **Exact Trigger Rule**:
  - Look at the first two tags. Trigger when both TPIDs are `0x8100`, **whatever their VIDs**: outer VID 0 over inner VID 20 is reported as `0>20`.
  - Legitimate IEEE 802.1ad QinQ frames with outer TPID `0x88A8` (and inner `0x8100` or `0x88A8`) **must NOT** trigger.
  - Single-tagged 802.1Q frames (`0x8100` followed by non-VLAN EtherType) **must NOT** trigger.
  - **Trigger**: `frame_count >= 1` for `(outer_vid, inner_vid)`.
- **Severity Rule**:
  - `high`: `frame_count >= 10`
  - `medium`: `frame_count >= 1`
- **Evidence Fields**:
  - `outer_vid` (int)
  - `inner_vid` (int)
  - `outer_tpid` (str `"0x8100"`)
  - `inner_tpid` (str `"0x8100"`)
  - `frame_count` (int)
  - `src_macs` (list of up to 10 str)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - IEEE 802.1ad QinQ (`outer TPID = 0x88A8`, `inner TPID = 0x8100`).
  - Standard single-tagged 802.1Q frames (`0x8100`) and frames with a single priority tag (`VID = 0`).
- **Known Blind Spots**:
  - Double-tagged attacks captured *after* the outer tag was stripped by the upstream switch.

---

#### 8. `vlan_mismatch`
- **Meaning**: The same source MAC and source IP pair appears across multiple VLANs (or both tagged and untagged), indicating native-VLAN mismatch, asymmetric VLAN bridging, or trunk leak, while avoiding false positives on trunked routers-on-a-stick.
- **Key**: `"<mac>"` (source Ethernet `eth.src`, lowercase colon-separated).
- **Exact Trigger Rule**:
  - For each frame with a valid Ethernet header, determine `vlan_ctx` (6.1.6a). Everything below is decided at end of capture.
  - Extract `src_ip` from ARP (`arp.psrc`), IPv4 (`ip.src`), or IPv6 (`ipv6.src`), ignoring `0.0.0.0` and `::`. ARP counts only when `arp.hwsrc == eth.src`.
  - Per `mac = eth.src`, record:
    - `vlans_for_ip[src_ip]`: set of `vlan_ctx` values where `(mac, src_ip)` appeared.
    - `arp_vlans_for_ip[psrc]`: set of `vlan_ctx` values where `(mac, psrc)` appeared in ARP.
    - `ips_in_vlan[vlan_ctx]`: set of `src_ip` values seen with `mac` on `vlan_ctx`.
  - Identify `overlapping_ips = [ip for ip, vs in vlans_for_ip.items() if len(vs) >= 2]`.
  - Identify `arp_overlap = any(len(vs) >= 2 for vs in arp_vlans_for_ip.values())`.
  - **Router-on-a-stick exemption**: `interface_vlan_count` is the number of `vlan_ctx` values in which this MAC sent ARP with a sender IP that the MAC used in **no other** `vlan_ctx`. Those are the router's own interface addresses. Forwarded IP traffic never counts towards the exemption, because its source addresses belong to other hosts.
  - **Trigger**: `len(overlapping_ips) >= 1` **AND** (`arp_overlap == True` **OR** `interface_vlan_count < 2`).
    - *Rationale*: A trunked router-on-a-stick has distinct local gateway/interface IPs per VLAN (`interface_vlan_count >= 2`) and never ARPs the same `psrc` on multiple VLANs, even when it forwards external WAN `src_ip` traffic onto multiple VLANs. A host on a mismatched trunk/native VLAN shares its own `(mac, ip)` across VLANs without distinct per-VLAN interface IPs (or ARPs the same IP on multiple VLANs).
- **Severity Rule**:
  - `high`: `arp_overlap == True` OR `len(union_of_overlapping_vlan_contexts) >= 3`
  - `medium`: otherwise
- **Evidence Fields**:
  - `mac` (str)
  - `vlan_contexts` (list of str, e.g. `["10", "untagged"]`)
  - `overlapping_ips` (list of up to 10 str)
  - `arp_overlap` (bool)
  - `packet_counts_by_vlan` (dict mapping `vlan_ctx` str to int)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - Router-on-a-stick / trunked L3 gateway with distinct interface IPs on VLAN 10 (`192.0.2.1`) and VLAN 20 (`198.51.100.1`), with ARP from both interface IPs in the capture, including when forwarding external WAN `src_ip`s (`203.0.113.5`) onto both VLAN 10 and VLAN 20.
  - Switch/AP sending pure L2 control frames (STP, LLDP, CDP without IP) on multiple VLANs.
- **Known Blind Spots**:
  - Pure non-IP L2 VLAN mismatch (e.g., EtherType other than IPv4/IPv6/ARP).
  - Router-on-a-stick forwarding external `src_ip` traffic onto two VLANs when the capture holds ARP from fewer than two of its own interface addresses. This is a possible **false positive**, and it includes IPv6-only routers.

---

#### 9. `vlan_reserved_id`
- **Meaning**: An 802.1Q or 802.1ad frame uses reserved VLAN ID `4095` (`0xFFF`), which is prohibited on the wire by IEEE 802.1Q and indicates malformed frames, hardware/driver bugs, or evasion attempts.
- **Key**: `"4095"`.
- **Exact Trigger Rule**:
  - Inspect all 802.1Q (`0x8100`) and 802.1ad (`0x88A8`) tags present in the Ethernet frame (up to 2 stacked tags).
  - **Trigger**: `frame_count >= 1` where either inspected tag has `vid == 4095` (`0xFFF`). A frame counts once even if both do.
  - VID `0` (`0x000`, priority tag) and VIDs `1..4094` **must NOT** trigger.
- **Severity Rule**:
  - `high`: `frame_count >= 10`
  - `medium`: `frame_count >= 1`
- **Evidence Fields**:
  - `vlan_id` (int `4095`)
  - `frame_count` (int)
  - `src_macs` (list of up to 10 str)
  - `tpids` (list of str, e.g. `["0x8100"]`)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - Priority-tagged frames (`VID == 0`).
  - Standard VLANs `1..4094`.
- **Known Blind Spots**:
  - Non-Ethernet link layers or truncated L2 headers (`< 18` bytes).

---

#### 10. `snmp_trap`
- **Meaning**: Unencrypted SNMPv1 or SNMPv2c Trap / Inform traffic was observed on UDP port 162, indicating device fault/security notifications and optionally the use of well-known default community strings.
- **Key**: `"<agent_source_ip>|<trap_name_or_oid>"` (e.g. `"192.0.2.50|linkDown"` or `"192.0.2.50|1.3.6.1.4.1.32473.1.0.1"`).
- **Exact Trigger Rule**:
  - Inspect UDP packets with `dport == 162` only. Acknowledgements sent *from* port 162 carry a `Response-PDU` and are ignored.
  - Decode SNMP via Scapy ASN.1/BER:
    - **SNMPv1 (`version == 0`) with `Trap-PDU` (tag `4`)**:
      - Map `generic-trap`: `0 -> "coldStart"`, `1 -> "warmStart"`, `2 -> "linkDown"`, `3 -> "linkUp"`, `4 -> "authenticationFailure"`, `5 -> "egpNeighborLoss"`, `6 -> f"{enterprise_oid}.0.{specific_trap}"` (dotted numeric OID, no leading dot).
    - **SNMPv2c (`version == 1`) with `SNMPv2-Trap` (tag `7`) or `InformRequest` (tag `6`)**:
      - Extract `snmpTrapOID.0` from varbind `1.3.6.1.6.3.1.1.4.1.0` (the first correctly typed one in wire order); map `1.3.6.1.6.3.1.1.5.{1..6}` to `{"coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss"}`, otherwise use canonical dotted numeric OID without leading dot (`"unknown"` if absent). A v1 `generic-trap` outside `0..6` is ignored. The key always uses the IP source address, even when the v1 agent address differs. BER depth, varbind count and OID length are bounded before conversion.
  - **Credential Handling**: Evaluate `is_default = (community in {"public", "private"})` in memory and **discard `community` immediately**. Never store, log, or display the community string.
  - **Trigger**: `trap_count >= 1` per `(ip.src, trap_name_or_oid)`.
- **Severity Rule** (by trap type):
  - `high`: `trap_name_or_oid in {"linkDown", "authenticationFailure"}`
  - `medium`: `trap_name_or_oid in {"warmStart", "egpNeighborLoss", "unknown"}` OR custom/enterprise OID
  - `low`: `trap_name_or_oid in {"coldStart", "linkUp"}`
- **Evidence Fields**:
  - `agent_ip` (str)
  - `trap_id` (str)
  - `snmp_versions` (list of `"v1"` / `"v2c"`)
  - `pdu_types` (list of `"Trap-PDU"` / `"SNMPv2-Trap"` / `"InformRequest"`)
  - `trap_count` (int)
  - `uses_default_community` (bool — `True` if any matching packet used `"public"` or `"private"`)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - SNMP `GetRequest`, `GetNextRequest`, `GetBulkRequest`, `SetRequest`, `Response` (including `InformRequest` acks).
  - SNMPv3 (`version == 3`) packets.
- **Known Blind Spots**:
  - SNMPv3 encrypted/USM traps.
  - Traps sent to non-standard UDP ports or over TCP.
  - Truncated UDP/162 packets where ASN.1 decoding fails.

---

#### 11. `dns_failure`
- **Meaning**: A client experienced DNS resolution errors (`NXDOMAIN`, `SERVFAIL`, `REFUSED`) or unanswered DNS queries (`TIMEOUT`).
- **Key**: `"<client_ip>|<qname>|<rcode_or_TIMEOUT>"` (e.g. `"192.0.2.10|db.example.test|NXDOMAIN"` or `"192.0.2.10|slow.example.test|TIMEOUT"`).
- **Exact Trigger Rule**:
  - Scope: DNS on **UDP port 53**, and on **TCP port 53** by walking complete length-prefixed messages from the start of the segment payload, stopping at the first incomplete one (at most 16 messages per segment).
  - **Exclusions**: Exclude mDNS (port `5353`, `224.0.0.251`, `ff02::fb`), LLMNR (port `5355`, `224.0.0.252`, `ff02::1:3`), and NetBIOS-NS (port `137`).
  - Normalize `qname`: lowercase ASCII, strip trailing `.`, escape as in 6.1.1.
  - **Query tracking** (`qr == 0`, `dport == 53`, `qdcount >= 1`): only the first question is used. Pending queries are keyed by `(proto, client_ip, client_port, server_ip, server_port, txid, qname, qtype)`. A repeat of a pending key keeps the first timestamp and increments `raw_query_count`.
  - **Response matching** (`qr == 1`, `sport == 53`): a response consumes the pending query with the same key. If the response has no question section, it consumes the pending query on the same 5-tuple and txid only if there is **exactly one**, and takes its name and type. A response with no match, or an ambiguous one, is ignored: a capture that starts mid-exchange says nothing about what the client asked.
  - **Error counting**: a matched response with rcode 2 (`SERVFAIL`), 3 (`NXDOMAIN`) or 5 (`REFUSED`) increments `failure_count` for `"<client_ip>|<qname>|<rcode>"`.
  - **Answered retries**: a *retry group* is `(client_ip, qname, qtype)`. When any query in the group is matched by a response (any rcode), every pending query in the group that comes **earlier in capture order** than the matched query, and was first sent `0..10.0 s` before it, is suppressed for timeout purposes, however late the answer came. Suppressed queries stay matchable.
  - **Timeouts**, at `capture_end_ts`: take the pending, unsuppressed queries that are at least `5.0 s` old, in capture order. Within a retry group, the first starts an event; queries sent within `10.0 s` of the event's **first** query belong to it, and the next one starts a new event. Events never chain. Each event adds 1 to `failure_count` of `"<client_ip>|<qname>|TIMEOUT"`. Example: queries at 0, 9 and 18 s with capture end at 24 s make two events.
  - **Trigger**: `failure_count >= 1` for any `(client_ip, qname, rcode_or_TIMEOUT)`.
- **Severity Rule**:
  - `high`: `rcode in {"SERVFAIL", "REFUSED"}` OR (`rcode == "TIMEOUT"` and `failure_count >= 3`)
  - `medium`: `rcode == "TIMEOUT"` (`failure_count < 3`) OR (`rcode == "NXDOMAIN"` and `failure_count >= 5`)
  - `low`: `rcode == "NXDOMAIN"` (`failure_count < 5`)
- **Evidence Fields**:
  - `client_ip` (str)
  - `qname` (str)
  - `rcode` (`"NXDOMAIN" | "SERVFAIL" | "REFUSED" | "TIMEOUT"`)
  - `qtypes` (list of str, e.g. `["A", "AAAA"]`)
  - `server_ips` (list of up to 5 str)
  - `failure_count` (int)
  - `raw_query_count` (int)
  - `first_ts` (float)
  - `last_ts` (float)
- **Benign Look-Alikes (Must NOT Trigger)**:
  - `NOERROR` responses, including `NODATA` (`NOERROR` with `ancount == 0`).
  - Unanswered queries sent `< 5.0 s` before `capture_end_ts`.
  - Queries whose first attempt is dropped/unanswered, followed by a retry with the same `(5-tuple, txid)` that receives `NOERROR`.
  - An unanswered query followed within `10.0 s` by a retry using a new transaction id or source port that is answered, even if the answer arrives later than that.
  - mDNS (`5353`) and LLMNR (`5355`) queries/responses.
- **Known Blind Spots**:
  - Error responses whose query is not in the capture.
  - DNS over HTTPS (DoH, TCP/443) and DNS over TLS (DoT, TCP/853).
  - Multi-segment TCP/53 DNS responses.
  - Queries that fail with `NOERROR` + 0 answers (`NODATA`) are intentionally excluded.

---

## 7. Result Size Bounds and Truncation Disclosure

To bound Postgres storage, API payload size (`<= 2 MB`), and browser rendering time, all result collections apply hard caps:

| Collection | Cap | Ordering Criterion | Truncation Flag(s) |
| --- | --- | --- | --- |
| `protocols` | `25` | Descending by `bytes`, then `packets` | `protocols_truncated`, `total_protocols` |
| `talkers` | `50` | Descending by `total_bytes`, then `total_packets` | `talkers_truncated`, `total_talkers` |
| `conversations` | `100` | Descending by `total_bytes`, then `total_packets` | `conversations_truncated`, `total_conversations` |
| `timeline_buckets` | `120` | Chronological (7.4) | Never truncated |
| `findings` | `200` | Severity (`high > medium > low`), then `(type, key)` ascending | `findings_truncated`, `total_findings` |
| Evidence lists (`sample_*`, `macs`, `ips`) | `5–10` per field | First observed or highest count (specified per detector) | `evidence_truncated` (bool per finding if applicable) |
| Packets parsed | `1,000,000` (configurable) | Capture order | `packets_truncated`, `packets_parsed` |

Whenever any `*_truncated` boolean is `true`, the API includes the full `truncation` object and the UI displays an explicit informational banner stating which lists or packet counts were capped (e.g., *"Showing top 50 of 312 talkers"*).

---

### 7.1 Counting Rules for `protocols`
Each packet is counted once at every layer it was decoded to (`L2`, `L3`, `L4`, `L7`), so a DNS query over UDP adds one to `IPv4` (L3), `UDP` (L4) and `DNS` (L7). `percent_packets` is always relative to `packets_parsed`. Percentages may therefore only be compared or summed within one layer, and the UI groups the chart by layer. `L2` lists only non-IP protocols (`ARP`, `LLDP`, `STP`, `Other L2`). `L7` is assigned from successfully decoded DNS and SNMP, and otherwise from well-known ports, in which case the name is a guess and the UI says so.

### 7.2 State Limits
Every table keyed by capture contents is bounded. These limits are shared by the engine and the tests.

| Limit | Default |
| --- | --- |
| Packets analysed | 1,000,000 |
| Largest frame | 262,144 bytes |
| TCP connections (both directions together) | 50,000 |
| Sequence intervals per direction / in total | 128 / 500,000 |
| Conversations | 100,000 |
| Hosts | 50,000 |
| Tracked keys per ARP, VLAN, SNMP, DNS or RST table | 25,000 |
| Set members (MACs, IPs, VLANs) across all entries of one table | 200,000 |
| Events held in sliding windows, per detector | 200,000 |
| Findings kept per type, most severe first | 2,000 |
| ARP requests held for matching | 50,000 |
| DNS name / OID length | 255 bytes / 64 arcs |

When a table is full, new keys are ignored, existing keys keep updating, and `warnings` gains a stable code: `STATS_INCOMPLETE:<table>` or `DETECTOR_INCOMPLETE:<type>`. For statistics, `total_*` counts are then lower bounds.

A capture whose last record or block is incomplete is analysed up to that point, and `warnings` gains `CAPTURE_CUT_SHORT`.

Missing state can **hide** a finding, which the warning discloses. It must never **invent** one:

- TCP state is allocated for both directions of a connection at once, so a tracked flow always has its peer's window and ACK state. Segments of untracked connections are ignored by the retransmission and zero-window detectors.
- `arp_spoofing` is not emitted once ARP requests have been lost, and `vlan_mismatch` is not emitted once any of its memberships have been lost.
- `dns_failure` stops at the first lost query. Errors confirmed before that stand; nothing later is counted and no `TIMEOUT` is emitted, because pending queries can no longer be matched reliably.
- Everything else rests on events that were actually counted, and stands.

All tables at their limits together, plus decoding and the final result, must fit in the child's address-space limit. A test fills them simultaneously and checks this. The exception are tables keyed by MAC address alone: test data may use only 256 MACs (section 11), so the test leaves at least 100 MB unused for them.

Accuracy fixtures must stay within the limits. Overflow behaviour is tested separately.

### 7.3 Explanation Coverage
The LLM receives at most the 25 highest-ranked findings. All other findings always carry rule-based text, so every returned finding has exactly one explanation, each with its own `source` (`llm` or `rule_based`).

Prompts are built only from fixed enumerations, bounded numbers and typed pseudonyms (`HOST_n`, `MAC_n`, `NAME_n`, and `OID_n` for vendor trap OIDs). Raw keys, titles and evidence maps are left out, and findings are referred to by ordinal. A reply that contains an unknown token is rejected. Caching happens **before** names are restored, so one analysis can never leak into another.

The result is capped at 2,000,000 bytes after restoration, measured as the UTF-8 body of the API response. If it is larger, LLM text is replaced by rule-based text, then the lowest-ranked findings are dropped and disclosed. Totals keep counting the dropped findings; `anomaly_events` (7.4) does not.

### 7.4 Timeline Buckets
Buckets start at the first effective timestamp with a width of 100 ms and are half-open. When a packet falls past bucket 119, adjacent pairs are merged and the width doubles, repeatedly if needed. `anomaly_events` counts each returned finding once, in the bucket holding its `first_ts`. Whether the packet limit truncated the capture (`packets_truncated`) is learned by probing for one more record after the packet limit, without analysing it.

---

## 8. API Specification

Base path: `/api/v1`. All JSON responses use `application/json`. If `ACCESS_KEY` is configured on the server, all `/api/v1/*` endpoints (except `/healthz` and `/readyz`) require header `X-Access-Key: <key>`.

### 8.1 Analysis State Machine

```mermaid
stateDiagram-v2
    [*] --> queued : POST /api/v1/analyses
    queued --> parsing : Parser worker picks job
    parsing --> detecting : Frames decoded
    detecting --> explaining : Summary & findings saved
    explaining --> done : LLM or fallback explanation saved
    queued --> failed : Unrecoverable error
    parsing --> failed : Corrupt file / timeout / rlimit
    detecting --> failed : Internal detector error
    explaining --> failed : Unrecoverable DB/serialization error
```

- **Important**: Failure of the external LLM provider (missing key, HTTP 4xx/5xx, timeout, malformed JSON) does **not** transition the job to `failed`. The `explainer` worker logs the failure category (without sensitive data), generates rule-based fallback text, sets `explanation.source = "rule_based"`, and transitions to `done`.
- **Cleanup invariant**: The capture file is deleted as soon as the parser has finished with it, before the job enters `explaining`, and always before `done` or `failed` is recorded.

### 8.2 Endpoints

#### `POST /api/v1/analyses`
- **Request**: `multipart/form-data` with field `file` (`.pcap` or `.pcapng`). Subject to per-IP rate limiting (`RATE_LIMIT_UPLOADS`, e.g. `10/minute`).
- **Response (`202 Accepted`)**:
```json
{
  "id": "3f9a1c5e7b2d4f608192a3b4c5d6e7f8",
  "delete_token": "<64 hex characters, shown once>",
  "status": "queued",
  "stage": "queued",
  "percent": 0,
  "created_at": "2026-12-29T17:15:00Z",
  "poll_url": "/api/v1/analyses/3f9a1c5e7b2d4f608192a3b4c5d6e7f8",
  "expires_at": "2027-01-05T17:15:00Z"
}
```
- `delete_token` is returned **only once** in this response and stored hashed (SHA-256) in Postgres.

#### `GET /api/v1/analyses/{id}`
- **Response (`200 OK`)**:
```json
{
  "id": "3f9a1c5e7b2d4f608192a3b4c5d6e7f8",
  "status": "detecting",
  "stage": "Running anomaly detectors",
  "percent": 65,
  "created_at": "2026-12-29T17:15:00Z",
  "updated_at": "2026-12-29T17:15:03Z",
  "expires_at": "2027-01-05T17:15:00Z",
  "error": null
}
```
- When `status == "failed"`, `error` contains `{ "code": "PARSE_TIMEOUT", "message": "Capture parsing exceeded the wall-clock limit." }`.

#### `GET /api/v1/analyses/{id}/result`
- Returns `200 OK` only when `status == "done"`; returns `409 Conflict` (`ANALYSIS_NOT_READY`) while processing; `422` (`ANALYSIS_FAILED`) if it failed; `410 Gone` if expired; `404 Not Found` if unknown.
- **Example Result JSON (`200 OK`)**:
```json
{
  "id": "3f9a1c5e7b2d4f608192a3b4c5d6e7f8",
  "created_at": "2026-12-29T17:15:00Z",
  "expires_at": "2027-01-05T17:15:00Z",
  "summary": {
    "packets_parsed": 1420,
    "total_wire_bytes": 418920,
    "duration_s": 18.42,
    "first_ts": 1735492500.1204,
    "last_ts": 1735492518.5404,
    "link_types": ["Ethernet"],
    "out_of_order_timestamps": 0,
    "finding_counts_by_severity": {
      "high": 1,
      "medium": 1,
      "low": 0
    }
  },
  "truncation": {
    "packets_truncated": false,
    "protocols_truncated": false,
    "total_protocols": 6,
    "talkers_truncated": false,
    "total_talkers": 5,
    "conversations_truncated": false,
    "total_conversations": 7,
    "findings_truncated": false,
    "total_findings": 2
  },
  "protocols": [
    { "name": "TCP", "layer": "L4", "packets": 1180, "bytes": 389000, "percent_packets": 83.10 },
    { "name": "DNS", "layer": "L7", "packets": 120, "bytes": 14400, "percent_packets": 8.45 },
    { "name": "ARP", "layer": "L2", "packets": 120, "bytes": 5040, "percent_packets": 8.45 }
  ],
  "talkers": [
    {
      "ip": "192.0.2.10",
      "tx_packets": 690,
      "rx_packets": 610,
      "tx_bytes": 112400,
      "rx_bytes": 286000,
      "total_packets": 1300,
      "total_bytes": 398400
    }
  ],
  "conversations": [
    {
      "protocol": "TCP",
      "src_ip": "192.0.2.10",
      "src_port": 54321,
      "dst_ip": "198.51.100.20",
      "dst_port": 443,
      "packets_a_to_b": 580,
      "packets_b_to_a": 600,
      "bytes_a_to_b": 98000,
      "bytes_b_to_a": 291000,
      "total_bytes": 389000,
      "start_ts": 1735492500.1204,
      "end_ts": 1735492518.5404
    }
  ],
  "timeline_buckets": [
    {
      "index": 0,
      "start_ts": 1735492500.1204,
      "end_ts": 1735492501.1204,
      "packets": 84,
      "bytes": 24100,
      "anomaly_events": 1
    }
  ],
  "findings": [
    {
      "type": "tcp_retransmission",
      "key": "198.51.100.20:443>192.0.2.10:54321",
      "severity": "medium",
      "title": "TCP Retransmissions on 198.51.100.20:443 -> 192.0.2.10:54321",
      "first_ts": 1735492503.41,
      "last_ts": 1735492514.22,
      "count": 18,
      "evidence_truncated": false,
      "evidence": {
        "retransmitted_segments": 18,
        "total_data_segments": 450,
        "retransmission_rate": 0.04,
        "retransmitted_bytes": 25920,
        "first_retrans_ts": 1735492503.41,
        "last_retrans_ts": 1735492514.22,
        "sample_seqs": [1004501, 1005941, 1007381]
      }
    },
    {
      "type": "dns_failure",
      "key": "192.0.2.10|api.example.test|SERVFAIL",
      "severity": "high",
      "title": "DNS SERVFAIL for api.example.test from 192.0.2.10",
      "first_ts": 1735492501.05,
      "last_ts": 1735492507.12,
      "count": 4,
      "evidence_truncated": false,
      "evidence": {
        "client_ip": "192.0.2.10",
        "qname": "api.example.test",
        "rcode": "SERVFAIL",
        "qtypes": ["A"],
        "server_ips": ["203.0.113.53"],
        "failure_count": 4,
        "raw_query_count": 4,
        "first_ts": 1735492501.05,
        "last_ts": 1735492507.12
      }
    }
  ],
  "warnings": [],
  "explanation": {
    "source": "llm",
    "provider": "anthropic",
    "cached": false,
    "summary": "The capture shows a 4.0% TCP retransmission rate from 198.51.100.20:443 to 192.0.2.10:54321 and four DNS SERVFAIL responses for api.example.test.",
    "per_finding": [
      {
        "type": "dns_failure",
        "key": "192.0.2.10|api.example.test|SERVFAIL",
        "source": "llm",
        "plain_english": "Host 192.0.2.10 queried resolver 203.0.113.53 for api.example.test and received 4 SERVFAIL errors, indicating the upstream or authoritative DNS server failed to process the lookup.",
        "troubleshooting_steps": [
          "Query 203.0.113.53 directly using dig or drill for api.example.test to confirm reproducibility.",
          "Check DNSSEC validation logs and upstream forwarder reachability on 203.0.113.53."
        ]
      }
    ]
  }
}
```

#### `DELETE /api/v1/analyses/{id}`
- Requires header `X-Delete-Token: <delete_token>`.
- Works in every state. The database row and the upload file are removed before the response, so the analysis is unreachable at once. A parse already running cannot be interrupted from here: it holds an open handle to the unlinked file until it ends or hits the time limit, and its result is discarded because every worker write requires the row to still exist with the same attempt number.
- Cached LLM text holds only pseudonyms, is shared between analyses, and expires on its own schedule.
- Returns `204 No Content` on deletion, `403 Forbidden` (`INVALID_DELETE_TOKEN`) on mismatch, `404 Not Found` if missing.

#### `GET /api/v1/demos` and `POST /api/v1/demos/{name}`
- `GET /api/v1/demos` returns `200 OK` with list of available synthetic demos (`name`, `title`, `description`, `expected_highlights`).
- `POST /api/v1/demos/{name}` creates an analysis from the bundled synthetic `.pcap`/`.pcapng` and returns `202 Accepted` with the same shape as `POST /api/v1/analyses` (`404` if `{name}` does not exist).

#### `GET /api/v1/config`
- Returns `max_upload_bytes`, `max_packets`, `retention_days` and `llm_enabled` for the UI.

#### Recovery
- The `queued` row is written before the job is enqueued and is itself the record of intent. The janitor re-enqueues rows stuck in `queued`, fails rows stuck in an active state past the time limit, and deletes upload files that no active row refers to.

#### Health Endpoints
- `GET /healthz`: Liveness probe; returns `200 OK` `{ "status": "ok" }` when the FastAPI process is alive.
- `GET /readyz`: Readiness probe; checks Postgres and Redis connectivity (the API has no access to the parser socket; the `worker` container healthcheck covers the parser); returns `200 OK` when all are healthy or `503 Service Unavailable` with failing component status.

### 8.3 Error Codes

All error responses use `{ "error": { "code": "<CODE>", "message": "<human-readable detail>" } }`.

| HTTP Status | `error.code` | Cause |
| --- | --- | --- |
| `400` | `BAD_REQUEST` | Missing multipart file or malformed request parameters. |
| `401` | `UNAUTHORIZED` | Missing or invalid `X-Access-Key` when deployment access key is enabled. |
| `403` | `INVALID_DELETE_TOKEN` | Missing or incorrect `X-Delete-Token`. |
| `404` | `NOT_FOUND` | Unknown analysis ID or unknown demo name. |
| `405` | `METHOD_NOT_ALLOWED` | Unsupported HTTP method for this endpoint. |
| `408` | `UPLOAD_TIMEOUT` | Upload exceeded `UPLOAD_TIMEOUT_SECONDS` (default 300 seconds) across the entire body. |
| `409` | `ANALYSIS_NOT_READY` | Result requested while job is `queued`, `parsing`, `detecting`, or `explaining`. |
| `410` | `ANALYSIS_EXPIRED` | Analysis exceeded `RETENTION_DAYS` and is no longer available. |
| `413` | `FILE_TOO_LARGE` | Uploaded file exceeds `MAX_UPLOAD_BYTES` (default `50 MB`). |
| `415` | `INVALID_PCAP_FORMAT` | File magic header is not valid `pcap` or `pcapng`. |
| `422` | `ANALYSIS_FAILED` | Result requested for a job in `failed` state (or validation error). |
| `429` | `RATE_LIMITED` | Per-IP upload limit exceeded; includes `Retry-After` header. |
| `500` | `INTERNAL_ERROR` | Unexpected server error. |
| `503` | `SERVICE_UNAVAILABLE` | Readiness dependency down (Postgres or Redis), or the job queue is full. |

In-job failure codes surfaced in `GET /api/v1/analyses/{id}` when `status == "failed"`:
`CORRUPT_CAPTURE`, `UNSUPPORTED_LINK_TYPE`, `PARSE_TIMEOUT`, `PARSER_OOM`, `PARSER_UNAVAILABLE`, `INTERNAL_ERROR`.

---

## 9. UI Pages, States, and Visualizations

### 9.1 Routes
- `/` — **Home / Upload**: File dropzone + file picker, optional access-key prompt (if deployment returns `401`), synthetic demos selector, and **Recent Analyses** list sourced exclusively from browser `localStorage` (showing filename, timestamp, expiration, Open link, and Remove/Delete button).
- `/analyses/:id` — **Analysis Workspace**: Handles live polling, result inspection, and deletion.

### 9.2 View States
1. **`empty`** (on `/`): Dropzone ready, recent analyses list (or clean empty-history state), demo cards.
2. **`uploading`**: Client-side upload progress bar (`0–100%`) with Cancel button; enforces client-side size pre-check against advertised max size.
3. **`processing`** (on `/analyses/:id`): Polls `GET /api/v1/analyses/{id}` every ~1 s; displays step indicator (`Queued -> Parsing -> Detecting -> Explaining`), progress bar (`percent`), stage label, and `aria-live="polite"` updates.
4. **`done`**: Full dashboard:
   - **Header & Actions**: Filename from `localStorage` (or "Shared analysis" when opened elsewhere), capture duration, expiration timestamp, Copy Link button, and Delete Analysis button (using `delete_token` from `localStorage` if present, or prompt to paste token if opened on another browser).
   - **Truncation Banner** (conditional): Shown whenever any `truncation.*_truncated` flag is `true`.
   - **KPI Summary Strip**: Packets parsed, total wire bytes, duration, and finding count badges by severity (`High`, `Medium`, `Low`).
   - **Protocol Breakdown**: Horizontal bar chart + accessible tabular breakdown (protocol, layer, packets, bytes, `%`).
   - **Traffic & Anomaly Timeline**: Time-series chart across `timeline_buckets` plotting packet/byte volume overlaid with anomaly markers; clicking a bucket highlights/filters findings overlapping that time range.
   - **Findings & Explanations Panel**: Filterable by severity (`All`, `High`, `Medium`, `Low`) and finding type. Each card displays severity badge (color + text), title, canonical `key`, structured evidence key/value table, plain-English explanation, numbered troubleshooting steps, and a subtle source badge (`AI Explained` with provider name or `Rule-Based Summary` when fallback was used).
   - **Top Talkers & Conversations Tabs**: Sortable tables for top IP talkers (tx/rx packets and bytes) and L4 conversations (endpoints, protocol, bidirectional packets/bytes, duration).
5. **`failed`**: Displays error code and actionable message (e.g., `PARSE_TIMEOUT`, `CORRUPT_CAPTURE`) plus a button to return to `/` and upload another capture.
6. **`expired` / `not_found`**: Clear notice that the analysis expired after `RETENTION_DAYS` or was deleted, with an action to remove the stale entry from `localStorage`.

---

## 10. Detection Evaluation Method

Detector correctness is verified offline using an automated synthetic evaluation harness before release and on every detector change.

1. **Ground-Truth Manifests**: Each synthetic `.pcap`/`.pcapng` fixture is paired with a JSON manifest listing exact expected `(type, key)` pairs:
   ```json
   {
     "capture": "arp_spoofing_mitm.pcapng",
     "expected_findings": [
       { "type": "arp_spoofing", "key": "00:00:5e:00:53:aa" },
       { "type": "arp_duplicate_ip", "key": "192.0.2.1" },
       { "type": "arp_duplicate_ip", "key": "192.0.2.10" }
     ]
   }
   ```
2. **Exact-Match Scoring**: Scoring uses the engine's findings before the API cap of 200. A predicted finding is a True Positive (TP) iff `(finding.type, finding.key)` matches an entry in `expected_findings` verbatim. Any extra pair is a False Positive (FP); any missing expected pair is a False Negative (FN).
3. **Metrics Reported**:
   - **Per-type** Precision, Recall, and F1 across all fixtures.
   - **Micro-averaged** Precision, Recall, and F1 across all `(type, key)` predictions.
4. **Hard-Negative Suite**: Every benign look-alike documented in Section 6 (keep-alives, OOO gap-fill, port-mirroring duplicates, 4-tuple reuse, RST=0 window, spread-out RSTs, one-way ARP failover, cross-VLAN same IP, 1–3 boot GARPs, proxy-ARP multi-IP router, 802.1ad `0x88A8` QinQ, router-on-a-stick, VID 0 priority tags, SNMP GET/Response, DNS `NODATA`/mDNS/LLMNR/short-tail unanswered) must have at least one dedicated hard-negative capture whose expected findings do not include the guarded type.
5. **Dev vs. Held-Out Seeds**:
   - Generator scripts accept a PRNG seed separating `dev` fixtures (used during implementation and debugging) from `held-out` fixtures (different seeds, timings, counts, and benign background traffic mixes, never inspected while tuning thresholds).
   - Evaluation reports **only measured scores** from the held-out run.
6. **Honest Reporting Caveat**: High precision and recall on the synthetic held-out suite verify conformance between the generator and the detector specification; synthetic scores **do not** predict real-world accuracy on noisy production networks, middleboxes, or unanticipated traffic patterns.

---

## 11. Synthetic Data Policy

All test captures, bundled demo captures, documentation examples, and screenshots must strictly use RFC-reserved documentation identifiers and **never** addresses, MACs, or hostnames from any real network:

- **IPv4**: Exclusively RFC 5737 documentation blocks:
  - `192.0.2.0/24` (TEST-NET-1)
  - `198.51.100.0/24` (TEST-NET-2)
  - `203.0.113.0/24` (TEST-NET-3)
  - (`0.0.0.0` allowed only where required for RFC 5227 ARP probe tests.)
- **IPv6**: Exclusively RFC 3849 documentation prefix:
  - `2001:db8::/32`
  - (Exceptions in dedicated fixtures only: link-local `fe80::/10`, and the multicast addresses `224.0.0.251`, `224.0.0.252`, `ff02::fb`, `ff02::1:3` for mDNS/LLMNR exclusion.)
- **MAC Addresses**: Exclusively RFC 7042 documentation unicast range:
  - `00:00:5E:00:53:00` through `00:00:5E:00:53:FF` (formatted lowercase `00:00:5e:00:53:xx`)
  - (Plus standard broadcast `ff:ff:ff:ff:ff:ff` and `00:00:00:00:00:00` where protocol-mandated by Ethernet/ARP.)
- **SNMP enterprise OIDs**: Exclusively `1.3.6.1.4.1.32473`, reserved for documentation by RFC 5612.
- **DNS Names**: Exclusively RFC 2606 / RFC 6761 reserved test names:
  - `*.example`, `*.test`, `example.com`, `example.net`, `example.org` (and `*.local` solely in mDNS/LLMNR negative-test fixtures).

---

## 12. Choices Made Where the Brief Was Open

The first draft fixed the thresholds the brief left open: the 2 ms mirror window, the zero-window trigger (two advertisements or 100 ms), the spoofing thresholds (two contested addresses, three unsolicited replies), the key formats of the VLAN findings, clamping of backward timestamps, and truncation above the packet limit. Section 6 holds the current wording of each.

---

## 13. Amendments After Architecture Review

Changes made by the architect (Claude) to the first draft (Gemini). Sections above already include them.

| Area | First draft | Now | Reason |
| --- | --- | --- | --- |
| Filename | Returned by the API | Never sent to storage; kept only in the browser's `localStorage` | Filenames often contain customer or site names, and nothing on the server needs them. |
| `readyz` | Checked the parser socket | Postgres and Redis only | The API must not be able to reach the parser. |
| Raw file deletion | At `done` or `failed` | When parsing ends | A slow LLM call must not extend the life of a capture. |
| SYN handling | Reset only if data had been seen | Reset on any SYN with a new ISN | A repeated SYN after an abandoned attempt could wipe valid state. |
| DNS timeout | Retry cleared only with an identical transaction id | Any answered retry within 10 s clears it | Resolvers usually retry with a new id, so the first draft reported timeouts for lookups that succeeded. |
| `critical` severity | Reserved, never emitted | Removed | An unused level is only confusing. |
| Protocol percentages | Undefined across layers | Per-layer rule in 7.1 | The totals could not be tested otherwise. |

Answers to the draft's open questions: captures above the packet limit are truncated and disclosed; the router-on-a-stick case with no local-subnet traffic is an accepted, documented blind spot; demos use the normal pipeline and retention.

### 13.1 Changes After Independent Review

GPT reviewed the document before any code was written and raised 15 points. The sections above include the outcome. Three were resolved differently from the reviewer's proposal:

| Point | Reviewer proposed | Decision | Reason |
| --- | --- | --- | --- |
| Parser isolation between jobs | Per-job PID and mount namespaces and a cgroup | The parser gets no upload mount. The worker opens the file and passes the read-only descriptor over the socket. Each job is a freshly executed process under a seccomp filter. The supervisor is PID 1 and kills every other process after each job. | Creating namespaces needs privileges the container should not hold. Passing one descriptor removes access to other files altogether. |
| Detector state overflow | Discard all output of that detector | Discard only findings that lost state could have invented (7.2) | Counted events did happen, and hiding them helps nobody. |
| Deletion during a parse | Wait for the job to stop | Return at once and discard the late result | The data is already unreachable, and the wait could last up to the parse limit. |

### 13.2 Ambiguities Settled After the First Measurement

The test plan (Gemini) listed eight rules that could be read in two ways and kept its scenarios clear of them. The detectors (GPT) had to pick one reading of each. The architect (Claude) compared both and settled them. Seven match what the detectors already did. The third needed a fix: the decoder dropped the source MAC of such a frame, so its first tag was never inspected.

| Rule | Settled reading |
| --- | --- |
| 6.1.5, bare SYN with a new ISN | Discards open zero-window episodes in both directions. |
| 6.1.5, SYN-ACK with a new ISN | Clears sequence state in its own direction and leaves episodes alone. |
| 6.1.2, incomplete second VLAN tag | The complete first tag is still inspected. |
| `tcp_retransmission`, keep-alive before any payload | `max_seq_end` does not exist until payload was seen, so the segment counts as data. A SYN does not set it. |
| `arp_gratuitous`, sender MAC all zeros or broadcast | Counted. Such an announcement is itself abnormal. The two claim-based detectors ignore it. |
| `arp_spoofing`, gratuitous requests | Enter the request index like every other request. |
| `vlan_mismatch`, "used in no other `vlan_ctx`" | Considers all ARP, IPv4 and IPv6 traffic of that MAC. |
| `dns_failure`, mDNS and LLMNR group addresses | Excluded on every port, including 53. |

The first worst-case capture, by Claude, missed several tables. Gemini's review found a combination that needed about 900 MB of the 1 GB limit. Tracked keys per table went from 50,000 to 25,000 and findings per type from 10,000 to 2,000, and the most severe findings are now kept instead of the first (7.2).

Claude's review of the engine added three rules: IPv4 total length 0 (6.1.2), `CAPTURE_CUT_SHORT` (7.2) and escaped DNS labels (6.1.1).
