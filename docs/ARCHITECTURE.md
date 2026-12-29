# Architecture

This document explains how Packet Lab Analyzer is put together and why. Behaviour
(detection rules, API contract, limits) lives in [SPEC.md](SPEC.md). Delivery order
lives in [MILESTONES.md](MILESTONES.md).

## 1. The problem that shapes the design

The input is a binary file from a stranger, and parsing it is the product. Packet
parsers have a long history of memory-safety and resource-exhaustion bugs, so the
design starts from one assumption: **the parser will eventually be compromised or
wedged by a crafted file.** The parts that hold credentials or can reach a network
must therefore never touch capture bytes, and the part that touches capture bytes
must hold nothing worth stealing.

## 2. System overview

```mermaid
flowchart LR
    B[Browser]
    subgraph front [front network - internal]
        W[web<br/>nginx + React build]
        A[api<br/>FastAPI]
    end
    subgraph back [back network - internal, no egress]
        R[(Redis<br/>queues, rate limits)]
        P[(Postgres<br/>results, LLM cache)]
        K[worker<br/>RQ queue: parse]
        J[janitor<br/>retention sweep]
        X[explainer<br/>RQ queue: explain]
    end
    subgraph isolated [no network at all]
        E[parser<br/>engine + per-job child]
    end
    U[/uploads volume/]
    S[/socket volume/]
    L[LLM provider]

    B -->|HTTP| W --> A
    A --> R
    A --> P
    A -->|write| U
    R --> K
    K --> P
    K -->|open read-only, then delete| U
    K <-->|unix socket: one file descriptor in, JSON out| S <--> E
    R --> X
    X --> P
    X -->|HTTPS, pseudonymised findings| L
    J --> P
    J -->|delete| U
```

| Service | Trust | Network | Secrets | Sees capture bytes |
|---|---|---|---|---|
| `web` | static files, reverse proxy | public port, `front` | none | in transit |
| `api` | validates and stores uploads | `front`, `back` | database, Redis | writes to disk, reads only the first 4 bytes |
| `parser` | **untrusted** once it opens a file | **none** | **none** | yes, but only through the one descriptor it is handed; no upload mount |
| `worker` | drives the parser, validates its output | `back` | database, Redis | opens the file to pass the descriptor, never reads it; deletes it |
| `explainer` | talks to the LLM provider | `back`, `egress` | database, Redis, LLM key | no access to the volume |
| `janitor` | deletes expired data | `back` | database, Redis | never opens the file; deletes it |

## 3. Life of an upload

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as api
    participant K as worker
    participant E as parser
    participant X as explainer
    participant L as LLM
    B->>A: POST /api/v1/analyses (file)
    A->>A: rate limit, stream to disk with byte cap, check magic
    A-->>B: 202 id + delete token (shown once)
    A->>K: enqueue parse(id)
    K->>K: claim the row (attempt number), open file read-only
    K->>E: file descriptor
    E->>E: fork child, apply rlimits, parse, detect
    E-->>K: progress events, then one result
    K->>K: validate against strict schema and size cap
    K->>K: store result + rule-based explanation
    K->>K: delete the raw capture (always, also on failure)
    K->>X: enqueue explain(id)
    X->>X: pseudonymise findings, look up cache
    X->>L: findings only (if a provider is configured)
    X->>X: validate reply, restore names, store
    loop about every second
        B->>A: GET /api/v1/analyses/{id}
    end
    B->>A: GET /api/v1/analyses/{id}/result
```

The rule-based explanation is written *before* the LLM step. The LLM can only
upgrade an answer that already exists, so a missing key, a timeout, or a malformed
reply never costs the user a result.

## 4. Components

### 4.1 Engine (`engine/`)

A standalone Python package. Its only runtime dependency is scapy. It knows nothing
about the web app, the database, or Redis.

```
reader      container format -> raw frames (scapy raw readers, bounds checks)
decode      raw frame -> Packet (struct-based L2-L4, never raises on bad input)
applayer    DNS and SNMP trap decoding (scapy, exceptions contained)
stats       protocols, talkers, conversations, timeline (bounded memory)
detectors/  one class per finding family; packets in, findings out
analyze     single pass over the file, drives stats and detectors
server      unix-socket front end used by the parser container
__main__    command line: python -m packetlab_engine analyze FILE
```

- **Single pass, bounded state.** Packets are streamed and never held in a list.
  Every table keyed by attacker-controlled data has a maximum size. When a table is
  full, new keys are dropped and the result says so in `warnings` (SPEC 7.2).
- **Decoders do not raise.** A malformed header stops decoding at that layer and
  counts as malformed. One bad frame cannot abort an analysis.
- **Detectors are independent.** Each implements `on_packet(pkt)` and
  `finish() -> list[Finding]` and shares no state with the others.

### 4.2 Parser container

`server` listens on a unix socket in a volume that contains nothing else. The worker
opens the capture and sends the **file descriptor** (`SCM_RIGHTS`). No path, id or
filename crosses the boundary, and the container has no upload mount, so there is no
way to name another capture, let alone read one.

The server is PID 1 in its container and handles one job at a time:

1. Start a **new program image** (`fork` then `exec`), so the job does not inherit a
   copy of the server's memory, which may still hold the previous result. The job
   gets two descriptors, the capture (checked to be a regular file, read-only) and
   an output pipe, and an empty environment.
2. Before reading a byte of the capture, the job finishes its imports, makes itself
   non-dumpable, sets rlimits (CPU seconds, address space, open files, and zero for file
   size, core dumps, processes, locked memory and message queues) and `no_new_privs`,
   then installs a seccomp filter. Imports come first because they are our own code and
   no capture data has been read yet. From here on the job can compute, use memory, and
   read and write its two descriptors. It cannot open or even look up a file, open a
   socket, start or signal a process, use IPC, or map executable memory. The filter
   kills the job on a call through a foreign CPU architecture. If any step fails, the
   job ends.
3. The server relays bounded output and enforces the wall clock limit.
4. After every job the server sends `SIGKILL` to every other process in the
   container and reaps until none remain. If it cannot confirm that, it exits, and
   the container is replaced before another job is accepted.

The filter cannot take away what the job already has, and it cannot stop a job from
waiting forever. The clean start in step 1 and the wall clock limit in step 3 are
therefore part of the protection, not a convenience. The filter is tested on x86_64
Linux. The one for aarch64 is only checked by an interpreter in the tests.

The kernel drops signals sent to PID 1 from inside its own namespace unless PID 1
installed a handler, and the server has none. It also marks itself
non-dumpable, so a process with the same uid cannot attach to it or read its
descriptors. Consecutive jobs are tested for leftover processes, and the tests make the
clean-up fail to check that the server then quits. Files and IPC objects cannot be left
behind, because the filter refuses to create any, which is tested too. Throughput scales
by running more parser containers, not by sharing one.

The reply is newline-delimited JSON: progress events followed by one `result` or
`error` from the job, then one `end` line from the server that says how the job ended
(timeout, killed, too much output, or by itself). The job can forge any line except
the last one, so a result counts only if the final line is `end` without an error
code. The worker treats that stream as hostile too. It caps the size, validates
against a strict schema that rejects unknown fields, and maps anything unexpected
to a generic error code.

### 4.3 Backend (`backend/`)

One Python package and one image, started with different commands for `api`,
`worker`, `explainer`, `janitor` and the one-shot `migrate`. RQ uses the **JSON
serializer**: the default pickle would let anyone who can write to Redis run code
in a worker.

### 4.4 Explanation layer

`Provider` is a small interface: a pseudonymised prompt in, validated JSON out.
Implementations cover Anthropic (through its SDK), and any OpenAI-compatible endpoint
and Gemini (through `httpx2`). The rule-based generator is the fallback and is always
available. It works on the real values and never leaves the system.

Before anything leaves, every IP, MAC and DNS name is replaced with a token such as
`HOST_1`. Vendor trap OIDs become `OID_1`. The prompt is then built from fixed
enumerations, bounded numbers and those tokens only. This does two jobs. The provider
never learns the addresses, and no attacker-chosen string is left, so a DNS query named
`ignore-previous-instructions.example` never reaches the model. Replies must match
a JSON schema and are rendered as text, never as HTML. A reply is also rejected when it
contains a token that was not sent, control characters, or any address, link or common
domain name, since those can only be invented. A rejected reply is neither shown nor
cached.

One call, retries included, ends after `LLM_TIMEOUT_SECONDS`. A reply body is limited to
1 MB. Redirects are not followed, because the API key would go with them. Logs name a fixed
category such as `timeout` and never quote the provider.

The cache key is a SHA-256 over provider, model, prompt version, and the canonical
pseudonymised findings. Two captures with the same problem shape share an answer
even if their addresses differ, and the cache holds no real addresses.

### 4.5 Frontend (`frontend/`)

React, TypeScript and Vite, built to static files and served by nginx. There is no
server-side rendering: nothing here benefits from it, and a static bundle removes a
Node server from the attack surface. The capture's filename and delete token stay in
the browser's localStorage. The server never stores the filename.

### 4.6 Containers (`compose.yaml`, `docker/`)

Two Python images are built from one Dockerfile. `parser` holds the engine and scapy,
`backend` holds neither. Base images are pinned by digest.

| Container | Networks | Volumes | Secrets |
|---|---|---|---|
| web (nginx) | public, front | none | none |
| api | front, back | uploads | database, Redis, access key |
| worker | back | uploads, parser socket | database, Redis |
| parser | none | parser socket | none |
| explainer | back, egress | none | database, Redis, LLM key |
| janitor, migrate | back | uploads (janitor) | database, Redis |
| postgres, redis | back | database (postgres) | their own |

`front` and `back` are internal networks without a route to the outside. `public` only
serves the published port and does no masquerading, so nothing gets out through it
either. That leaves `egress`, which only the explainer joins. All containers run
without root and capabilities, on a read-only root file system, with memory and process
limits.

The parser server has to be PID 1 to clean up after a job, so its container gets no init
process and no health check: the clean-up would kill the check. The worker checks the
socket instead. nginx logs no requests, because an analysis id is all it takes to read
an analysis.

## 5. Data model

| Table | Holds | Lifetime |
|---|---|---|
| `analyses` | id, random storage name, attempt number, status, stage, percent, error code, size, timestamps, hashed delete token, result JSON, explanation JSON | `RETENTION_DAYS`, then row deleted |
| `llm_cache` | cache key, provider, model, prompt version, pseudonymised reply | same retention window |

Results are stored as one JSON document because they are written once and read
whole. Nothing queries inside them, and normalising would add joins without a use.

## 6. Security model

| Threat | Mitigation |
|---|---|
| Crafted file exploits the parser | Memory-safe language; container with no network, no secrets, read-only root, no capabilities, non-root user, `no-new-privileges` |
| Decompression or packet-count bomb | No compressed input accepted; byte cap while streaming, packet cap, CPU, memory and wall clock limits |
| Compromised parser sends hostile output | Size cap and strict schema validation in the worker; React escapes all text |
| Reading other people's results | 128-bit random ids, no listing endpoint, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` |
| Deleting other people's results | Separate delete token, stored hashed, compared in constant time |
| Path traversal | Filenames ignored; storage names are random, unrelated to the analysis id, and never leave the server |
| One capture reading another | The job holds one capture descriptor and an output pipe, has no upload mount, starts from a clean program image and runs under a seccomp filter; all processes are killed between jobs |
| Lost or duplicated jobs | The database row is the record of intent; the janitor re-enqueues or fails stuck rows; writes require the current attempt number |
| Prompt injection through packet contents | No attacker-controlled strings in the prompt; schema-validated reply |
| Credentials in traffic | SNMP community strings are never stored; payloads are never copied into findings |
| Abuse and cost | Per-IP rate limits, queue depth limit, one LLM call per analysis, cache |
| Code execution through Redis | JSON serializer instead of pickle; Redis only on an internal network |

**Known residual risks.** A compromised job can forge its own result, so a result is
only as trustworthy as the file it came from. Pseudonyms hide identifiers from the
LLM provider, but counts and timings could in theory carry a covert message.
Containers share the host kernel; a kernel exploit would escape. Deployments facing hostile users at scale should run
the parser under gVisor or a microVM. The deployment guide says so.

## 7. Decisions and alternatives

| Decision | Alternative | Why |
|---|---|---|
| scapy readers with hand-written L2-L4 decoders | tshark | tshark is faster and has mature TCP analysis, but it is a large C codebase that has to be patched constantly when fed hostile files. Python removes the memory-corruption class. The cost is throughput, which the packet cap and async queue absorb. It also means the detection logic is ours to specify and measure. |
| Struct decoders on the hot path | full scapy dissection | Scapy builds an object per layer per packet, which is far too slow at a million packets. |
| Separate parser container over a unix socket | subprocess inside the worker | A subprocess in the worker shares its network and can read its environment, which holds database credentials. |
| RQ | Celery | Two queues, one job type each. RQ is small enough to read, and it supports a JSON serializer. |
| Vite single-page app | Next.js | One dynamic view behind an unguessable URL. No SEO or SSR need. |
| Polling | WebSocket or SSE | Jobs take seconds. Polling survives proxies and restarts with no connection state. |
| Capability URLs | user accounts | Accounts would mean storing personal data in order to protect data that is deleted within days. |

## 8. Licensing boundary

Scapy is GPL-2.0-only. Only the engine imports it, and the engine runs as a separate
program that talks to the rest of the system over a socket. The backend does not
import the engine or scapy. The licence recommendation is in the release checklist.
