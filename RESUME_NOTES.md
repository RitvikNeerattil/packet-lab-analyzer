# Resume notes

Facts for describing this project. Every number was measured, with its source. Nothing here
is an estimate. The project has no known users and has not been deployed.

## What it is

A self-hosted web application. You upload a packet capture (pcap or pcapng), and it shows
traffic statistics and network problems with plain-English explanations and troubleshooting
steps.

## Stack

Python 3.14, FastAPI, Postgres, Redis with RQ, SQLAlchemy, scapy, React 19, TypeScript, Vite,
nginx, Docker Compose, GitHub Actions, pytest, Hypothesis, Playwright.

## Architecture highlights

- Untrusted files are parsed in a container without network or secrets. It receives one open
  file descriptor over a unix socket, so it cannot name or open another upload.
- Each capture gets a new process with resource limits and a seccomp filter, which is
  installed before the first byte is read. All processes are killed after each job.
- The engine reads a capture once, with bounded memory. Every table that depends on the
  capture has a maximum size, and the result says when one was reached.
- Detection uses fixed rules from a written specification. An LLM only rewords findings, and
  is optional. Addresses and names are replaced before sending, and answers are checked
  against a schema and an allow list. Rule-based text is the fallback.
- CI starts the whole system from a clean clone and tests isolation from inside the
  containers.

## Measured numbers

| What | Value | Source |
|---|---|---|
| Finding types | 11 | `docs/SPEC.md`, section 6.2 |
| Detection precision and recall | 1.00 and 1.00 (395 of 395 expected findings, no false positives) on 610 **synthetic** held-out captures | `docs/accuracy/held-out.json`, checked by CI |
| Test scenarios | 122 | same |
| Injected detector bugs that the accuracy suite notices | 224 of 394 (56.9%) | `tools/mutate_detectors.py` |
| Automated tests | 922: 864 Python, 58 frontend (50 of them in a browser) | CI run 52712034415 |
| Statement coverage | 81% of engine and backend, 88% with the capture generator | same run, job `python` |
| Processing time | 100,000 packets, 46.1 MB, in 1.99 s (median of 5 runs, 1.74 to 2.17 s) | `tools/bench_analysis.py` on an Intel Core i5-13600K, Windows 11, without container and sandbox |
| Peak address space with all tables full | 713 MB, with a limit of 1 GB | CI run 52712034415, job `limits` |

How to state them fairly:

- Always say "on synthetic captures" with precision and recall. The captures follow the same
  specification as the detectors, so the score shows that the rules are implemented
  correctly. It says nothing about real networks.
- Coverage leaves out code that runs only in the integration tests or in the sandboxed child
  process. Those tests exist but are not part of the figure.
- No real LLM provider has been called. The adapters were tested against stand-ins.

## Multi-agent orchestration

Three AI models built this in T3 Code: Claude did architecture, security, integration and
part of the implementation. Gemini wrote the specification and test plan and did reviews.
GPT implemented the engine core, detectors, API, worker and the first version of the web
interface, and did reviews. No model reviewed its own work, and each merge needed the approval of a different
model. The one exception is the bootstrap commit. When GPT and later Gemini reached their
usage limits, their work moved to another model or waited.

Examples from [ORCHESTRATION.md](ORCHESTRATION.md):

- A reviewer (Gemini) built a capture that needed 915 MB of memory, where the author's
  (Claude) supposed worst case had needed 551 MB. Two limits were lowered as a result.
- In the design review, GPT pointed out that one parser job could read another user's
  capture. The parser therefore gets a file descriptor instead of the upload folder.
- GPT declined to look for sandbox escapes. That part of the review went to Gemini.
