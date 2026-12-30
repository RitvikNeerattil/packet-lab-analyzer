# Packet Lab Analyzer

Upload a packet capture and get a clear analysis: what is in it, what is wrong, why it
matters and what to check next.

![Analysis of a demo capture with a traffic timeline and a list of findings](docs/images/analysis.png)

- **Overview**: protocols per layer, top talkers, conversations, and a timeline that also
  filters the findings.
- **Detections**: 11 types of network problem, found by fixed and
  [documented rules](docs/SPEC.md#6-detection-contract), not by a language model.
- **Explanations**: plain English and troubleshooting steps for every finding. A language
  model can write them if you configure one. It gets numbers and placeholders, never packets,
  payloads or addresses.
- **Hostile files expected**: captures are parsed in a container without network, secrets or
  access to other uploads, and deleted right after parsing.

## Try it

You need Docker with Compose, and nothing else:

```sh
git clone https://github.com/RitvikNeerattil/packet-lab-analyzer.git
cd packet-lab-analyzer
docker compose up --build --wait
```

Open <http://localhost:8080> and pick one of the six demo captures, or upload a `.pcap` or
`.pcapng` file of up to 50 MB. No configuration or API key is needed.

`docker compose down` stops it, and `docker compose down --volumes` also deletes its data.
CI runs these steps from a clean clone on x86-64 Linux. Other platforms are untested.

| One finding, explained | Start page |
|---|---|
| ![An opened finding with its evidence, explanation and troubleshooting steps](docs/images/finding.png) | ![The start page with the upload area and the demo captures](docs/images/home.png) |

It follows the system's dark mode and works on screens from 360 pixels wide.

## What it detects

| Finding | Reported when |
|---|---|
| TCP retransmissions | At least 3 repeated segments, and at least 1% of a flow's data segments |
| TCP zero window | A receiver announces a full buffer twice, or for at least 0.1 s |
| TCP reset storm | One host sends at least 20 resets within 10 s |
| Duplicate IP address | Two MAC addresses keep claiming the same address |
| Gratuitous ARP burst | One MAC address sends at least 5 announcements within 10 s |
| ARP spoofing pattern | One MAC address sends unrequested replies for several addresses that others also claim |
| Double VLAN tag | A frame carries two customer tags (correct provider tagging is not reported) |
| VLAN mismatch | One host shows up in more than one VLAN |
| Reserved VLAN ID | A frame uses VLAN 4095 |
| SNMP trap | A v1 or v2c trap or inform is seen, rated by its type |
| DNS failure | A lookup ends in an error such as NXDOMAIN or SERVFAIL, or gets no answer |

This is a summary. The exact rules, severities, harmless look-alikes and known blind spots
are in the [specification](docs/SPEC.md#6-detection-contract).

### Accuracy

On 610 synthetic held-out captures, the engine reports all 395 expected findings and nothing
else: precision 1.00, recall 1.00. CI measures this again on every run.

**That shows that the detectors follow their specification. It does not predict accuracy on
real networks**, because the test traffic is generated from the same rules. The suite was
also tested itself: of 394 small bugs put into the detectors on purpose, it notices 224.
[docs/ACCURACY.md](docs/ACCURACY.md) explains the method and its limits.

## How it works

```mermaid
flowchart LR
    B[Browser] --> W[web<br/>nginx, React]
    W --> A[api<br/>FastAPI]
    A --> D[(Postgres, Redis)]
    A -->|stores the capture| U[/uploads/]
    D -->|job| K[worker]
    K -->|opens, then deletes| U
    K <-->|one open file in,<br/>JSON out| P[parser<br/>no network, no secrets]
    K --> D
    D -->|job| X[explainer]
    X -->|numbers and placeholders| L[LLM, optional]
    J[janitor] -->|deletes expired data| D
```

1. The API checks the size and type of the upload, stores it under a random name, and queues
   a job in Redis (RQ).
2. The worker opens the file and passes the open file to the parser over a unix socket.
3. The parser reads the capture once, with scapy's file readers and its own decoders, and
   returns statistics and findings as JSON. The worker checks them against a strict schema.
4. The capture is deleted. The result is stored with rule-based explanations.
5. If an LLM is configured, it may replace the text of up to 25 findings. If it fails, or its
   answer does not pass the checks, the rule-based text stays.

The browser polls for the status the whole time. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
has the full design, the threat model, and the reasons for each choice.

## How uploads are handled

Every upload is treated as an attack on the parser.

| | |
|---|---|
| **Limits** | 50 MB per file, 1,000,000 packets, 120 s and 1 GB of memory per capture, 10 uploads per minute and client. No compressed files. |
| **Isolation** | The parser container has no network, no secrets, no view of the uploads, a read-only file system and no privileges. |
| **Sandbox** | Each capture gets a new process. Before it reads the first byte, a seccomp filter takes away opening files, sockets and starting processes. Everything is killed after each job. |
| **Retention** | The capture is deleted when parsing ends, also when it fails. Results are deleted after 7 days, or at once with the delete button. |
| **Never stored** | Payloads, file names and SNMP community strings. The file name stays in your browser. |
| **Access** | No accounts and no list of analyses. Whoever has the link can read the result. Deleting needs a separate token, which stays in the uploader's browser. |
| **LLM** | Off by default. Addresses, MACs and DNS names are replaced with placeholders such as `HOST_1` before anything is sent, and put back afterwards. |

**A result does contain addresses, DNS names and MAC addresses from the capture**, because
they are what a finding is about. Do not upload captures to a server you do not trust, and
treat links as confidential.

Not covered: containers share the kernel of the host, so a kernel exploit could escape. See
[residual risks](docs/ARCHITECTURE.md#6-security-model).

## Explanations by an LLM

Copy `.env.example` to `.env`, set the provider and restart with
`docker compose up --wait`:

```sh
LLM_PROVIDER=anthropic   # or openai, or gemini
LLM_API_KEY=...
#LLM_MODEL=              # required for openai and gemini
```

`openai` also works with any server that offers the same API, through `LLM_BASE_URL`. The
adapters are tested against stand-in servers. No real provider has been called yet, so the
quality of real answers is unknown. Read
[what is sent, and what the provider keeps](docs/DEPLOYMENT.md#explanations-by-an-llm) first.

## Running it for others

The default setup listens on localhost only and has default passwords. Follow
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before anyone else can reach it.

## Development

Python 3.14 with [uv](https://docs.astral.sh/uv/) 0.14, and Node 24:

```sh
uv sync --all-packages
uv run ruff check . && uv run ruff format --check . && uv run mypy engine testgen backend
uv run pytest -m "not integration and not slow"

cd frontend
npm ci && npx playwright install chromium
npm run lint && npm test && npm run build && npx playwright test
```

The engine also runs on its own: `uv run python -m packetlab_engine analyze FILE`. Without
the parser container there is no sandbox around it, so use it on files you trust.

| Folder | |
|---|---|
| `engine/` | Reader, decoders, statistics, detectors, sandboxed parser server |
| `testgen/` | Generator for synthetic captures with known answers, and the scoring |
| `backend/` | API, worker, explainer, janitor |
| `frontend/` | Web interface |
| `demo/pcaps/` | The demo captures, made by the generator |
| `e2e/` | Tests against the running containers |

All captures in this repository are synthetic and use only addresses and names reserved for
documentation. Never commit a real one. [CHANGELOG.md](CHANGELOG.md) lists the changes.

## How it was built

Three AI models worked on this with separate roles, and none of them reviewed its own code:
Claude (architecture, security, integration), Gemini (specification, test plan, reviews) and
GPT (implementation of tickets, reviews). [ORCHESTRATION.md](ORCHESTRATION.md) is the log of
who did what, including the failures and disagreements.

## Licence

No licence has been chosen yet, so the usual copyright rules apply. Note that the engine and
the generator use [scapy](https://scapy.net), which is licensed under GPL-2.0-only.
