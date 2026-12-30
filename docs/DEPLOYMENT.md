# Deployment

How to run Packet Lab Analyzer on one Linux server for a small group of people, behind a
proxy that handles TLS. The parts and their isolation are described in
[ARCHITECTURE.md](ARCHITECTURE.md).

CI tests the containers on x86-64. ARM is untested.

## What you need

- A Linux server with a current Docker Engine (25 or later) and the Compose plugin. The
  memory limits of all containers add up to about 4 GB, and the system needs some on top. In
  a test, the idle containers used about 0.5 GB.
- A DNS name that points to it, and ports 80 and 443 open.
- Preferably nothing else on the machine. Containers share its kernel, and this service
  opens files from strangers.

## Set it up

```sh
git clone https://github.com/RitvikNeerattil/packet-lab-analyzer.git
cd packet-lab-analyzer
cp .env.example .env
chmod 600 .env
```

Set at least these in `.env`, each to its own output of `openssl rand -hex 32`:

```sh
POSTGRES_PASSWORD=...
REDIS_PASSWORD=...
ACCESS_KEY=...
```

- Set the passwords **before the first start**. Postgres stores its password when it creates
  the database, so changing it later takes [an extra step](#change-the-database-password).
  Use only letters and digits, because the passwords become part of a URL.
- `ACCESS_KEY` is one shared key that visitors must enter. Without it, anyone who reaches the
  page can upload. The key applies to reading results too.

Then start it:

```sh
docker compose up --build --wait
```

## Put TLS in front

The web container listens on `127.0.0.1:8080`, so only the server itself can reach it. Keep
it that way. If you set `WEB_BIND` to a public address, traffic is not encrypted, and Docker
opens the port past firewalls such as ufw.

[Caddy](https://caddyserver.com) gets certificates by itself. A complete `Caddyfile`:

```
packets.example.org {
	reverse_proxy 127.0.0.1:8080
}
```

With another proxy:

- Run it on the server itself. In a container, it needs the host's network, otherwise it
  cannot reach `127.0.0.1:8080`.
- Send the client's address as the only value of `X-Forwarded-For`, and replace whatever the
  client sent (`proxy_set_header X-Forwarded-For $remote_addr;` in nginx). The rate limit
  counts by this address. The web container accepts the header only from the server itself.
- Allow request bodies a little larger than `MAX_UPLOAD_BYTES`, and do not store them on disk
  (`client_max_body_size 52m;` and `proxy_request_buffering off;` in nginx).
- **Do not log request paths.** They contain the ids of analyses, and an id is all it takes
  to read a result. Caddy does not log requests unless told to. nginx does: use
  `access_log off;`.

## Close the way to internal addresses

Only the explainer can open connections to the outside. It holds the LLM key and never sees a
capture, but it has no need to reach your own network. On a cloud server, block at least the
metadata address, which can hand out credentials:

```sh
sudo iptables -I DOCKER-USER -d 169.254.169.254 -j DROP
```

Such a rule is lost on restart unless you save it, for example with `iptables-persistent`.
The rule needs Docker's iptables backend, which is the default. It covers this one address.
Add a rule for any other internal address that the explainer must not reach.

If you use no LLM, the explainer needs no internet at all. A `compose.override.yaml` next to
`compose.yaml` closes that door as well:

```yaml
networks:
  egress:
    internal: true
```

## Explanations by an LLM

Off by default. To turn it on, set `LLM_PROVIDER`, `LLM_API_KEY`, and `LLM_MODEL` where there
is no default, then run `docker compose up --wait`.

| `LLM_PROVIDER` | `LLM_MODEL` | Notes |
|---|---|---|
| `anthropic` | Default `claude-opus-5-6` | Anthropic keeps requests to this model for 30 days. If your account has a zero data retention agreement, use `claude-opus-5-5`. |
| `openai` | Required | Any compatible server through `LLM_BASE_URL`, such as `https://llm.example.org/v1`. With that setting, the key is optional. |
| `gemini` | Required | |

**What is sent**, for up to 25 findings: type and severity, counts and rates, stall
durations, TCP ports, VLAN numbers and tag types, DNS record types and results, SNMP
versions, message types and standard trap names, and yes/no facts such as whether a trap
used a default community. The total number of findings is sent as well. Every address, MAC,
DNS name and vendor trap id is replaced with a placeholder such as `HOST_1`. **What is not
sent:** packets, payloads, file names, community strings, dates and times, real addresses
and names. The rest can still tell something about your network, so check the terms of the
provider.

An analysis makes one request, and none if the answer is in the cache. With `anthropic`, a
failed request is repeated once. Set a spending limit with the provider anyway.

If the provider fails, users still get the rule-based text. The reason is in
`docker compose logs explainer`.

## Settings

All of them are in [`.env.example`](../.env.example). Apply changes with
`docker compose up --wait`.

| Setting | Default | |
|---|---|---|
| `RETENTION_DAYS` | 7 | Days until results are deleted. Applies to new analyses. |
| `MAX_UPLOAD_BYTES` | 52428800 | 50 MB |
| `MAX_PACKETS` | 1000000 | More packets are ignored, and the result says so |
| `PARSE_TIMEOUT_SECONDS` | 120 | Time limit per capture |
| `UPLOAD_TIMEOUT_SECONDS` | 300 | Time limit per upload |
| `RATE_LIMIT_UPLOADS` | 10 | Uploads per client and minute |
| `MAX_QUEUE_DEPTH` | 100 | More uploads than this are refused until the queue is shorter |

The memory limit of the parser is tested with the default values. Raising the first two
limits is at your own risk.

One capture is parsed at a time. A second worker (`--scale worker=2`) only prepares the next
one. Never run more than two: they would wait for the parser longer than a job may take.

## Look after it

**Status.** `docker compose ps` shows the health of each container. `/healthz` answers for
the web container only.

**Logs.** `docker compose logs api worker explainer janitor`. They contain no payloads, no
file names and no ids of analyses, and are limited to 30 MB per container.

**Updates.**

```sh
git pull
docker compose up --build --wait
docker image prune
```

Database changes are applied on start. The base images are pinned to exact versions, so
security fixes for them arrive only when this repository moves the pins. Install updates of
the server and Docker yourself.

**Backups.** None are needed: everything expires within days. A backup would also keep
results that users have deleted. Keep a copy of `.env` in a safe place.

### Change the database password

```sh
docker compose exec postgres psql -U packetlab -c '\password packetlab'
```

Enter the new password, put it into `.env`, and run `docker compose up --wait`. For the Redis
password and the access key, changing `.env` and running that command is enough.

### Remove everything

```sh
docker compose down --volumes --rmi all
```

## If you expect real attackers

The sandbox assumes that the kernel holds. For a service open to the whole internet, put the
stack on its own virtual machine, away from anything valuable, and replace it regularly. A
runtime such as [gVisor](https://gvisor.dev) for the parser would add a layer between a
capture and the kernel. That is untested here, and it must be able to receive an open file
over a unix socket.
