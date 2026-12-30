"""Tests of the running Compose stack, from the outside and from inside its containers.

    RATE_LIMIT_UPLOADS=40 docker compose up --build --wait
    STACK_URL=http://127.0.0.1:8080 uv run pytest e2e

STACK_LLM=1 tests the stack with e2e/compose.llm.yaml instead.
"""

import json
import os
import re
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest

URL = os.environ.get("STACK_URL", "")
LLM = bool(os.environ.get("STACK_LLM"))
DEMOS = Path(__file__).parents[1] / "demo" / "pcaps"
OURS = ("api", "explainer", "janitor", "parser", "web", "worker")
FINDINGS = {
    "slow-file-transfer": {"tcp_retransmission", "tcp_zero_window"},
    "arp-spoofing": {"arp_spoofing", "arp_duplicate_ip", "arp_gratuitous"},
    "vlan-mixup": {"vlan_mismatch", "vlan_double_tag", "vlan_reserved_id"},
    "switch-outage": {"snmp_trap", "tcp_rst_storm", "dns_failure"},
    "healthy-office": set[str](),
}
FINDINGS["bad-day"] = set().union(*FINDINGS.values())

pytestmark = pytest.mark.skipif(not URL, reason="needs a running stack, set STACK_URL")
without_llm = pytest.mark.skipif(LLM, reason="the stack runs with an LLM")
with_llm = pytest.mark.skipif(not LLM, reason="needs e2e/compose.llm.yaml")

secrets: set[str] = set()  # ids and tokens handed out during the run


@pytest.fixture(scope="module")
def http() -> Iterator[httpx2.Client]:
    with httpx2.Client(base_url=URL, timeout=30) as client:
        yield client


def docker(*args: str, check: bool = True) -> str:
    run = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)  # noqa: S603, S607
    assert not check or run.returncode == 0, run.stderr
    return run.stdout + run.stderr


def inside(service: str, code: str) -> str:
    """Run Python in a container and return what it printed."""
    return docker("compose", "exec", "-T", service, "python", "-c", code).strip()


def inspect(service: str) -> dict[str, Any]:
    details: dict[str, Any] = json.loads(
        docker("inspect", docker("compose", "ps", "-q", service).strip())
    )[0]
    return details


def created(response: httpx2.Response) -> dict[str, Any]:
    assert response.status_code == 202, response.text
    job: dict[str, Any] = response.json()
    secrets.update((job["id"], job["delete_token"]))
    return job


def upload(http: httpx2.Client, data: bytes, name: str = "x.pcap") -> httpx2.Response:
    return http.post("/api/v1/analyses", files={"file": (name, data)})


def finish(http: httpx2.Client, id: str) -> dict[str, Any]:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status: dict[str, Any] = http.get(f"/api/v1/analyses/{id}").json()
        if status["status"] in {"done", "failed"}:
            return status
        time.sleep(0.3)
    raise AssertionError(f"still {status['status']}")


def result(http: httpx2.Client, id: str) -> dict[str, Any]:
    assert finish(http, id)["status"] == "done"
    report: dict[str, Any] = http.get(f"/api/v1/analyses/{id}/result").json()
    return report


@without_llm
def test_the_bundled_demos_are_offered(http: httpx2.Client) -> None:
    assert {demo["name"] for demo in http.get("/api/v1/demos").json()} == set(FINDINGS)
    assert http.get("/api/v1/config").json()["llm_enabled"] is False


@without_llm
@pytest.mark.parametrize("name", FINDINGS)
def test_a_demo_shows_its_findings(http: httpx2.Client, name: str) -> None:
    report = result(http, created(http.post(f"/api/v1/demos/{name}"))["id"])
    assert {finding["type"] for finding in report["findings"]} == FINDINGS[name]
    assert report["explanation"]["source"] == "rule_based"
    assert len(report["explanation"]["per_finding"]) == len(report["findings"])


@without_llm
def test_an_upload_can_be_deleted(http: httpx2.Client) -> None:
    job = created(upload(http, (DEMOS / "arp-spoofing.pcap").read_bytes()))
    path = f"/api/v1/analyses/{job['id']}"
    findings = {f["type"]: f for f in result(http, job["id"])["findings"]}
    assert len(findings) == 3
    assert next(iter(findings["arp_spoofing"]["evidence"])) == "attacker_mac"
    assert http.delete(path, headers={"X-Delete-Token": "0" * 64}).status_code == 403
    assert http.delete(path, headers={"X-Delete-Token": job["delete_token"]}).status_code == 204
    assert http.get(path).status_code == 404
    assert http.get(path + "/result").status_code == 404


@without_llm
def test_bad_uploads_are_refused(http: httpx2.Client) -> None:
    limit = http.get("/api/v1/config").json()["max_upload_bytes"]
    assert upload(http, b"not a capture at all").status_code == 415
    too_big = (DEMOS / "bad-day.pcap").read_bytes()[:24] + bytes(limit)
    assert upload(http, too_big).status_code == 413


@without_llm
def test_a_corrupt_capture_fails_cleanly(http: httpx2.Client) -> None:
    header = (DEMOS / "bad-day.pcap").read_bytes()[:24]
    status = finish(http, created(upload(http, header + b"\xff" * 4096))["id"])
    assert (status["status"], status["error"]["code"]) == ("failed", "CORRUPT_CAPTURE")


@without_llm
def test_pages_carry_the_security_headers(http: httpx2.Client) -> None:
    for path in ("/", "/analyses/" + "0" * 32, "/api/v1/config"):
        response = http.get(path)
        assert response.status_code == 200
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers.get_list("referrer-policy") == ["no-referrer"]
        assert not re.search(r"\d", response.headers.get("server", ""))
    assert http.get("/api/v1/config").headers["cache-control"] == "no-store"
    assert http.get("/assets/missing.js").status_code == 404


@without_llm
@pytest.mark.parametrize("service", [*OURS, "postgres", "redis"])
def test_containers_are_locked_down(service: str) -> None:
    host = inspect(service)["HostConfig"]
    assert host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["Privileged"]
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["Memory"] > 0 and host["PidsLimit"] > 0
    status = docker("compose", "exec", "-T", service, "cat", "/proc/self/status")
    assert re.search(r"^Uid:\t(?!0\t)", status, re.M)
    assert re.search(r"^CapEff:\t0+$", status, re.M) and re.search(
        r"^NoNewPrivs:\t1$", status, re.M
    )


@without_llm
def test_the_parser_is_isolated() -> None:
    details = inspect("parser")
    assert details["HostConfig"]["NetworkMode"] == "none"
    assert [mount["Destination"] for mount in details["Mounts"]] == ["/run/parser"]
    environment = " ".join(details["Config"]["Env"])
    assert not re.search(r"(?i)password|key|token|postgres|redis", environment)
    assert inside("parser", "import os; print(os.listdir('/sys/class/net'))") == "['lo']"
    assert "packetlab_engine.server" in inside(
        "parser", "print(open('/proc/1/cmdline').read().replace(chr(0), ' '))"
    )
    # The images are separate programs: scapy is GPL code and stays with the parser.
    find = "from importlib.util import find_spec as f; print([bool(f(m)) for m in {}])"
    modules = ["scapy", "packetlab_engine", "packetlab_backend", "redis"]
    assert inside("parser", find.format(modules)) == "[True, True, False, False]"
    assert inside("api", find.format(modules)) == "[False, False, True, True]"


@without_llm
def test_each_container_gets_only_what_it_needs() -> None:
    details = {service: inspect(service) for service in OURS}
    mounts = {
        service: {m["Destination"] for m in d["Mounts"] if m["Type"] == "volume"}
        for service, d in details.items()
    }
    uploads = {service for service, paths in mounts.items() if "/uploads" in paths}
    socket = {service for service, paths in mounts.items() if "/run/parser" in paths}
    assert uploads == {"api", "worker", "janitor"} and socket == {"worker", "parser"}
    keys = {s for s, d in details.items() if any("LLM_API_KEY" in e for e in d["Config"]["Env"])}
    assert keys == {"explainer"}
    published = {s for s, d in details.items() if d["HostConfig"]["PortBindings"]}
    assert published == {"web"}
    for service in ("postgres", "redis"):
        assert not inspect(service)["HostConfig"]["PortBindings"]


@without_llm
def test_only_the_explainer_reaches_the_internet() -> None:
    code = """if True:
        import socket, sys
        try:
            address = {address!r} or socket.gethostbyname("example.com")
            socket.create_connection((address, 443), 4).close()
            print(address)
        except OSError:
            print("no way out")
    """
    address = inside("explainer", code.format(address=""))
    assert re.fullmatch(r"[\d.]+", address), address
    for service in ("api", "worker", "janitor", "parser"):
        assert inside(service, code.format(address=address)) == "no way out", service
    # The web image has no Python. The first call shows that nc can connect at all.
    connect = "nc -w 4 -z {} 2>/dev/null && echo connected || echo no way out"
    for target, answer in (("api 8000", "connected"), (f"{address} 443", "no way out")):
        output = docker("compose", "exec", "-T", "web", "sh", "-c", connect.format(target))
        assert answer in output.splitlines(), (target, output)


@without_llm
def test_the_parser_comes_back_after_a_crash(http: httpx2.Client) -> None:
    def starts() -> int:
        return docker("compose", "logs", "parser").count("parser ready")

    before, started = inspect("parser"), starts()
    subprocess.run(["sudo", "kill", "-9", str(before["State"]["Pid"])], check=True)  # noqa: S603, S607
    deadline = time.monotonic() + 30
    while inspect("parser")["RestartCount"] == before["RestartCount"]:
        assert time.monotonic() < deadline
        time.sleep(0.5)
    while starts() <= started:
        assert time.monotonic() < deadline
        time.sleep(0.5)
    report = result(http, created(http.post("/api/v1/demos/vlan-mixup"))["id"])
    assert len(report["findings"]) >= 3


@without_llm
def test_the_rate_limit_counts_clients(http: httpx2.Client) -> None:
    """From this host we look like a TLS proxy, so the header names the client."""
    crowd = {"X-Forwarded-For": "198.51.100.1"}
    for _ in range(100):
        response = http.post("/api/v1/analyses", files={"file": b"no"}, headers=crowd)
        if response.status_code == 429:
            break
        assert response.status_code == 415
    assert response.status_code == 429
    assert 0 < int(response.headers["Retry-After"]) <= 60
    other = {"X-Forwarded-For": "198.51.100.1, 198.51.100.2"}
    response = http.post("/api/v1/analyses", files={"file": b"no"}, headers=other)
    assert response.status_code == 415


@with_llm
def test_an_llm_explains_without_seeing_addresses(http: httpx2.Client) -> None:
    assert http.get("/api/v1/config").json()["llm_enabled"] is True
    report = result(http, created(http.post("/api/v1/demos/arp-spoofing"))["id"])
    explanation = report["explanation"]
    assert (explanation["source"], explanation["provider"]) == ("llm", "openai")
    assert re.fullmatch(r"The stand-in model looked at [\da-f.:]+\.", explanation["summary"])
    sent = docker("compose", "-f", "compose.yaml", "-f", "e2e/compose.llm.yaml", "logs", "fake-llm")
    assert "REQUEST" in sent and "HOST_1" in sent
    for finding in report["findings"]:
        assert finding["key"] not in sent
    assert not re.search(r"\d+\.\d+\.\d+\.\d+|(?:[\da-f]{2}:){5}|example", sent)


def test_nothing_is_left_behind(http: httpx2.Client) -> None:
    """Runs last: no captures on disk, and no ids or tokens in any log."""
    assert secrets
    assert inside("api", "import os; print(os.listdir('/uploads'))") == "[]"
    logs = docker("compose", "logs", "--no-color")
    assert "parser ready" in logs
    assert not [secret for secret in secrets if secret in logs]
