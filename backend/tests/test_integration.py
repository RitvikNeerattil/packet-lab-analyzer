import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_network
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response
from rq import Queue
from sqlalchemy import create_engine, select, update

from packetlab_backend.admission import Admission
from packetlab_backend.api import create_app
from packetlab_backend.migrate import migrate
from packetlab_backend.schema import analyses
from packetlab_backend.settings import Settings
from packetlab_backend.store import FAILURES, Store

pytestmark = pytest.mark.integration
URL = "/api/v1/analyses"
FILES = {"file": ("private", bytes.fromhex("a1b2c3d4"))}


@pytest.fixture
def store(cfg: Settings) -> Iterator[Store]:
    migrate(cfg)
    engine = create_engine(cfg.db, hide_parameters=True)
    try:
        yield Store(engine, cfg.upload_dir)
    finally:
        engine.dispose()


@pytest.fixture
def client(store: Store, cfg: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(cfg), client=("192.0.2.1", 1234)) as client:
        yield client


def check(r: Response, status: int, code: str) -> None:
    assert r.status_code == status
    assert r.json()["error"]["code"] == code and r.json()["error"]["message"]


@pytest.mark.parametrize(
    "state", ["queued", "parsing", "detecting", "explaining", "done", "failed"]
)
def test_delete(client: TestClient, store: Store, state: str) -> None:
    r = client.post(URL, files=FILES)
    assert r.status_code == 202
    data = r.json()
    id, url, token = data["id"], data["poll_url"], data["delete_token"]
    row = store.lookup(id)
    assert row.status == "queued"
    with store.engine.connect() as conn:
        saved = conn.execute(select(analyses).where(analyses.c.id == id)).one()
        assert saved.delete_hash == sha256(token.encode()).digest()
    path = store.directory / saved.storage_name
    assert path.exists()
    attempt = 0
    if state != "queued":
        assert store.claim(id) == 1
        attempt = 1
    if state in {"detecting", "explaining", "done"}:
        assert store.progress(id, 1, "detecting", "Running detectors", 65)
    if state in {"explaining", "done"}:
        assert store.store_result(id, 1, {"warnings": []}, {"source": "rule_based"})
        assert not path.exists()
    if state == "done":
        assert store.store_result(id, 1, {"warnings": []}, {"source": "llm"}, final=True)
    if state == "failed":
        assert store.fail(id, 1, "PARSE_TIMEOUT")
        assert not path.exists()
    status = client.get(url).json()
    assert status["status"] == state and "delete_token" not in status
    result = client.get(url + "/result")
    if state == "done":
        assert result.status_code == 200 and result.json()["explanation"]["source"] == "llm"
    elif state == "failed":
        assert status["error"]["code"] == "PARSE_TIMEOUT"
        check(result, 422, "ANALYSIS_FAILED")
    else:
        check(result, 409, "ANALYSIS_NOT_READY")
    check(client.delete(url), 403, "INVALID_DELETE_TOKEN")
    check(client.delete(url, headers={"X-Delete-Token": "wrong"}), 403, "INVALID_DELETE_TOKEN")
    assert client.delete(url, headers={"X-Delete-Token": token}).status_code == 204
    assert not path.exists() and not store.fail(id, attempt, "INTERNAL_ERROR")
    check(client.get(url), 404, "NOT_FOUND")
    check(client.delete(url), 404, "NOT_FOUND")


def test_claim(client: TestClient, store: Store) -> None:
    id = client.post(URL, files=FILES).json()["id"]
    barrier = Barrier(2)

    def claim() -> int | None:
        barrier.wait(timeout=5)
        return store.claim(id)

    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(claim) for _ in range(2)]
        assert {f.result() for f in futures} == {1, None}
    assert not store.progress(id, 0, "parsing", "Stale", 42)
    assert not store.store_result(id, 0, {}, {})
    assert not store.fail(id, 0, "PARSER_OOM")
    assert not store.delete(id, 0)
    assert store.lookup(id).status == "parsing" and list(store.directory.iterdir())
    assert store.delete(id, 1)


@pytest.mark.parametrize("code", sorted(FAILURES))
def test_fail(client: TestClient, store: Store, code: str) -> None:
    data = client.post(URL, files=FILES).json()
    assert store.fail(data["id"], 0, code)
    assert client.get(data["poll_url"]).json()["error"]["code"] == code


def test_expiry(client: TestClient, store: Store) -> None:
    data = client.post(URL, files=FILES).json()
    with store.engine.begin() as conn:
        conn.execute(
            update(analyses)
            .where(analyses.c.id == data["id"])
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    for suffix in ("", "/result"):
        check(client.get(data["poll_url"] + suffix), 410, "ANALYSIS_EXPIRED")
    assert store.claim(data["id"]) is None


def test_recovery(client: TestClient, store: Store) -> None:
    observed = []

    def enqueue(name: str, id: str, **options: object) -> None:
        observed.append(store.lookup(id).status)
        raise ConnectionError

    with patch.object(Queue, "enqueue", side_effect=enqueue):
        response = client.post(URL, files=FILES)
    assert response.status_code == 202 and observed == ["queued"]
    assert store.lookup(response.json()["id"]).status == "queued"
    assert list(store.directory.iterdir())


def test_demo(cfg: Settings, store: Store) -> None:
    path = cfg.demo_dir / "demo.pcap"
    path.write_bytes(FILES["file"][1])
    with TestClient(create_app(cfg), client=("192.0.2.2", 1234)) as client:
        assert client.get("/readyz").status_code == 200
        listed = client.get("/api/v1/demos").json()
        assert [(d["name"], d["title"]) for d in listed] == [("demo", "Demo")]
        check(client.post("/api/v1/demos/unknown"), 404, "NOT_FOUND")
        r = client.post("/api/v1/demos/demo")
        assert r.status_code == 202
        admission = Admission(cfg, store.engine)
        job = admission.queue.jobs[-1]
        assert job.func_name == "packetlab_backend.worker.parse"
        assert job.args == [r.json()["id"]]
        assert store.delete(r.json()["id"], 0) and path.exists()
        admission.redis.close()


def test_the_bundled_demos_are_described_and_in_order(cfg: Settings, store: Store) -> None:
    folder = Path(__file__).resolve().parents[2] / "demo" / "pcaps"
    bundled = cfg.model_copy(update={"demo_dir": folder})
    with TestClient(create_app(bundled), client=("192.0.2.2", 1234)) as client:
        listed = client.get("/api/v1/demos").json()
    assert [d["name"] for d in listed] == list(json.loads((folder / "demos.json").read_text()))
    assert len(listed) == len(list(folder.glob("*.pcap")))
    for demo in listed:
        assert demo.keys() == {"name", "title", "description", "expected_highlights"}
        assert demo["description"] and demo["expected_highlights"]


def test_limits(cfg: Settings, store: Store) -> None:
    limited = cfg.model_copy(
        update={"rate_limit_uploads": 1, "trusted_proxy": ip_network("192.0.2.3/32")}
    )
    with TestClient(create_app(limited), client=("192.0.2.3", 1234)) as client:
        headers = {"X-Forwarded-For": "198.51.100.1"}
        assert client.post(URL, files=FILES, headers=headers).status_code == 202
        r = client.post(URL, files=FILES, headers=headers)
        check(r, 429, "RATE_LIMITED")
        assert 1 <= int(r.headers["retry-after"]) <= 60
        headers["X-Forwarded-For"] = "198.51.100.2"
        assert client.post(URL, files=FILES, headers=headers).status_code == 202
    with TestClient(create_app(cfg.model_copy(update={"max_queue_depth": 1}))) as client:
        check(client.post(URL, files=FILES), 503, "SERVICE_UNAVAILABLE")
