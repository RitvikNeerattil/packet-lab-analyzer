import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from rq import Queue
from rq.serializers import JSONSerializer
from sqlalchemy import select, update
from test_integration import store as store
from test_worker import RESULT

from packetlab_backend import janitor, worker
from packetlab_backend.admission import Admission
from packetlab_backend.schema import analyses, llm_cache
from packetlab_backend.settings import Settings
from packetlab_backend.store import Store
from packetlab_testgen.registry import SCENARIOS, generate, instance_seed

pytestmark = pytest.mark.integration
c = analyses.c
OLD = datetime.now(UTC) - timedelta(hours=1)


def add(db: Store, status: str = "queued") -> tuple[str, Path]:
    db.directory.mkdir(exist_ok=True)
    id = uuid4().hex
    path = db.directory / uuid4().hex
    path.touch()
    with db.engine.begin() as conn:
        conn.execute(
            analyses.insert().values(
                id=id,
                storage_name=path.name,
                status=status,
                created_at=OLD,
                updated_at=OLD,
                expires_at=OLD + timedelta(days=1),
                size=1,
                delete_hash=bytes(32),
            )
        )
    return id, path


@pytest.mark.parametrize("deleted", [True, False])
def test_late_worker(store: Store, deleted: bool) -> None:
    id, path = add(store)

    def race(*args: object) -> object:
        if deleted:
            assert store.delete(id, 1)
        else:
            with store.engine.begin() as conn:
                conn.execute(update(analyses).where(c.id == id).values(attempt=2))
        return RESULT

    with patch.object(worker, "request", side_effect=race):
        worker.parse(id)
    if deleted:
        assert not path.exists()
        with pytest.raises(LookupError):
            store.lookup(id)
    else:
        assert path.exists() and store.lookup(id).status == "parsing"
        assert store.delete(id, 2)


def test_recover(store: Store, cfg: Settings) -> None:
    id, path = add(store)
    with (
        patch.object(worker, "request", return_value=RESULT),
        patch.object(Queue, "enqueue", side_effect=ConnectionError),
    ):
        worker.parse(id)
    assert not path.exists()
    saved = store.lookup(id, result=True)
    assert saved.status == "explaining" and saved.explanation["source"] == "rule_based"
    queued, active = add(store)
    parsing = [add(store, state) for state in ("parsing", "detecting")]
    expired, file = add(store)
    orphan, young = store.directory / "old", store.directory / "young"
    orphan.touch()
    young.touch()
    for item in (orphan, active):
        os.utime(item, (1, 1))
    key = uuid4().hex
    with store.engine.begin() as conn:
        conn.execute(update(analyses).where(c.id == id).values(updated_at=OLD))
        conn.execute(update(analyses).where(c.id == expired).values(expires_at=OLD))
        conn.execute(
            llm_cache.insert().values(
                cache_key=key,
                provider="fake",
                model="fake",
                prompt_version="1",
                reply={},
                expires_at=OLD,
            )
        )
    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(janitor.sweep, store.engine, cfg) for _ in range(2)]
        for future in futures:
            future.result()
    assert store.lookup(id, result=True).explanation == saved.explanation
    assert store.lookup(id).status == "done"
    for job, capture in parsing:
        assert store.lookup(job).error_code == "PARSE_TIMEOUT" and not capture.exists()
    assert active.exists() and young.exists() and not orphan.exists() and not file.exists()
    with pytest.raises(LookupError):
        store.lookup(expired)
    with store.engine.connect() as conn:
        assert conn.scalar(select(llm_cache.c.reply).where(llm_cache.c.cache_key == key)) is None
    with store.engine.begin() as conn:
        conn.execute(update(analyses).where(c.id == queued).values(updated_at=OLD))
    janitor.sweep(store.engine, cfg)
    admission = Admission(cfg, store.engine)
    try:
        assert sum(job.args[0] == queued for job in admission.queue.jobs) == 1
    finally:
        admission.redis.close()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux PID namespaces and SCM_RIGHTS")
def test_real_parser(store: Store, cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "engine" / "tests"))
    from test_server import Server

    # Keep burst workers away from jobs left by other integration tests.
    monkeypatch.setenv("REDIS_URL", cfg.redis_url.get_secret_value().rstrip("/") + "/14")
    cfg = Settings()
    admission = Admission(cfg, store.engine)
    id = uuid4().hex
    store.directory.mkdir(exist_ok=True)
    path = store.directory / uuid4().hex
    name = sorted(SCENARIOS)[0]
    generate(SCENARIOS[name], instance_seed("dev", name, 0)).write_pcap(
        path, nano=SCENARIOS[name].nano
    )
    server = Server(cfg.demo_dir, None, "")
    try:
        monkeypatch.setenv("PARSER_SOCKET", str(server.socket))
        explain = Queue("explain", connection=admission.redis, serializer=JSONSerializer)
        assert admission.queue.count == explain.count == 0
        admission.submit(
            {
                "id": id,
                "storage_name": path.name,
                "created_at": OLD,
                "updated_at": OLD,
                "expires_at": OLD + timedelta(days=1),
                "size": path.stat().st_size,
                "delete_hash": bytes(32),
            }
        )
        for queue, timeout in [
            (admission.queue, cfg.parse_budget + 30),
            (explain, cfg.explain_budget),
        ]:
            (job,) = queue.jobs
            if queue is explain:
                assert job.func_name == "packetlab_backend.explainer.job"
                assert tuple(job.args) == (id, 1)
            assert (
                job.args[0] == id
                and id not in job.id
                and job.description
                and id not in job.description
            )
            assert job.timeout == timeout and job.result_ttl == 0 and job.failure_ttl == 300
            code = (
                "from packetlab_backend.worker import consume; import sys; "
                "consume(sys.argv[1],burst=True)"
            )
            run = subprocess.run(  # noqa: S603
                [sys.executable, "-c", code, queue.name],
                capture_output=True,
                timeout=45,
                check=True,
            )
            output = run.stdout + run.stderr
            assert job.id.encode() in output and id.encode() not in output
            assert not path.exists()
            if queue is admission.queue:
                assert store.lookup(id).status == "explaining"
    finally:
        server.stop()
        admission.redis.close()
    row = store.lookup(id, result=True)
    assert row.status == "done" and row.result["summary"]["packets_parsed"] > 0
    assert row.explanation["source"] == "rule_based"


@pytest.mark.skipif(sys.platform != "linux", reason="Unix socket and O_NOFOLLOW")
def test_lost_parser(store: Store) -> None:
    id, path = add(store)
    worker.parse(id)
    assert store.lookup(id).error_code == "PARSER_UNAVAILABLE"
    assert not path.exists()


def test_bad_file_does_not_block_expiry(store: Store, cfg: Settings) -> None:
    bad, blocked = add(store)
    good, removable = add(store)
    blocked.unlink()
    blocked.mkdir()
    with store.engine.begin() as conn:
        conn.execute(update(analyses).where(c.id.in_([bad, good])).values(expires_at=OLD))
    janitor.sweep(store.engine, cfg)
    assert not removable.exists()
    for id in (bad, good):
        with pytest.raises(LookupError):
            store.lookup(id)
