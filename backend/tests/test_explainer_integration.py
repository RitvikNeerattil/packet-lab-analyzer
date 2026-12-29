"""The explain job against a real database."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import Engine, create_engine, delete, select, update
from test_explain import WITH_FINDINGS, good_answer

from packetlab_backend import explainer
from packetlab_backend.explain.providers import ProviderName
from packetlab_backend.explain.service import rule_based
from packetlab_backend.explainer import DatabaseCache, ExplainerSettings
from packetlab_backend.migrate import migrate
from packetlab_backend.schema import analyses, llm_cache
from packetlab_backend.settings import Settings

pytestmark = pytest.mark.integration
RESULT = WITH_FINDINGS[0]


class FakeProvider:
    name: ProviderName = "gemini"
    model = "fake"
    calls = 0

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str:
        self.calls += 1
        return json.dumps(good_answer(user))


@pytest.fixture
def engine(cfg: Settings) -> Iterator[Engine]:
    migrate(cfg)
    engine = create_engine(cfg.db, hide_parameters=True)
    with engine.begin() as conn:
        conn.execute(delete(llm_cache))
    yield engine
    engine.dispose()


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeProvider:
    provider = FakeProvider()
    monkeypatch.setattr(ExplainerSettings, "provider", lambda self: provider)
    return provider


def add(engine: Engine, result: object = None) -> str:
    id, now = uuid4().hex, datetime.now(UTC)
    row = {
        "id": id,
        "storage_name": uuid4().hex,
        "attempt": 2,
        "status": "explaining",
        "size": 1,
        "created_at": now,
        "updated_at": now,
        "expires_at": now + timedelta(days=1),
        "delete_hash": b"0" * 32,
        "result": result or RESULT.model_dump(mode="json"),
        "explanation": rule_based(RESULT).model_dump(mode="json"),
    }
    with engine.begin() as conn:
        conn.execute(analyses.insert().values(**row))
    return id


def load(engine: Engine, id: str) -> Any:
    with engine.connect() as conn:
        return conn.execute(select(analyses).where(analyses.c.id == id)).one()


def test_explains_and_finishes(engine: Engine, fake: FakeProvider) -> None:
    ids = [add(engine), add(engine)]
    for id in ids:
        explainer.job(id, 2)
    rows = [load(engine, id) for id in ids]
    assert [(r.status, r.percent, r.explanation["source"]) for r in rows] == [
        ("done", 100, "llm")
    ] * 2
    assert [r.explanation["cached"] for r in rows] == [False, True]
    assert fake.calls == 1
    assert rows[0].result == RESULT.model_dump(mode="json")


def test_without_a_provider_the_job_still_finishes(engine: Engine) -> None:
    id = add(engine)
    explainer.job(id, 2)
    row = load(engine, id)
    assert (row.status, row.explanation) == ("done", rule_based(RESULT).model_dump(mode="json"))


def test_an_old_attempt_changes_nothing(engine: Engine, fake: FakeProvider) -> None:
    id = add(engine)
    explainer.job(id, 1)
    assert load(engine, id).status == "explaining"
    assert fake.calls == 0


def test_a_deleted_analysis_stays_deleted(engine: Engine, fake: FakeProvider) -> None:
    explainer.job(uuid4().hex, 2)
    assert fake.calls == 0


def test_a_broken_result_fails_the_analysis_quietly(
    engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    id = add(engine, {"summary": "private.example.test"})
    explainer.job(id, 2)
    row = load(engine, id)
    assert (row.status, row.error_code) == ("failed", "INTERNAL_ERROR")
    assert "private" not in caplog.text


def test_expired_cache_rows_are_not_used_and_are_replaced(
    engine: Engine, fake: FakeProvider
) -> None:
    cache = DatabaseCache(engine, 7)
    cache.put("k", fake, {"a": 1})
    assert cache.get("k") == {"a": 1}
    with engine.begin() as conn:
        conn.execute(update(llm_cache).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert cache.get("k") is None
    cache.put("k", fake, {"a": 2})
    assert cache.get("k") == {"a": 2}
