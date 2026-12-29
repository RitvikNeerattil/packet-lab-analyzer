"""The explain job. The only part of the system that talks to an LLM provider."""

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import Field, PositiveInt, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL, Engine, create_engine, func, make_url, select
from sqlalchemy.dialects.postgresql import insert

from .explain.providers import PROVIDERS, Provider, ProviderName
from .explain.reply import PROMPT_VERSION
from .explain.service import explain, fit
from .result import Result
from .schema import analyses, llm_cache
from .store import Store

log = logging.getLogger(__name__)

# Opus 5.6 is the only default: other providers rename their models too often to guess one.
DEFAULT_MODELS = {"anthropic": "claude-opus-5-6"}


class ExplainerSettings(BaseSettings):
    model_config = SettingsConfigDict(hide_input_in_errors=True, frozen=True)
    database_url: SecretStr = Field(repr=False)
    retention_days: PositiveInt = Field(default=7, le=36500)
    llm_provider: ProviderName | None = None
    llm_api_key: SecretStr = Field(default=SecretStr(""), repr=False)
    llm_model: str = ""
    llm_base_url: str | None = None
    llm_timeout_seconds: float = Field(default=120, gt=0, le=600)

    @field_validator("llm_provider", "llm_base_url", mode="before")
    @classmethod
    def empty_means_unset(cls, value: object) -> object:
        return value or None

    @property
    def db(self) -> URL:
        return make_url(self.database_url.get_secret_value()).set(drivername="postgresql+psycopg")

    def provider(self) -> Provider | None:
        """None unless an LLM is configured. A local OpenAI-compatible server needs no key."""
        name, key = self.llm_provider, self.llm_api_key.get_secret_value()
        if name is None or not (key or (name == "openai" and self.llm_base_url)):
            return None
        model = self.llm_model or DEFAULT_MODELS.get(name)
        if model is None:
            log.warning("LLM_MODEL is not set for %s, using rule-based text", name)
            return None
        return PROVIDERS[name](model, key, self.llm_base_url, self.llm_timeout_seconds)


class DatabaseCache:
    """Pseudonymised answers, shared between analyses, dropped after the retention time."""

    def __init__(self, engine: Engine, retention_days: int) -> None:
        self.engine = engine
        self.lifetime = timedelta(days=retention_days)

    def get(self, key: str) -> dict[str, Any] | None:
        c = llm_cache.c
        query = select(c.reply).where(c.cache_key == key, c.expires_at > datetime.now(UTC))
        with self.engine.connect() as conn:
            found: dict[str, Any] | None = conn.scalar(query)
            return found

    def put(self, key: str, provider: Provider, content: dict[str, Any]) -> None:
        row = {
            "provider": provider.name,
            "model": provider.model,
            "prompt_version": PROMPT_VERSION,
            "reply": content,
            "expires_at": datetime.now(UTC) + self.lifetime,
        }
        statement = insert(llm_cache).values(cache_key=key, **row)
        with self.engine.begin() as conn:
            conn.execute(statement.on_conflict_do_update(index_elements=["cache_key"], set_=row))


def run(engine: Engine, settings: ExplainerSettings, id: str, attempt: int) -> bool:
    """Explain one stored result. False if the analysis was deleted or taken over meanwhile."""
    c = analyses.c
    query = select(c.result).where(
        c.id == id,
        c.attempt == attempt,
        c.status == "explaining",
        c.expires_at > func.now(),
    )
    with engine.connect() as conn:
        stored = conn.scalar(query)
    if stored is None:
        return False
    # This container has no upload volume, and the capture is already gone.
    store = Store(engine, Path("/nonexistent"))
    result = Result.model_validate(stored)
    cache = DatabaseCache(engine, settings.retention_days)
    result, explanation = fit(result, explain(result, settings.provider(), cache))
    return store.store_result(
        id, attempt, result.model_dump(mode="json"), explanation.model_dump(mode="json"), final=True
    )


def job(id: str, attempt: int) -> None:
    """RQ entry point."""
    settings = ExplainerSettings()
    engine = create_engine(settings.db, hide_parameters=True, connect_args={"connect_timeout": 3})
    try:
        run(engine, settings, id, attempt)
    except Exception:
        log.error("explain job failed")  # the traceback could quote captured names
        Store(engine, Path("/nonexistent")).fail(id, attempt, "INTERNAL_ERROR")
    finally:
        engine.dispose()
