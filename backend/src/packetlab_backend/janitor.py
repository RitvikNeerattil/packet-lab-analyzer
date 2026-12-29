"""Recover abandoned work and enforce retention."""

import logging
import time
from datetime import timedelta

from sqlalchemy import Engine, create_engine, delete, func, select, update

from .admission import Admission
from .schema import analyses, llm_cache
from .settings import Settings

log = logging.getLogger(__name__)
c = analyses.c


def expire(engine: Engine, cfg: Settings) -> None:
    directory = cfg.upload_dir
    now = func.now()
    with engine.begin() as conn:
        conn.execute(delete(llm_cache).where(llm_cache.c.expires_at <= now))
    with engine.begin() as conn:
        expired = delete(analyses).where(c.expires_at <= now).returning(c.storage_name)
        for name in conn.scalars(expired):
            try:
                (directory / name).unlink(missing_ok=True)
            except OSError:
                log.warning("Expired file left for orphan cleanup")


def recover(engine: Engine, cfg: Settings) -> None:
    now = func.now()
    with engine.begin() as conn:
        # Lock and recheck stale rows before unlinking. Concurrent progress, deletion
        # and late results either win the lock first or observe the terminal state.
        stale = (
            select(c.id, c.storage_name)
            .where(
                c.status.in_(("parsing", "detecting")),
                c.updated_at < now - timedelta(seconds=cfg.parse_budget + 30),
            )
            .with_for_update(skip_locked=True)
        )
        for id, name in conn.execute(stale):
            try:
                (cfg.upload_dir / name).unlink(missing_ok=True)
            except OSError:
                log.warning("Cannot remove stale capture, retrying next pass")
                continue
            conn.execute(
                update(analyses)
                .where(c.id == id)
                .values(status="failed", stage="Failed", error_code="PARSE_TIMEOUT", updated_at=now)
            )
    with engine.begin() as conn:
        conn.execute(
            update(analyses)
            .where(
                c.status == "explaining",
                c.updated_at < now - timedelta(seconds=2 * cfg.explain_budget),
            )
            .values(status="done", stage="Done", percent=100, updated_at=now)
        )


def requeue(engine: Engine, cfg: Settings) -> None:
    now = func.now()
    with engine.begin() as conn:
        # Renew the queue lease atomically. A crash here delays recovery one pass.
        queued = conn.scalars(
            update(analyses)
            .where(
                c.status == "queued",
                c.updated_at < now - timedelta(seconds=cfg.janitor_interval_seconds),
            )
            .values(updated_at=now)
            .returning(c.id)
        ).all()

    if queued:
        admission = Admission(cfg, engine)
        try:
            # Share admission's lock so a late initial enqueue cannot race this snapshot.
            with admission.redis.lock("parse:admission", timeout=30, blocking_timeout=3):
                waiting = {job.args[0] for job in admission.queue.jobs if job.args}
                for id in queued:
                    if id not in waiting:
                        admission.enqueue(id)
        finally:
            admission.redis.close()


def orphans(engine: Engine, cfg: Settings) -> None:
    directory = cfg.upload_dir
    cutoff = time.time() - cfg.upload_timeout_seconds - 60
    with engine.connect() as conn:
        for path in directory.iterdir():
            try:
                if path.lstat().st_mtime >= cutoff or path.is_dir():
                    continue
                active = select(c.id).where(
                    c.storage_name == path.name, c.status.in_(("queued", "parsing", "detecting"))
                )
                if conn.scalar(active) is None:
                    path.unlink(missing_ok=True)
            except FileNotFoundError:
                continue
            except OSError:
                log.warning("Orphan cleanup failed for one file")


def sweep(engine: Engine, cfg: Settings) -> None:
    for step in (expire, recover, orphans, requeue):
        try:
            step(engine, cfg)
        except Exception as exc:
            log.error("%s interrupted (%s)", step.__name__, type(exc).__name__)


def main() -> None:
    cfg = Settings()
    engine = create_engine(cfg.db, hide_parameters=True, connect_args={"connect_timeout": 3})
    while True:
        sweep(engine, cfg)
        time.sleep(cfg.janitor_interval_seconds)
