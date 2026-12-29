"""RQ consumers and bounded client for the parser supervisor."""

import json
import logging
import os
import socket
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from pydantic import SecretStr
from pydantic_settings import BaseSettings
from redis import Redis
from rq import Queue, Worker
from rq.serializers import JSONSerializer
from sqlalchemy import create_engine, select

from .explain.service import fit, rule_based
from .result import Result
from .schema import analyses
from .settings import Settings
from .store import FAILURES, Store

MAX_LINE = 4 << 20
MAX_TOTAL = (8 << 20) + 256
log = logging.getLogger(__name__)


class LostClaim(Exception):
    pass


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def lines(client: socket.socket, deadline: float) -> Iterator[bytes]:
    total = 0
    pending = bytearray()
    while True:
        client.settimeout(remaining(deadline))
        chunk = client.recv(65536)
        if not chunk:
            if pending:
                raise ValueError
            return
        total += len(chunk)
        if total > MAX_TOTAL:
            raise ValueError
        parts = chunk.split(b"\n")
        for index, part in enumerate(parts):
            if index:
                yield bytes(pending)
                pending.clear()
            pending.extend(part)
            if len(pending) > MAX_LINE:
                raise ValueError


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError
    return data


def failure(code: object) -> str:
    if code == "INVALID_PCAP_FORMAT":
        return "CORRUPT_CAPTURE"
    return code if isinstance(code, str) and code in FAILURES else "INTERNAL_ERROR"


def receive(
    client: socket.socket, deadline: float, progress: Callable[[int], None]
) -> Result | str:
    outcome: Result | str | None = None
    ended = False
    last = 0
    for line in lines(client, deadline):
        if ended:
            raise ValueError
        if not line:  # supervisor inserts a newline even after a complete job line
            continue
        event = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
        if not isinstance(event, dict):
            raise ValueError
        kind = event.get("event")
        if kind == "end" and event.keys() == {"event", "code"}:
            ended = True
            if event["code"] is not None:
                outcome = failure(event["code"])
        elif outcome is not None:
            raise ValueError
        elif kind == "progress":
            percent = event.get("percent")
            if type(percent) is int and last < percent <= 100:
                last = percent
                progress(percent)
        elif kind == "result" and event.keys() == {"event", "result"}:
            outcome = Result.model_validate_json(json.dumps(event["result"], allow_nan=False))
        elif kind == "error" and event.keys() == {"event", "code"}:
            outcome = failure(event["code"])
        else:
            raise ValueError
    if not ended:
        return "PARSER_UNAVAILABLE" if outcome is None else "INTERNAL_ERROR"
    return outcome or "INTERNAL_ERROR"


def request(cfg: Settings, path: Path, progress: Callable[[int], None]) -> Result | str:
    deadline = time.monotonic() + cfg.parse_budget
    with socket.socket(socket.AF_UNIX) as client:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            client.settimeout(remaining(deadline))
            client.connect(str(cfg.parser_socket))
            client.settimeout(remaining(deadline))
            socket.send_fds(client, [b"\x01"], [fd])
        finally:
            os.close(fd)
        return receive(client, deadline, progress)


def run(store: Store, cfg: Settings, id: str, attempt: int) -> None:
    c = analyses.c
    with store.engine.connect() as conn:
        name = conn.scalar(select(c.storage_name).where(c.id == id, c.attempt == attempt))
    if name is None:
        return

    reported = 0

    def progress(percent: int) -> None:
        nonlocal reported
        step = 85 if percent == 100 else percent * 80 // 100
        if step <= reported:
            return
        reported = step
        if percent == 100:
            ok = store.progress(id, attempt, "detecting", "Detecting anomalies", step)
        else:
            ok = store.progress(id, attempt, "parsing", "Parsing capture", step)
        if not ok:
            raise LostClaim

    try:
        result = request(cfg, store.directory / name, progress)
    except OSError:
        result = "PARSER_UNAVAILABLE"
    if isinstance(result, str):
        store.fail(id, attempt, result)
        return
    # Packet limits can end parsing before the last byte.
    progress(100)
    result, explanation = fit(result, rule_based(result))
    if not store.store_result(
        id, attempt, result.model_dump(mode="json"), explanation.model_dump(mode="json")
    ):
        return
    try:
        with Redis.from_url(
            cfg.redis_url.get_secret_value(), socket_timeout=3, socket_connect_timeout=3
        ) as redis:
            Queue("explain", connection=redis, serializer=JSONSerializer).enqueue(
                "packetlab_backend.explainer.job",
                id,
                attempt,
                job_timeout=cfg.explain_budget,
                description="Explain analysis",
                result_ttl=0,
                failure_ttl=300,
            )
    except Exception:
        log.warning("Explanation enqueue failed, leaving fallback for janitor")


def parse(id: str) -> None:
    cfg = Settings()
    engine = create_engine(cfg.db, hide_parameters=True, connect_args={"connect_timeout": 3})
    try:
        store = Store(engine, cfg.upload_dir)
        attempt = store.claim(id)
        if attempt is None:
            return
        try:
            run(store, cfg, id, attempt)
        except LostClaim:
            return
        except Exception:
            store.fail(id, attempt, "INTERNAL_ERROR")
    except Exception as exc:
        log.error("Parse job interrupted (%s)", type(exc).__name__)
    finally:
        engine.dispose()


class Broker(BaseSettings):
    redis_url: SecretStr


def consume(queue: str, *, burst: bool = False) -> None:
    with Redis.from_url(Broker().redis_url.get_secret_value()) as redis:
        Worker(
            [queue], connection=redis, serializer=JSONSerializer, log_job_description=False
        ).work(burst=burst)


def main() -> None:
    consume("parse")


def explain_main() -> None:
    consume("explain")
