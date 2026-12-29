from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from secrets import compare_digest
from typing import Literal

from sqlalchemy import Engine, RowMapping, delete, func, select, update

from .schema import analyses as jobs

c = jobs.c
FAILURES = {
    "CORRUPT_CAPTURE": "Capture data is corrupt.",
    "UNSUPPORTED_LINK_TYPE": "Unsupported link type.",
    "PARSE_TIMEOUT": "Capture parsing exceeded the 120s wall-clock limit.",
    "PARSER_OOM": "Parser exceeded its memory limit.",
    "PARSER_UNAVAILABLE": "Parser unavailable.",
    "INTERNAL_ERROR": "Analysis could not be completed.",
}


class Store:
    def __init__(self, engine: Engine, directory: Path):
        self.engine = engine
        self.directory = directory

    def claim(self, id: str) -> int | None:
        statement = (
            update(jobs)
            .where(c.id == id, c.status == "queued", c.expires_at > func.now())
            .values(
                attempt=c.attempt + 1,
                status="parsing",
                stage="Parsing capture",
                updated_at=func.now(),
            )
            .returning(c.attempt)
        )
        with self.engine.begin() as conn:
            number: int | None = conn.scalar(statement)
            return number

    def _write(
        self,
        id: str,
        attempt: int,
        states: tuple[str, ...],
        *,
        cleanup: bool = False,
        **values: object,
    ) -> bool:
        match = (c.id == id, c.attempt == attempt, c.status.in_(states), c.expires_at > func.now())
        with self.engine.begin() as conn:
            if cleanup:
                name = conn.scalar(select(c.storage_name).where(*match).with_for_update())
                if name is None:
                    return False
                (self.directory / name).unlink(missing_ok=True)
            return (
                conn.execute(
                    update(jobs).where(*match).values(**values, updated_at=func.now())
                ).rowcount
                == 1
            )

    def progress(
        self,
        id: str,
        attempt: int,
        status: Literal["parsing", "detecting", "explaining"],
        stage: str,
        percent: int,
    ) -> bool:
        states = ("parsing", "detecting") if status == "detecting" else (status,)
        return self._write(id, attempt, states, status=status, stage=stage, percent=percent)

    def store_result(
        self,
        id: str,
        attempt: int,
        result: dict[str, object],
        explanation: dict[str, object],
        *,
        final: bool = False,
    ) -> bool:
        return self._write(
            id,
            attempt,
            ("explaining",) if final else ("parsing", "detecting"),
            cleanup=True,
            result=result,
            explanation=explanation,
            status="done" if final else "explaining",
            stage="Done" if final else "Explaining",
            percent=100 if final else 90,
        )

    def fail(self, id: str, attempt: int, code: str) -> bool:
        if code not in FAILURES:
            raise ValueError("Unknown failure code")
        return self._write(
            id,
            attempt,
            ("queued", "parsing", "detecting", "explaining"),
            cleanup=True,
            status="failed",
            stage="Failed",
            error_code=code,
        )

    def delete(self, id: str, attempt: int) -> bool:
        with self.engine.begin() as conn:
            name = conn.scalar(
                delete(jobs).where(c.id == id, c.attempt == attempt).returning(c.storage_name)
            )
            if name is None:
                return False
            (self.directory / name).unlink(missing_ok=True)
            return True

    def lookup(self, id: str, *, result: bool = False, token: str | None = None) -> RowMapping:
        fields = [
            c.id,
            c.status,
            c.stage,
            c.percent,
            c.created_at,
            c.updated_at,
            c.expires_at,
            c.error_code,
        ]
        if result:
            fields.extend((c.result, c.explanation))
        if token is not None:
            fields.extend((c.delete_hash, c.storage_name, c.attempt))
        with self.engine.begin() as conn:
            query = select(*fields).where(c.id == id)
            if token is not None:
                query = query.with_for_update()
            row = conn.execute(query).mappings().first()
            if row is None:
                raise LookupError
            if row.expires_at <= datetime.now(UTC):
                raise TimeoutError
            if token is not None:
                if not compare_digest(sha256(token.encode()).digest(), row.delete_hash):
                    raise PermissionError
                (self.directory / row.storage_name).unlink(missing_ok=True)
                conn.execute(delete(jobs).where(c.id == id, c.attempt == row.attempt))
            return row
