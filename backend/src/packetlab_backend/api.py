import asyncio
import json
import logging
import secrets
import tempfile
import traceback
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from redis import RedisError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteError
from starlette.middleware.base import RequestResponseEndpoint
from starlette.requests import ClientDisconnect

from .admission import Admission, client_ip
from .settings import Settings
from .store import FAILURES, Store
from .upload import demo_parts, parts, write_upload

logger = logging.getLogger(__name__)

ERRORS = {
    400: ("BAD_REQUEST", "Expected one multipart file field."),
    401: ("UNAUTHORIZED", "A valid access key is required."),
    403: ("INVALID_DELETE_TOKEN", "Invalid delete token."),
    404: ("NOT_FOUND", "Resource not found."),
    405: ("METHOD_NOT_ALLOWED", "Method not allowed."),
    408: ("UPLOAD_TIMEOUT", "Upload exceeded the time limit."),
    409: ("ANALYSIS_NOT_READY", "Analysis is still processing."),
    410: ("ANALYSIS_EXPIRED", "Analysis has expired."),
    413: ("FILE_TOO_LARGE", "Upload exceeds the size limit."),
    415: ("INVALID_PCAP_FORMAT", "Expected a pcap or pcapng capture."),
    422: ("ANALYSIS_FAILED", "Analysis failed."),
    429: ("RATE_LIMITED", "Too many uploads."),
    500: ("INTERNAL_ERROR", "Unexpected server error."),
    503: ("SERVICE_UNAVAILABLE", "Service temporarily unavailable."),
}


def error(status: int, detail: str = "", headers: Mapping[str, str] | None = None) -> JSONResponse:
    code, message = ERRORS.get(status, ("HTTP_ERROR", "Request could not be completed."))
    return JSONResponse({"error": {"code": code, "message": detail or message}}, status, headers)


def timestamp(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    cfg.upload_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    demos = {
        p.stem: p
        for p in sorted(cfg.demo_dir.glob("*"))
        if p.suffix in {".pcap", ".pcapng"} and not p.is_symlink() and p.is_file()
    }
    manifest = cfg.demo_dir / "demos.json"
    about = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {}
    engine = create_engine(cfg.db, hide_parameters=True, connect_args={"connect_timeout": 3})
    store = Store(engine, cfg.upload_dir)
    admission = Admission(cfg, engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            admission.redis.close()
            engine.dispose()

    app = FastAPI(lifespan=lifespan, openapi_url=None, redirect_slashes=False)

    @app.exception_handler(StarletteError)
    async def http_error(request: Request, exc: StarletteError) -> Response:
        return error(exc.status_code, headers=exc.headers)

    @app.middleware("http")
    async def protect(request: Request, call_next: RequestResponseEndpoint) -> Response:
        key = cfg.access_key.get_secret_value()
        try:
            if (
                request.url.path.startswith("/api/v1/")
                and key
                and not secrets.compare_digest(
                    request.headers.get("x-access-key", "").encode(), key.encode()
                )
            ):
                response: Response = error(401)
            else:
                response = await call_next(request)
        except (RedisError, OperationalError) as exc:
            logger.error("Service unavailable (%s)", type(exc).__name__)
            response = error(503)
        except ClientDisconnect:
            response = error(400)
        except Exception as exc:
            frame = traceback.extract_tb(exc.__traceback__, limit=-1)[0]
            route = getattr(request.scope.get("route"), "path", "unmatched")
            logger.error(
                "%s at %s:%d route=%s",
                type(exc).__name__,
                Path(frame.filename).name,
                frame.lineno,
                route,
            )
            response = error(500)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def ready() -> Response:
        failed = []
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            failed.append("postgres")
        try:
            admission.redis.ping()
        except Exception:
            failed.append("redis")
        if failed:
            return error(503, "Unavailable: " + ", ".join(failed))
        return JSONResponse(health())

    @app.get("/api/v1/config")
    def config() -> dict[str, int | bool]:
        return {
            "max_upload_bytes": cfg.max_upload_bytes,
            "max_packets": cfg.max_packets,
            "retention_days": cfg.retention_days,
            "llm_enabled": cfg.llm_enabled,
        }

    @app.get("/api/v1/demos")
    def list_demos() -> list[dict[str, object]]:
        return [
            {
                "name": name,
                "title": name.replace("_", " ").title(),
                "description": "Synthetic capture",
                "expected_highlights": [],
                **about.get(name, {}),
            }
            for name in [*about, *sorted(demos.keys() - about.keys())]
            if name in demos
        ]

    async def submit(request: Request, demo: Path | None = None) -> Response:
        await run_in_threadpool(admission.check, client_ip(request, cfg))
        chunks = demo_parts(demo) if demo else parts(request, cfg.max_upload_bytes)
        committed = False
        path: Path | None = None

        try:
            with tempfile.NamedTemporaryFile(dir=cfg.upload_dir, delete=False) as file:
                path = Path(file.name)
                deadline = asyncio.timeout(cfg.upload_timeout_seconds)
                try:
                    async with deadline:
                        size = await write_upload(file.file, chunks, cfg.max_upload_bytes)
                except TimeoutError:
                    if not deadline.expired():
                        raise
                    raise HTTPException(408) from None
            id = secrets.token_hex(16)
            token = secrets.token_hex(32)
            now = datetime.now(UTC)
            expires = now + timedelta(days=cfg.retention_days)
            await run_in_threadpool(
                admission.submit,
                {
                    "id": id,
                    "storage_name": path.name,
                    "delete_hash": sha256(token.encode()).digest(),
                    "size": size,
                    "created_at": now,
                    "updated_at": now,
                    "expires_at": expires,
                },
            )
            committed = True
            return JSONResponse(
                {
                    "id": id,
                    "delete_token": token,
                    "status": "queued",
                    "stage": "queued",
                    "percent": 0,
                    "created_at": timestamp(now),
                    "expires_at": timestamp(expires),
                    "poll_url": f"/api/v1/analyses/{id}",
                },
                202,
            )
        finally:
            if not committed and path is not None:
                path.unlink(missing_ok=True)

    @app.post("/api/v1/analyses")
    async def upload(request: Request) -> Response:
        return await submit(request)

    @app.post("/api/v1/demos/{name}")
    async def demo(request: Request, name: str) -> Response:
        if name not in demos:
            raise HTTPException(404)
        return await submit(request, demos[name])

    def read(id: str, *, result: bool = False, token: str | None = None) -> Response:
        if len(id) != 32 or any(ch not in "0123456789abcdef" for ch in id):
            return error(404)
        try:
            row = store.lookup(id, result=result, token=token)
        except LookupError:
            return error(404)
        except TimeoutError:
            return error(410)
        except PermissionError:
            return error(403)
        if token is not None:
            return Response(status_code=204)
        meta = {
            "id": id,
            "created_at": timestamp(row.created_at),
            "expires_at": timestamp(row.expires_at),
        }
        if result:
            if row.status != "done":
                return error(422 if row.status == "failed" else 409)
            return JSONResponse({**row.result, **meta, "explanation": row.explanation})
        failure = None
        if row.error_code:
            failure = {"code": row.error_code, "message": FAILURES[row.error_code]}
        return JSONResponse(
            {
                **meta,
                "updated_at": timestamp(row.updated_at),
                "status": row.status,
                "stage": row.stage,
                "percent": row.percent,
                "error": failure,
            }
        )

    @app.get("/api/v1/analyses/{id}")
    def status(id: str) -> Response:
        return read(id)

    @app.get("/api/v1/analyses/{id}/result")
    def result(id: str) -> Response:
        return read(id, result=True)

    @app.delete("/api/v1/analyses/{id}")
    def remove(request: Request, id: str) -> Response:
        return read(id, token=request.headers.get("x-delete-token", ""))

    return app


def main() -> None:
    uvicorn.run(
        create_app(),
        host="0.0.0.0",  # noqa: S104 - listen on all container interfaces
        proxy_headers=False,
        access_log=False,
    )
