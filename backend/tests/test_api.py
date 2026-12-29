import asyncio
import os
from collections.abc import Iterator
from ipaddress import IPv4Address
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.types import Message

from packetlab_backend.admission import Admission
from packetlab_backend.api import create_app, main
from packetlab_backend.settings import Settings
from packetlab_backend.upload import MAGIC

URL = "/api/v1/analyses"
PREFIX = b'--abc\r\nContent-Disposition: form-data; name="file"; filename="private"\r\n\r\n'
END = b"\r\n--abc--\r\n"
TYPE = "multipart/form-data; boundary=abc"


@pytest.fixture
def client(cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setattr(Admission, "check", Mock())
    monkeypatch.setattr(Admission, "submit", Mock())
    with TestClient(create_app(cfg), base_url="http://api.example.test") as client:
        yield client


@pytest.mark.parametrize("magic", sorted(MAGIC))
def test_upload(client: TestClient, cfg: Settings, magic: bytes) -> None:
    response = client.post(URL, files={"file": ("../../private", magic + bytes(60))})
    assert response.status_code == 202
    data = response.json()
    assert len(data["id"]) == 32 and len(data["delete_token"]) == 64
    (path,) = cfg.upload_dir.iterdir()
    assert "private" not in path.name and data["id"] not in path.name
    assert path.read_bytes() == magic + bytes(60)
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [
        (b"", 400, "BAD_REQUEST"),
        (PREFIX + b"abc", 400, "BAD_REQUEST"),
        (PREFIX + b"abc" + END, 415, "INVALID_PCAP_FORMAT"),
        (PREFIX.replace(b'="file"', b'="other"') + b"abc" + END, 400, "BAD_REQUEST"),
        (PREFIX + bytes(65) + END, 413, "FILE_TOO_LARGE"),
    ],
)
def test_reject(client: TestClient, cfg: Settings, body: bytes, status: int, code: str) -> None:
    r = client.post(URL, content=body, headers={"content-type": TYPE})
    assert r.status_code == status and r.json()["error"]["code"] == code
    assert not list(cfg.upload_dir.iterdir())


@pytest.mark.parametrize("length", [None, b"1", b"disconnect", b"slow"])
def test_stream(cfg: Settings, monkeypatch: pytest.MonkeyPatch, length: bytes | None) -> None:
    monkeypatch.setattr(Admission, "check", Mock())
    assert cfg.upload_timeout_seconds == 300
    app = create_app(cfg.model_copy(update={"upload_timeout_seconds": 1}))
    headers = [(b"content-type", TYPE.encode())]
    if length == b"1":
        headers.append((b"content-length", length))
    messages: list[Message] = [
        {"type": "http.request", "body": PREFIX + bytes(32), "more_body": True},
        {"type": "http.disconnect"}
        if length == b"disconnect"
        else {"type": "http.request", "body": bytes(64) + END, "more_body": False},
    ]
    sent: list[Message] = []

    async def receive() -> Message:
        if length == b"slow" and len(messages) == 1:
            assert list(cfg.upload_dir.iterdir())
            await asyncio.sleep(2)
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    asyncio.run(
        app(
            {
                "type": "http",
                "method": "POST",
                "path": URL,
                "headers": headers,
                "query_string": b"",
                "scheme": "http",
                "server": ("api.example.test", 80),
                "asgi": {"spec_version": "2.4", "version": "3.0"},
            },
            receive,
            send,
        )
    )
    if length == b"slow":
        assert sent[0]["status"] == 408
        assert b"UPLOAD_TIMEOUT" in sent[1]["body"]
    else:
        assert sent[0]["status"] == (400 if length == b"disconnect" else 413)
    assert not list(cfg.upload_dir.iterdir())


def test_settings_and_key(cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACCESS_KEY", "private-test-value")
    settings = Settings()
    assert "private-test-value" not in repr(settings) and "db.example" not in repr(settings)
    with TestClient(create_app(settings)) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        response = client.get("/api/v1/config")
        assert response.status_code == 401 and response.json()["error"]["code"] == "UNAUTHORIZED"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "no-referrer"
        r = client.get("/api/v1/config", headers={"X-Access-Key": "private-test-value"})
        assert r.json() == {
            "max_upload_bytes": 64,
            "retention_days": 7,
            "max_packets": 1000000,
            "llm_enabled": False,
        }
    monkeypatch.setenv("MAX_PACKETS", "0")
    with pytest.raises(ValidationError):
        Settings()


def test_internal(
    caplog: pytest.LogCaptureFixture,
    client: TestClient,
    cfg: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(Admission, "submit", Mock(side_effect=RuntimeError("private")))
    r = client.post(URL, files={"file": ("private", bytes.fromhex("a1b2c3d4"))})
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "RuntimeError at mock.py:" in caplog.text and "route=" + URL in caplog.text
    assert "private" not in caplog.text and "Traceback" not in caplog.text
    assert "private" not in r.text and not list(cfg.upload_dir.iterdir())


def test_readiness(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "sqlalchemy.engine.Engine.connect", Mock(side_effect=RuntimeError("private"))
    )
    monkeypatch.setattr("redis.Redis.ping", Mock(side_effect=RuntimeError("private")))
    r = client.get("/readyz")
    assert r.status_code == 503 and r.json()["error"]["code"] == "SERVICE_UNAVAILABLE"
    assert "postgres" in r.text and "redis" in r.text and "private" not in r.text


def test_spoofed_proxy(cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    check = Mock()
    monkeypatch.setattr(Admission, "check", check)
    with TestClient(create_app(cfg), client=("192.0.2.10", 1234)) as client:
        client.post(URL, headers={"X-Forwarded-For": "198.51.100.10"})
    check.assert_called_once_with("192.0.2.10")


def test_bind(cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock()
    monkeypatch.setattr("uvicorn.run", run)
    main()
    assert IPv4Address(run.call_args.kwargs["host"]).is_unspecified
    assert not run.call_args.kwargs["proxy_headers"]


def test_method(client: TestClient) -> None:
    r = client.put(URL)
    assert r.status_code == 405 and r.json()["error"]["code"] == "METHOD_NOT_ALLOWED"


def test_ipv6(cfg: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    check = Mock()
    monkeypatch.setattr(Admission, "check", check)
    for peer in ("2001:db8::1", "2001:db8::2"):
        with TestClient(create_app(cfg), client=(peer, 1234)) as client:
            client.post(URL)
        check.assert_called_with("2001:db8::/64")


def test_log_template(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(
        "packetlab_backend.store.Store.lookup", Mock(side_effect=RuntimeError("private"))
    )
    id = "a" * 32
    assert client.get(URL + "/" + id).status_code == 500
    assert "route=" + URL + "/{id}" in caplog.text
    assert id not in caplog.text and "private" not in caplog.text
