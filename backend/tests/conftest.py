from pathlib import Path

import pytest

from packetlab_backend.settings import Settings


@pytest.fixture
def cfg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> Settings:
    if request.node.get_closest_marker("integration") is None:
        monkeypatch.setenv("DATABASE_URL", "postgresql://db.example.test/lab")
        monkeypatch.setenv("REDIS_URL", "redis://redis.example.test")
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("DEMO_DIR", str(tmp_path))
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "64")
    monkeypatch.setenv("RATE_LIMIT_UPLOADS", "100/minute")
    return Settings()
