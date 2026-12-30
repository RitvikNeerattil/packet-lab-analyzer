from ipaddress import IPv4Network, IPv6Network
from pathlib import Path

from pydantic import (
    Field,
    PositiveInt,
    PostgresDsn,
    RedisDsn,
    SecretStr,
    ValidationInfo,
    field_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL, make_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_ignore_empty=True, hide_input_in_errors=True, frozen=True)
    database_url: SecretStr = Field(repr=False)
    redis_url: SecretStr = Field(repr=False)
    upload_dir: Path
    demo_dir: Path
    max_upload_bytes: PositiveInt = 52428800
    upload_timeout_seconds: PositiveInt = 300
    parser_socket: Path = Path("/run/parser/parser.sock")
    parse_timeout_seconds: PositiveInt = 120
    janitor_interval_seconds: PositiveInt = 60
    llm_timeout_seconds: float = Field(default=120, gt=0, le=600)

    max_packets: PositiveInt = 1000000
    retention_days: PositiveInt = Field(default=7, le=36500)
    rate_limit_uploads: PositiveInt = 10
    max_queue_depth: PositiveInt = 100
    access_key: SecretStr = Field(default=SecretStr(""), repr=False)
    trusted_proxy: IPv4Network | IPv6Network | None = None
    llm_enabled: bool = False

    @property
    def parse_budget(self) -> int:
        # Deploy at most two workers per parser: one busy job, ours, then cleanup.
        return 2 * self.parse_timeout_seconds + 15

    @property
    def explain_budget(self) -> int:
        # The provider deadline includes retries. Allow time to commit the answer.
        return int(self.llm_timeout_seconds) + 30

    @field_validator("database_url", "redis_url")
    @classmethod
    def validate_url(cls, value: SecretStr, info: ValidationInfo) -> SecretStr:
        raw = value.get_secret_value()
        try:
            if info.field_name == "database_url":
                PostgresDsn(raw)
                if make_url(raw).drivername not in {"postgresql", "postgresql+psycopg"}:
                    raise ValueError
            else:
                RedisDsn(raw)
                if not raw.startswith(("redis://", "rediss://")):
                    raise ValueError
        except ValueError:
            raise ValueError("Invalid service URL") from None
        return value

    @field_validator("rate_limit_uploads", mode="before")
    @classmethod
    def per_minute(cls, value: object) -> object:
        return value.removesuffix("/minute") if isinstance(value, str) else value

    @field_validator("upload_dir", "demo_dir")
    @classmethod
    def absolute(cls, path: Path) -> Path:
        if not path.is_absolute():
            raise ValueError("Expected an absolute directory")
        return path

    @property
    def db(self) -> URL:
        return make_url(self.database_url.get_secret_value()).set(drivername="postgresql+psycopg")
