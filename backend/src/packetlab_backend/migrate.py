from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine

from .settings import Settings


def migrate(settings: Settings) -> None:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).with_name("migrations")))
    engine = create_engine(settings.db, hide_parameters=True)
    try:
        with engine.begin() as conn:
            config.attributes["connection"] = conn
            command.upgrade(config, "head")
    finally:
        engine.dispose()


def main() -> None:
    migrate(Settings())
