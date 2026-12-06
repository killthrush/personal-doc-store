"""Helpers for integration tests that need a migrated scratch database."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"


def alembic_command(url: str, action: str, *args: str) -> None:
    """Run an alembic command against `url` (migrations/env.py reads DATABASE_URL)."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("DATABASE_URL", url)
        getattr(command, action)(Config(str(ALEMBIC_INI)), *args)
