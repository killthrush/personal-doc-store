"""Shared integration fixtures: a scratch database on DATABASE_URL's server, created, migrated, and dropped."""

import os
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests.integration_tests.db_helpers import alembic_command


@pytest.fixture
def scratch_url() -> Iterator[str]:
    server_url = os.environ.get("DATABASE_URL")
    if not server_url:
        pytest.skip("DATABASE_URL not set")
    base = make_url(server_url.replace("postgresql://", "postgresql+psycopg://", 1))
    name = f"docstore_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield base.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def migrated_url(scratch_url: str) -> str:
    alembic_command(scratch_url, "upgrade", "head")
    return scratch_url
