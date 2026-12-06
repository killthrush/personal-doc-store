"""Database connection helpers: DATABASE_URL from the environment, forced onto the psycopg (v3) driver."""

import os

from sqlalchemy import Engine, create_engine


def database_url() -> str:
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL is not set (define it in .env; `task` loads it)")
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix) :]
    return url


def make_engine() -> Engine:
    return create_engine(database_url())
