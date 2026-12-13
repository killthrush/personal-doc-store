#!/bin/sh
# Init step for the server: (1) install its dependencies into the shared venv volume, but only when they changed
# (the stamp is a hash of the lockfile + pyproject + Python version), then (2) bring the database schema up to date.
# If either step fails this container exits non-zero and the server does not start.
set -eu

STAMP=/venv/.deps-stamp
WANT="$(cat /work/uv.lock /work/pyproject.toml | sha256sum | cut -d' ' -f1)-$(python -c 'import sys; print(sys.version)' | sha256sum | cut -c1-12)"

if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ]; then
    echo "init: dependencies already match the lockfile ($(cut -c1-12 "$STAMP")); nothing to install"
else
    echo "init: installing the 'server' dependency group from the lockfile"
    (cd /work && uv sync --frozen --no-install-project --only-group server)
    echo "$WANT" > "$STAMP"
fi

echo "init: applying database migrations"
cd /work
/venv/bin/python -m alembic -c /work/alembic.ini upgrade head
echo "init: schema at $(/venv/bin/python -m alembic -c /work/alembic.ini current 2>/dev/null | tail -1)"
