"""Server-side registry of remote agents: one-time enrollment codes, bearer tokens, revocation.

Only SHA-256 hashes of secrets are stored (both secrets are long random values, so a plain hash is enough). An
enrollment code is single use and expires; exchanging it yields a token that is shown exactly once.
"""

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Engine, text

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O or 1/I
CODE_LENGTH = 12
ENROLL_TTL = timedelta(minutes=30)
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


@dataclass(frozen=True)
class AgentInfo:
    id: int
    name: str


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_code() -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    return "-".join(raw[i : i + 4] for i in range(0, CODE_LENGTH, 4))


def normalize_code(raw: str) -> str:
    """Canonical form of a typed code (case, spaces and dashes forgiven). Raises ValueError when it cannot be one."""
    cleaned = re.sub(r"[\s-]", "", raw).upper()
    if len(cleaned) != CODE_LENGTH or any(ch not in CODE_ALPHABET for ch in cleaned):
        raise ValueError("not an enrollment code")
    return "-".join(cleaned[i : i + 4] for i in range(0, CODE_LENGTH, 4))


def create_enrollment(engine: Engine, name: str, ttl: timedelta = ENROLL_TTL) -> tuple[str, datetime]:
    """Create (or re-arm) an agent and return a fresh one-time code with its expiry. An already-enrolled agent keeps
    working until the new code is exchanged, which then replaces its token."""
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError("agent name must be lowercase letters, digits, '.', '_' or '-' (max 63 characters)")
    code = new_code()
    sql = """
        INSERT INTO agent (name, enroll_code_hash, enroll_expires_at)
        VALUES (:name, :code, now() + :ttl)
        ON CONFLICT ON CONSTRAINT uq_agent_name
        DO UPDATE SET enroll_code_hash = EXCLUDED.enroll_code_hash, enroll_expires_at = EXCLUDED.enroll_expires_at
        RETURNING enroll_expires_at
    """
    with engine.begin() as connection:
        expires = connection.execute(text(sql), {"name": name, "code": hash_secret(code), "ttl": ttl}).scalar_one()
    return code, expires


def exchange_code(engine: Engine, code: str, os_name: str = "", version: str = "") -> tuple[str, str] | None:
    """Trade a one-time code for (agent name, new bearer token). None if the code is unknown, used or expired."""
    try:
        code = normalize_code(code)
    except ValueError:
        return None
    token = secrets.token_urlsafe(32)
    sql = """
        UPDATE agent
        SET token_hash = :token, enroll_code_hash = NULL, enroll_expires_at = NULL, enrolled_at = now(),
            revoked_at = NULL, os = NULLIF(:os, ''), agent_version = NULLIF(:version, '')
        WHERE enroll_code_hash = :code AND enroll_expires_at > now()
        RETURNING name
    """
    with engine.begin() as connection:
        row = connection.execute(
            text(sql), {"token": hash_secret(token), "code": hash_secret(code), "os": os_name, "version": version}
        ).first()
    return (row.name, token) if row else None


def authenticate(engine: Engine, token: str, os_name: str = "", version: str = "") -> AgentInfo | None:
    """The agent a bearer token belongs to (and mark it seen), or None for an unknown or revoked token."""
    sql = """
        UPDATE agent
        SET last_seen_at = now(), os = COALESCE(NULLIF(:os, ''), os),
            agent_version = COALESCE(NULLIF(:version, ''), agent_version)
        WHERE token_hash = :token AND revoked_at IS NULL
        RETURNING id, name
    """
    with engine.begin() as connection:
        row = connection.execute(text(sql), {"token": hash_secret(token), "os": os_name, "version": version}).first()
    return AgentInfo(row.id, row.name) if row else None


def revoke(engine: Engine, name: str) -> bool:
    sql = """
        UPDATE agent SET revoked_at = now(), token_hash = NULL, enroll_code_hash = NULL, enroll_expires_at = NULL
        WHERE name = :name RETURNING id
    """
    with engine.begin() as connection:
        return connection.execute(text(sql), {"name": name}).first() is not None


def list_agents(engine: Engine) -> list[dict[str, object]]:
    sql = """
        SELECT name, os, agent_version, enrolled_at, last_seen_at, revoked_at,
               (enroll_code_hash IS NOT NULL AND enroll_expires_at > now()) AS pending
        FROM agent ORDER BY name
    """
    with engine.connect() as connection:
        return [dict(row._mapping) for row in connection.execute(text(sql))]
