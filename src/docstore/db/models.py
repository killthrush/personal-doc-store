"""Catalog schema (see PLAN.md). The catalog is append-only: transition state, never delete rows.

Closed vocabularies are TEXT + CHECK constraints rather than Postgres enums, which are painful to migrate.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    REAL,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from docstore.policy import SECTIONS as POLICY_SECTIONS

KINDS = ("documents", "images", "video", "audio", "binaries", "archives", "other")
SENSITIVITY = ("unknown", "none", "sensitive")
LOCATION_STATES = (
    "seen",
    "hashed",
    "planned",
    "collected",
    "classified",
    "excluded",
    "landed",
    "backed_up",
    "delete_eligible",
    "deleted",
)
BATCH_STATES = ("planned", "collecting", "classifying", "landed", "backed_up", "done", "failed")
CLASSIFICATION_SOURCES = ("rules", "ollama", "human")
FLAG_KINDS = ("credential", "emergency_kit", "repo", "excluded_dir", "excluded_file")
SCAN_RESULTS = ("ok", "found", "error")

SHA256_HEX = r"^[0-9a-f]{64}$"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {str: Text, datetime: DateTime(timezone=True), dict[str, Any]: JSONB}


class Machine(Base):
    __tablename__ = "machine"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    os: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Batch(Base):
    __tablename__ = "batch"
    __table_args__ = (CheckConstraint(_in("status", BATCH_STATES), name="status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(server_default="planned")
    planned_bytes: Mapped[int | None] = mapped_column(BigInteger)
    notes: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class Blob(Base):
    """One row per unique content (SHA-256). Milestone timestamps record progress through the pipeline."""

    __tablename__ = "blob"
    __table_args__ = (
        CheckConstraint(f"sha256 ~ '{SHA256_HEX}'", name="sha256_hex"),
        CheckConstraint(_in("kind", KINDS), name="kind"),
        CheckConstraint(_in("sensitivity", SENSITIVITY), name="sensitivity"),
        CheckConstraint("size_bytes >= 0", name="size_nonneg"),
    )

    sha256: Mapped[str] = mapped_column(primary_key=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    mime: Mapped[str | None]
    kind: Mapped[str] = mapped_column(server_default="other")
    kind_rules_version: Mapped[int | None]
    ext: Mapped[str | None]
    clean_name: Mapped[str | None]  # user-chosen canonical restore filename; default is the oldest location's name
    meta: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))
    sensitivity: Mapped[str] = mapped_column(server_default="unknown")
    batch_id: Mapped[int | None] = mapped_column(ForeignKey("batch.id"))
    store_path: Mapped[str | None]
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    collected_at: Mapped[datetime | None]
    classified_at: Mapped[datetime | None]
    landed_at: Mapped[datetime | None]
    verified_at: Mapped[datetime | None]
    backed_up_at: Mapped[datetime | None]


class Location(Base):
    """A place a blob was seen: machine + path. Many locations per blob. Raw path bytes kept for fidelity."""

    __tablename__ = "location"
    __table_args__ = (
        CheckConstraint(_in("state", LOCATION_STATES), name="state"),
        UniqueConstraint("machine_id", "path_raw", name="uq_location_machine_path"),
        Index("ix_location_sha256", "sha256"),
        Index("ix_location_name_trgm", "name", postgresql_using="gin", postgresql_ops={"name": "gin_trgm_ops"}),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sha256: Mapped[str] = mapped_column(ForeignKey("blob.sha256"))
    machine_id: Mapped[int] = mapped_column(ForeignKey("machine.id"))
    path_raw: Mapped[bytes] = mapped_column(LargeBinary)
    path: Mapped[str]  # NFC-normalized text form of the path
    name: Mapped[str]
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    mtime: Mapped[datetime | None]
    state: Mapped[str] = mapped_column(server_default="hashed")
    seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Classification(Base):
    """History of classification results per blob; the newest row wins, human rows override."""

    __tablename__ = "classification"
    __table_args__ = (
        CheckConstraint(_in("source", CLASSIFICATION_SOURCES), name="source"),
        Index("ix_classification_sha256_created", "sha256", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sha256: Mapped[str] = mapped_column(ForeignKey("blob.sha256"))
    source: Mapped[str]
    model: Mapped[str | None]
    prompt_version: Mapped[str | None]
    category: Mapped[str | None]
    title: Mapped[str | None]
    summary: Mapped[str | None]
    confidence: Mapped[float | None] = mapped_column(REAL)
    sensitive: Mapped[bool | None] = mapped_column(Boolean)
    raw: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Tag(Base):
    __tablename__ = "tag"
    __table_args__ = (CheckConstraint("name = lower(name)", name="name_lower"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)


class BlobTag(Base):
    __tablename__ = "blob_tag"
    __table_args__ = (CheckConstraint(_in("source", CLASSIFICATION_SOURCES), name="source"),)

    sha256: Mapped[str] = mapped_column(ForeignKey("blob.sha256"), primary_key=True)
    tag_id: Mapped[int] = mapped_column(ForeignKey("tag.id"), primary_key=True)
    source: Mapped[str] = mapped_column(primary_key=True)
    confidence: Mapped[float | None] = mapped_column(REAL)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ScanResult(Base):
    """Malware scan history (ClamAV). Never executes the file."""

    __tablename__ = "scan_result"
    __table_args__ = (
        CheckConstraint(_in("result", SCAN_RESULTS), name="result"),
        Index("ix_scan_result_sha256", "sha256"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sha256: Mapped[str] = mapped_column(ForeignKey("blob.sha256"))
    engine: Mapped[str]
    engine_version: Mapped[str | None]
    result: Mapped[str]
    signature: Mapped[str | None]
    scanned_at: Mapped[datetime] = mapped_column(server_default=func.now())


class PathFlag(Base):
    """A path the policy kept out of the store: flagged for follow-up or excluded from backups.

    Never holds a hash or content. Directory rows (repo, excluded_dir) cover everything beneath them.
    """

    __tablename__ = "path_flag"
    __table_args__ = (
        CheckConstraint(_in("kind", FLAG_KINDS), name="kind"),
        UniqueConstraint("machine_id", "path_raw", name="uq_path_flag_machine_path"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    machine_id: Mapped[int] = mapped_column(ForeignKey("machine.id"))
    path_raw: Mapped[bytes] = mapped_column(LargeBinary)
    path: Mapped[str]
    kind: Mapped[str]
    rule: Mapped[str]
    size_bytes: Mapped[int] = mapped_column(BigInteger, server_default="0")
    file_count: Mapped[int] = mapped_column(BigInteger, server_default="1")
    seen_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ContextRuleRow(Base):
    """User-defined classification rules keyed on folder names. Lives in the database, not the repo (it is personal
    configuration). Mutable configuration, unlike the catalog: edit or disable rules; each classification records the
    fingerprint of the rule that shaped it, so changing a rule re-queues only the files it matches."""

    __tablename__ = "context_rule"
    __table_args__ = (
        CheckConstraint("path_contains = lower(path_contains) AND path_contains <> ''", name="path_lower"),
        CheckConstraint("kind IS NULL OR " + _in("kind", KINDS), name="kind"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    priority: Mapped[int] = mapped_column(Integer, server_default="100")  # lower runs first; first match wins
    path_contains: Mapped[str]
    kind: Mapped[str | None]
    category: Mapped[str | None]  # forced category (audio only: no model runs for audio)
    allow: Mapped[list[str] | None] = mapped_column(ARRAY(Text))  # model may only choose among these
    hint: Mapped[str | None]  # shown to the model as a folder-context hint
    note: Mapped[str | None]
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class PolicyRuleRow(Base):
    """Personal index-policy rules (extra credential names, exclusions, include overrides such as game-save folders).
    The only copy of the policy used at run time (config/policy.seed.toml just seeds it). Mutable configuration:
    disable rather than delete. Changes apply the next time a folder is indexed."""

    __tablename__ = "policy_rule"
    __table_args__ = (
        CheckConstraint(_in("section", tuple(POLICY_SECTIONS)), name="section"),
        CheckConstraint("(section = 'content_patterns' OR value = lower(value)) AND value <> ''", name="value_lower"),
        UniqueConstraint("section", "value", name="uq_policy_rule"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    section: Mapped[str]
    value: Mapped[str]
    note: Mapped[str | None]
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Agent(Base):
    """A remote device allowed to talk to the server. Only hashes of secrets are stored: the long-lived bearer token
    and the short-lived one-time enrollment code. Revoking clears the token hash; rows are kept for the record."""

    __tablename__ = "agent"
    __table_args__ = (CheckConstraint("name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'", name="name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    token_hash: Mapped[str | None] = mapped_column(unique=True)
    enroll_code_hash: Mapped[str | None] = mapped_column(unique=True)
    enroll_expires_at: Mapped[datetime | None]
    os: Mapped[str | None]
    agent_version: Mapped[str | None]
    enrolled_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Scan(Base):
    """One agent walk of one source tree. `complete` is set only when the walk finished; counts are what the agent
    reported, kept so a later accounting report can compare them with what the catalog holds."""

    __tablename__ = "scan"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id"))
    machine_id: Mapped[int] = mapped_column(ForeignKey("machine.id"))
    root: Mapped[str]  # the agent-side folder scanned (display only)
    started_at: Mapped[datetime] = mapped_column(server_default=func.now())
    finished_at: Mapped[datetime | None]
    complete: Mapped[bool] = mapped_column(server_default=text("false"))
    files_registered: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    bytes_registered: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    flags_registered: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    errors_registered: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))


class ScanError(Base):
    """A file the agent could not read or hash during a scan. Recorded, never silently dropped."""

    __tablename__ = "scan_error"
    __table_args__ = (Index("ix_scan_error_scan_id", "scan_id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan.id"))
    path: Mapped[str]
    reason: Mapped[str]


class AuditAck(Base):
    """A reviewed audit finding the user marked safe. Bound to a digest of the exact value reviewed (not the value),
    so the finding returns if the value ever changes."""

    __tablename__ = "audit_ack"
    __table_args__ = (UniqueConstraint("sha256", "field", "value_digest", name="uq_audit_ack"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sha256: Mapped[str] = mapped_column(ForeignKey("blob.sha256"))
    field: Mapped[str]  # blob.meta key
    value_digest: Mapped[str]
    note: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
