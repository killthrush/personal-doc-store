"""initial catalog schema

Revision ID: cf675528da70
Revises:
Create Date: 2026-12-06 13:14:01.518501

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "cf675528da70"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    # The index on location.name needs trigram ops; do not rely on the container init script.
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.create_table(
        "batch",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("status", sa.Text(), server_default="planned", nullable=False),
        sa.Column("planned_bytes", sa.BigInteger(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "status IN ('planned', 'collecting', 'classifying', 'landed', 'backed_up', 'done', 'failed')",
            name=op.f("ck_batch_status"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_batch")),
    )
    op.create_table(
        "machine",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("os", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_machine")),
        sa.UniqueConstraint("name", name=op.f("uq_machine_name")),
    )
    op.create_table(
        "tag",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.CheckConstraint("name = lower(name)", name=op.f("ck_tag_name_lower")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tag")),
        sa.UniqueConstraint("name", name=op.f("uq_tag_name")),
    )
    op.create_table(
        "blob",
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("mime", sa.Text(), nullable=True),
        sa.Column("kind", sa.Text(), server_default="other", nullable=False),
        sa.Column("kind_rules_version", sa.Integer(), nullable=True),
        sa.Column("ext", sa.Text(), nullable=True),
        sa.Column(
            "meta", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("sensitivity", sa.Text(), server_default="unknown", nullable=False),
        sa.Column("batch_id", sa.Integer(), nullable=True),
        sa.Column("store_path", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("classified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("landed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("backed_up_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('documents', 'images', 'video', 'audio', 'binaries', 'archives', 'other')",
            name=op.f("ck_blob_kind"),
        ),
        sa.CheckConstraint("sensitivity IN ('unknown', 'none', 'sensitive')", name=op.f("ck_blob_sensitivity")),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_blob_sha256_hex")),
        sa.CheckConstraint("size_bytes >= 0", name=op.f("ck_blob_size_nonneg")),
        sa.ForeignKeyConstraint(["batch_id"], ["batch.id"], name=op.f("fk_blob_batch_id_batch")),
        sa.PrimaryKeyConstraint("sha256", name=op.f("pk_blob")),
    )
    op.create_table(
        "blob_tag",
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("tag_id", sa.Integer(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("confidence", sa.REAL(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("source IN ('rules', 'ollama', 'human')", name=op.f("ck_blob_tag_source")),
        sa.ForeignKeyConstraint(["sha256"], ["blob.sha256"], name=op.f("fk_blob_tag_sha256_blob")),
        sa.ForeignKeyConstraint(["tag_id"], ["tag.id"], name=op.f("fk_blob_tag_tag_id_tag")),
        sa.PrimaryKeyConstraint("sha256", "tag_id", "source", name=op.f("pk_blob_tag")),
    )
    op.create_table(
        "classification",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("model", sa.Text(), nullable=True),
        sa.Column("prompt_version", sa.Text(), nullable=True),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("confidence", sa.REAL(), nullable=True),
        sa.Column("sensitive", sa.Boolean(), nullable=True),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("source IN ('rules', 'ollama', 'human')", name=op.f("ck_classification_source")),
        sa.ForeignKeyConstraint(["sha256"], ["blob.sha256"], name=op.f("fk_classification_sha256_blob")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_classification")),
    )
    op.create_index("ix_classification_sha256_created", "classification", ["sha256", "created_at"], unique=False)
    op.create_table(
        "location",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("machine_id", sa.Integer(), nullable=False),
        sa.Column("path_raw", sa.LargeBinary(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("mtime", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.Text(), server_default="hashed", nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "state IN ('seen', 'hashed', 'planned', 'collected', 'classified', 'landed', 'backed_up', "
            "'delete_eligible', 'deleted')",
            name=op.f("ck_location_state"),
        ),
        sa.ForeignKeyConstraint(["machine_id"], ["machine.id"], name=op.f("fk_location_machine_id_machine")),
        sa.ForeignKeyConstraint(["sha256"], ["blob.sha256"], name=op.f("fk_location_sha256_blob")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_location")),
        sa.UniqueConstraint("machine_id", "path_raw", name="uq_location_machine_path"),
    )
    op.create_index(
        "ix_location_name_trgm",
        "location",
        ["name"],
        unique=False,
        postgresql_using="gin",
        postgresql_ops={"name": "gin_trgm_ops"},
    )
    op.create_index("ix_location_sha256", "location", ["sha256"], unique=False)
    op.create_table(
        "scan_result",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.Text(), nullable=False),
        sa.Column("engine", sa.Text(), nullable=False),
        sa.Column("engine_version", sa.Text(), nullable=True),
        sa.Column("result", sa.Text(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=True),
        sa.Column("scanned_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("result IN ('ok', 'found', 'error')", name=op.f("ck_scan_result_result")),
        sa.ForeignKeyConstraint(["sha256"], ["blob.sha256"], name=op.f("fk_scan_result_sha256_blob")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_result")),
    )
    op.create_index("ix_scan_result_sha256", "scan_result", ["sha256"], unique=False)


def downgrade() -> None:
    """Downgrade schema (leaves the shared pg_trgm extension in place)."""
    op.drop_index("ix_scan_result_sha256", table_name="scan_result")
    op.drop_table("scan_result")
    op.drop_index("ix_location_sha256", table_name="location")
    op.drop_index("ix_location_name_trgm", table_name="location")
    op.drop_table("location")
    op.drop_index("ix_classification_sha256_created", table_name="classification")
    op.drop_table("classification")
    op.drop_table("blob_tag")
    op.drop_table("blob")
    op.drop_table("tag")
    op.drop_table("machine")
    op.drop_table("batch")
