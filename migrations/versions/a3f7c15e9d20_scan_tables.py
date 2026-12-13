"""'scan tables'

Revision ID: a3f7c15e9d20
Revises: 7e58e17c7a46
Create Date: 2026-12-13 16:10:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a3f7c15e9d20"
down_revision: str | Sequence[str] | None = "7e58e17c7a46"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "scan",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("agent_id", sa.Integer(), nullable=False),
        sa.Column("machine_id", sa.Integer(), nullable=False),
        sa.Column("root", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("complete", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("files_registered", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("bytes_registered", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("flags_registered", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("errors_registered", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.ForeignKeyConstraint(["agent_id"], ["agent.id"], name=op.f("fk_scan_agent_id_agent")),
        sa.ForeignKeyConstraint(["machine_id"], ["machine.id"], name=op.f("fk_scan_machine_id_machine")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan")),
    )
    op.create_table(
        "scan_error",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("scan_id", sa.BigInteger(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scan.id"], name=op.f("fk_scan_error_scan_id_scan")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_error")),
    )
    op.create_index(op.f("ix_scan_error_scan_id"), "scan_error", ["scan_id"], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f("ix_scan_error_scan_id"), table_name="scan_error")
    op.drop_table("scan_error")
    op.drop_table("scan")
