"""current_classification view

Revision ID: 5b1e0c7a9d42
Revises: 34cd7dfdfa8a
Create Date: 2026-12-06 16:00:00

"""

from collections.abc import Sequence

from alembic import op

revision: str = "5b1e0c7a9d42"
down_revision: str | Sequence[str] | None = "34cd7dfdfa8a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen copy of the view as of prompt v2 (migrations must not import changing application code).
_VIEW = """
CREATE OR REPLACE VIEW current_classification AS
SELECT DISTINCT ON (sha256)
       sha256, source, model, prompt_version, category, title, summary, confidence, sensitive, created_at, id
FROM classification
WHERE category IS NOT NULL
  AND (
    source = 'human'
    OR (
      (raw ->> 'error') IS NULL
      AND (
        (source = 'ollama' AND model = 'gemma3:12b' AND prompt_version = 'v2')
        OR (source = 'rules' AND prompt_version = 'rules-v2')
      )
    )
  )
ORDER BY sha256, (source = 'human') DESC, created_at DESC, id DESC
"""


def upgrade() -> None:
    op.execute(_VIEW)


def downgrade() -> None:
    op.execute("DROP VIEW IF EXISTS current_classification")
