"""'policy rule: scalar sections'

Revision ID: 9c2d41f7a8be
Revises: 0ee42d7fa91b
Create Date: 2026-12-06 19:30:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9c2d41f7a8be"
down_revision: str | Sequence[str] | None = "0ee42d7fa91b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD = (
    "emergency_name_contains", "cred_dir_names", "cred_dir_keep", "cred_file_names", "cred_file_globs",
    "cred_name_contains", "sniff_exts", "pgp_exts", "exclude_dir_names", "exclude_dir_suffixes",
    "exclude_dir_paths", "exclude_file_globs", "include_paths",
)  # fmt: skip
_NEW = (*_OLD, "repo_marker", "exclude_dotfiles", "sniff_max_bytes")


def _in(values: tuple[str, ...]) -> str:
    return "section IN (" + ", ".join(repr(v) for v in values) + ")"


def upgrade() -> None:
    """Allow the single-value sections (repo marker, dotfile exclusion, sniff size)."""
    op.drop_constraint(op.f("ck_policy_rule_section"), "policy_rule", type_="check")
    op.create_check_constraint(op.f("ck_policy_rule_section"), "policy_rule", _in(_NEW))


def downgrade() -> None:
    """Restore the original section list (rows using the new sections must be removed first)."""
    op.execute("DELETE FROM policy_rule WHERE section IN ('repo_marker', 'exclude_dotfiles', 'sniff_max_bytes')")
    op.drop_constraint(op.f("ck_policy_rule_section"), "policy_rule", type_="check")
    op.create_check_constraint(op.f("ck_policy_rule_section"), "policy_rule", _in(_OLD))
