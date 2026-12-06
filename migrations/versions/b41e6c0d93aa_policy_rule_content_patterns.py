"""'policy rule: content patterns, skip names, sniff window'

Revision ID: b41e6c0d93aa
Revises: 9c2d41f7a8be
Create Date: 2026-12-06 20:10:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b41e6c0d93aa"
down_revision: str | Sequence[str] | None = "9c2d41f7a8be"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD = (
    "emergency_name_contains", "cred_dir_names", "cred_dir_keep", "cred_file_names", "cred_file_globs",
    "cred_name_contains", "sniff_exts", "pgp_exts", "exclude_dir_names", "exclude_dir_suffixes",
    "exclude_dir_paths", "exclude_file_globs", "include_paths", "repo_marker", "exclude_dotfiles", "sniff_max_bytes",
)  # fmt: skip
_NEW = (*_OLD, "sniff_window_bytes", "content_patterns", "skip_names")


def _in(values: tuple[str, ...]) -> str:
    return "section IN (" + ", ".join(repr(v) for v in values) + ")"


def upgrade() -> None:
    """Allow regex content patterns (case-sensitive values), skip names and the sniff window."""
    op.drop_constraint(op.f("ck_policy_rule_section"), "policy_rule", type_="check")
    op.create_check_constraint(op.f("ck_policy_rule_section"), "policy_rule", _in(_NEW))
    op.drop_constraint(op.f("ck_policy_rule_value_lower"), "policy_rule", type_="check")
    op.create_check_constraint(
        op.f("ck_policy_rule_value_lower"),
        "policy_rule",
        "(section = 'content_patterns' OR value = lower(value)) AND value <> ''",
    )


def downgrade() -> None:
    """Remove the new sections' rows and restore the earlier constraints."""
    op.execute("DELETE FROM policy_rule WHERE section IN ('sniff_window_bytes', 'content_patterns', 'skip_names')")
    op.drop_constraint(op.f("ck_policy_rule_value_lower"), "policy_rule", type_="check")
    op.create_check_constraint(
        op.f("ck_policy_rule_value_lower"), "policy_rule", "value = lower(value) AND value <> ''"
    )
    op.drop_constraint(op.f("ck_policy_rule_section"), "policy_rule", type_="check")
    op.create_check_constraint(op.f("ck_policy_rule_section"), "policy_rule", _in(_OLD))
