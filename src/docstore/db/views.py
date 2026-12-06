"""SQL for the `current_classification` view: the one authoritative classification per blob.

Precedence: the newest human override wins; otherwise the newest successful row at the CURRENT prompt/rules version
from the primary model (or the audio rules). Older versions and benchmark models stay in `classification` as
history. The view hard-codes versions, so bumping PROMPT_VERSION needs a migration that recreates it (a test fails
until it does).
"""

from docstore.classify import PROMPT_VERSION, RULES_VERSION

PRIMARY_MODEL = "gemma3:12b"


def current_classification_sql(
    prompt_version: str = PROMPT_VERSION, rules_version: str = RULES_VERSION, primary_model: str = PRIMARY_MODEL
) -> str:
    return f"""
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
        (source = 'ollama' AND model = '{primary_model}' AND prompt_version = '{prompt_version}')
        OR (source = 'rules' AND prompt_version = '{rules_version}')
      )
    )
  )
ORDER BY sha256, (source = 'human') DESC, created_at DESC, id DESC
"""
