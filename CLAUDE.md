# Personal Document Store (docstore)

Python tooling that dedupes, catalogs, classifies, and retrieves a lifetime of personal files (local drives, other machines, iCloud, Google Drive, phones). The full design and its revisions live in `PLAN.md`; read it before making design decisions. Where revisions conflict, the later one wins.

## Key constraints (from PLAN.md)

- **Privacy: content analysis is local only.** Classification runs on local Ollama and ClamAV. Never send file contents to a cloud API. Publishing to external destinations (e.g. Google Photos) is explicit opt-in and never includes `sensitive` items.
- **Catalog is the source of truth** (Postgres). The archive is hash-named: `store/<kind>/<ab>/<sha256>.<ext>`. `kind` is cosmetic and never changes after landing; tags and everything meaningful live in the catalog.
- **Never delete data without proof.** A source file may be removed only when its hash is in the store AND the store copy is confirmed in the backup. Deletion tools default to dry-run and re-hash immediately before deleting.
- **Append-only catalog.** Transition `status`; do not delete rows.
- **Never execute analyzed binaries.** Static analysis only (`pefile`, `lief`, `yara`, ClamAV).

## Python environment (strict)

- **Never use a system or Homebrew Python.** Use pyenv only (`.python-version` pins it). Never call bare `python3`/`python`; use `.venv/bin/...` or `uv`.
- One venv per project (`.venv`, created by `task init`). `uv` manages dependencies; `uv.toml` forbids downloading other Pythons.
- Prefer pip-installable libraries over brew packages. Brew is for native daemons only (ClamAV, Ollama) and tools with no good Python equivalent (`rclone`, later `exiftool`).

## Golden rule: always check tasks first

**Before running any manual command, check `Taskfile.yml` for an existing task.** If none exists, add one and document it here. When adding tasks, read the existing ones first and follow their patterns (quoted `verb:target` names, `dir: "{{.USER_WORKING_DIR}}"`, `silent: false`).

```bash
task init              # create .venv and install everything
task install-deps      # uv sync
task lock-deps         # re-resolve uv.lock
task check-lock        # fail if uv.lock is stale
task test:unit         # fast, no services
task test:integration  # needs clamd + Ollama running locally
task test:coverage     # coverage with branch analysis
task format            # ruff check --fix + ruff format
task lint              # ruff check, ruff format --check, mypy
task clean
```

Planned (added with their code): `start:db`, `stop:db`, `backup:db`, `restore-drill:db`, ingest/scan/batch tasks.

## Testing and verification

**Always run tests before declaring work complete.** If a test fails, fix it. See `TESTING.md`.

1. Make changes in `src/docstore/`.
2. `task format` then `task lint`.
3. `task test:unit` for fast feedback; `task test:integration` when touching service integrations.

## Secrets

I never read `.env` or run any task that handles credentials. Maintain `.env` yourself from `.env.example`. Never commit it.

## Local services (Mac server)

- ClamAV: user-level brew service; socket `/opt/homebrew/var/run/clamav/clamd.sock`; signatures refreshed daily by `~/Library/LaunchAgents/local.freshclam.plist`.
- Ollama: user-level brew service on `127.0.0.1:11434`. Baseline models for benchmarking: `gemma3:12b`, `qwen3:14b`, `nomic-embed-text`.
- Postgres: Docker (to be added). Back up with dumps; never copy a live data directory.

## Repo structure

```
personal-doc-store/
├── src/docstore/        # package (src layout, typed)
├── tests/
│   ├── unit_tests/
│   └── integration_tests/
├── PLAN.md              # design and revisions
├── Taskfile.yml
├── pyproject.toml       # deps + ruff/mypy/pytest config
├── uv.toml, uv.lock, .python-version
├── .editorconfig, .env.example
└── CLAUDE.md, TESTING.md
```

## Known decisions

- Ruff (`ruff format` + `ruff check`) replaces black; line length 120.
- No GitHub Actions: checks run locally through tasks.
- Python 3.14 via pyenv; `requires-python = ">=3.14,<3.15"`.
