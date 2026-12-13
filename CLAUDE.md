# Personal Document Store (docstore)

Python tooling that dedupes, catalogs, classifies, and retrieves a lifetime of personal files (local drives, other machines, iCloud, Google Drive, phones). The full design and its revisions live in `PLAN.md`; read it before making design decisions. Where revisions conflict, the later one wins.

## Key constraints (from PLAN.md)

- **Privacy: content analysis is local only.** Classification runs on local Ollama and ClamAV. Never send file contents to a cloud API. Publishing to external destinations (e.g. Google Photos) is explicit opt-in and never includes `sensitive` items.
- **Privacy boundary = the local Python process.** Only that process (with local Ollama and ClamAV) reads raw files. Raw contents and excerpts never enter Postgres, logs, or my output; never read file contents directly, run a tool and report from its output. The catalog may hold names, titles and Ollama-written summaries, and I may read the database. **Secrets (SSNs, account/card numbers, license keys, passwords, private keys) must never be stored or shown:** they are redacted at classification time and checked by `task audit:redaction` (counts only; `--fix` scrubs). Run the audit before browsing titles/summaries. Names are not a concern; `REDACT_NAMES` is optional and off by default. `report --details` still requires a TTY; relax it only if the user asks.
- **Catalog is the source of truth** (Postgres). The archive is hash-named: `store/<kind>/<ab>/<sha256>.<ext>`. `kind` is cosmetic and never changes after landing; tags and everything meaningful live in the catalog.
- **docstore never deletes from a source device or drive.** The user deletes sources manually, only after confirming an entire device's file set is backed up; docstore provides the per-device accounting that makes that confirmation possible (PLAN.md Rev 13). Photo "junk" verdicts only propose; they never delete.
- **Never delete data without proof.** A source file may be removed only when its hash is in the store AND the store copy is confirmed in the backup. Deletion tools default to dry-run and re-hash immediately before deleting.
- **Append-only catalog.** Transition `status`; do not delete rows. The one exception is `docstore expunge <sha>` (user-initiated, dry-run by default): it removes every record of a blob whose NAME discloses something, after the user renames the file on disk. It never touches files on disk. Never run it on my own initiative.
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

```bash
task start:db          # docker compose up -d --wait db (Postgres 18 + pgvector, loopback only)
task stop:db           # stop, data kept
task backup:db         # pg_dump -Fc to $PGDUMP_DIR (default ./pgdump)
task restore-drill:db  # restore newest dump into a throwaway container and sanity-check
task migrate:db        # alembic upgrade head against DATABASE_URL
task revision:db -- "message"   # autogenerate a migration from src/docstore/db/models.py
task shell:db          # pgcli on DATABASE_URL
```

Schema lives in `src/docstore/db/models.py` (blob, location, machine, batch, classification, tag, blob_tag, scan_result, path_flag, context_rule, policy_rule, audit_ack); change it by editing the models, running `task revision:db`, and reviewing the generated file in `migrations/versions/`. `test_models_match_migrations` fails if they drift.

Pipeline stages (each resumable, works off catalog state; `-- ARGS` go to the `docstore` CLI):

```bash
task index:files -- ~/Downloads --workers 8   # parallel hash + catalog, incremental (priority: dedupe)
task index:files -- ~/Downloads --dry-run      # per-rule counts/sizes of what the policy keeps out (nothing recorded)
task report:dupes                             # duplicate groups and reclaimable space
task report:flags                             # credentials for 1Password, emergency kits, repos, exclusions (paths only)
task scan:malware                             # ClamAV for blobs not yet scanned
task retype:files                             # re-detect types for blobs typed under older rules (after detection fixes)
task classify:files -- --limit 100            # local Ollama (taxonomy v2) + rules for audio; lags safely
task report:progress                          # classification progress by kind (also: report:summary -- -s malware -s progress)
task report:summary -- --list                 # aggregates / filenames; --details needs your own terminal (TTY)
task reconcile:catalog                        # recompute blob sensitivity from human + current-version classifications
task audit:redaction                          # counts leftover identifiers/names (REDACT_NAMES); --fix scrubs; --where lists sha+file+field;
                                              #   --ack <sha> --field <f> marks a reviewed metadata finding safe (bound to that exact value)
task expunge:blob -- <sha> [--yes]            # remove every record of one blob (dry run unless --yes); rename the file on disk first
task policy -- list|add|import|enable|disable   # personal index-policy rules in Postgres (extra credential/exclusion rules, include overrides such as game saves)
task agent -- enroll <name>|list|revoke <name>   # remote agents: one-time enrollment codes, listing, revocation
task build:agent                              # dist/docstore-agent.pyz: the single-file, stdlib-only agent to copy to other devices
task report:sources                           # per-source accounting from agent scans (--source, --expect-files, --expect-bytes)
task start:server | stop:server | logs:server   # agent API server as a Docker service (restart: unless-stopped); published on LOOPBACK unless AGENT_BIND is set in .env (approval first)
task serve:agent                              # agent API server; LOOPBACK ONLY by default; --allow-non-loopback needs the user's approval
task names -- show|set|clear <sha> [name]     # canonical restore filename (default: oldest duplicate's name, sanitized)
task eval:prompt -- -v <variant> --n 20       # compare prompt variants on a local sample (counts only; nothing stored)
```

Folder-context rules are personal, so they live in Postgres (`task rules -- list|add|import|enable|disable`; format example in `config/context_rules.example.toml`), never in the repo; the index policy (repos, dotfiles, logs, app installs, SSH keys, recovery kits, key/token content patterns, include overrides) is rules in Postgres, the only copy used at run time (`task policy -- list|add|import|enable|disable`; `config/policy_rules.example.toml` shows the import format; any bulk seeding is a SQL file; indexing refuses to run on an empty table). Code keeps only the algorithm: precedence, no symlinks, credentials/repos never rescued by include rules, the OpenPGP packet parser. The agent (`src/docstore/agent/`, run on other devices) is standard library only (a unit test enforces it), applies the policy locally, and installs as one `docstore-agent.pyz` file (PLAN.md Rev 15). **Any networking change (binding the server beyond loopback, DNS, Tailscale settings) needs the user's explicit approval first.** Planned (added with their code): batch/land/backup tasks.

## Testing and verification

**Always run tests before declaring work complete.** If a test fails, fix it. See `TESTING.md`.

1. Make changes in `src/docstore/`.
2. `task format` then `task lint`.
3. `task test:unit` for fast feedback; `task test:integration` when touching service integrations.

## Secrets

I never read or print `.env`, and I never run tasks that push credentials to external services. Maintain `.env` yourself from `.env.example` (it must define `POSTGRES_PASSWORD`). Never commit it. Taskfile loads `.env` and docker compose reads it, so the db tasks use it implicitly; to verify compose changes without it I use a throwaway password, temp dirs, and a separate `COMPOSE_PROJECT_NAME`.

## Local services (Mac server)

- ClamAV: user-level brew service; socket `/opt/homebrew/var/run/clamav/clamd.sock`; signatures refreshed daily by `~/Library/LaunchAgents/local.freshclam.plist`.
- Ollama: user-level brew service on `127.0.0.1:11434`. Baseline models for benchmarking: `gemma3:12b`, `qwen3:14b`, `nomic-embed-text`.
- Postgres: Docker Compose (`pgvector/pgvector:pg18-bookworm`, pinned major). Live data is a bind-mounted host folder (`PGDATA_DIR`); back up with `task backup:db` dumps and prove them with `task restore-drill:db`. Never copy the live data directory while running. The restore drill checks that a dump restores and counts tables; it does not yet compare row counts, so extend it once the real schema exists.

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
