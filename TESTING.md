# Testing Guide

## Important: always verify with tests

Do not declare work complete without running the tests. Fix failures; do not just claim the code should work.

1. `task format` and `task lint`
2. `task test:unit`
3. `task test:integration` when changing anything that talks to ClamAV, Ollama, or Postgres
4. `task test:coverage` for a coverage report

## Tiers

| Tier | Location | Marker | Needs |
|---|---|---|---|
| Unit | `tests/unit_tests/` | `unit` | nothing (mock everything external) |
| Integration | `tests/integration_tests/` | `integration` | local services: ClamAV `clamd`, Ollama with `nomic-embed-text`; Postgres once added |
| Slow | either | `slow` | long-running checks |

Markers are strict (`--strict-markers`): register new markers in `pyproject.toml` before using them.

## Environment

Tests run in the project `.venv` (`task init`), built from the pyenv-pinned Python. `test_runs_on_pinned_pyenv_python` fails if the wrong interpreter is used.

Integration tests read `CLAMD_SOCKET` and `OLLAMA_HOST` from the environment and fall back to the Mac server defaults in `.env.example`.

## Safety

- The ClamAV test uses the standard EICAR test string, built from two fragments so the source file itself does not trigger scanners.
- Never put real personal files, credentials, or sensitive content in tests or fixtures.
