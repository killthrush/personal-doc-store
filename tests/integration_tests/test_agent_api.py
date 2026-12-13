"""The agent API against a scratch database, plus an end-to-end run of the real agent CLI over loopback."""

import threading
import time
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text

from docstore import agent_registry, policy_rules
from docstore.agent import cli as agent_cli
from docstore.server.app import FailureLimiter, create_app

pytestmark = pytest.mark.integration


@pytest.fixture
def engine(migrated_url: str) -> Iterator[Engine]:
    engine = create_engine(migrated_url)
    yield engine
    engine.dispose()


def _enroll(client: TestClient, engine: Engine, name: str = "bradbury") -> str:
    code, _ = agent_registry.create_enrollment(engine, name)
    reply = client.post("/v1/enroll", json={"code": code, "os": "Windows 11", "agent_version": "0.1.0"})
    assert reply.status_code == 200, reply.text
    assert reply.json()["name"] == name
    token: str = reply.json()["token"]
    return token


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_is_open_and_everything_else_needs_a_token(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    assert client.get("/v1/health").json() == {"status": "ok"}
    assert client.post("/v1/hello", json={}).status_code == 401
    assert client.post("/v1/hello", json={}, headers=_auth("not-a-real-token")).status_code == 401
    assert client.post("/v1/hello", json={}, headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_enroll_then_hello_returns_the_policy(engine: Engine) -> None:
    policy_rules.add_rule(engine, "exclude_dir_names", "isos")
    policy_rules.add_rule(engine, "content_patterns", "token=AKIA[0-9A-Z]{16}")
    client = TestClient(create_app(engine))
    token = _enroll(client, engine)
    reply = client.post("/v1/hello", json={"os": "Windows 11", "agent_version": "0.1.0"}, headers=_auth(token))
    body = reply.json()
    assert reply.status_code == 200 and body["name"] == "bradbury" and body["protocol"] == 1
    assert body["rules"]["exclude_dir_names"] == ["isos"]
    assert body["rules"]["content_patterns"] == ["token=AKIA[0-9A-Z]{16}"]  # case-sensitive regex survives


def test_codes_are_single_use_and_expire(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    code, _ = agent_registry.create_enrollment(engine, "mac-one")
    assert client.post("/v1/enroll", json={"code": code}).status_code == 200
    assert client.post("/v1/enroll", json={"code": code}).status_code == 401  # already used
    expired, _ = agent_registry.create_enrollment(engine, "mac-two", ttl=timedelta(seconds=-1))
    assert client.post("/v1/enroll", json={"code": expired}).status_code == 401
    assert client.post("/v1/enroll", json={"code": "definitely not a code"}).status_code == 401


def test_only_hashes_of_secrets_are_stored(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    code, _ = agent_registry.create_enrollment(engine, "bradbury")
    with engine.connect() as c:
        pending = c.execute(text("SELECT enroll_code_hash, token_hash FROM agent")).one()
    assert pending.enroll_code_hash != code and pending.token_hash is None
    token = client.post("/v1/enroll", json={"code": code}).json()["token"]
    with engine.connect() as c:
        row = c.execute(text("SELECT * FROM agent")).one()
    assert token not in " ".join(str(value) for value in row) and code not in " ".join(str(v) for v in row)
    assert row.token_hash == agent_registry.hash_secret(token) and row.enroll_code_hash is None


def test_revoked_agents_are_locked_out(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    token = _enroll(client, engine)
    assert client.post("/v1/hello", json={}, headers=_auth(token)).status_code == 200
    assert agent_registry.revoke(engine, "bradbury")
    assert client.post("/v1/hello", json={}, headers=_auth(token)).status_code == 401
    assert not agent_registry.revoke(engine, "nobody")


def test_re_enrolling_rotates_the_token(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    old = _enroll(client, engine)
    new = _enroll(client, engine)  # a new code for the same name replaces the token once exchanged
    assert old != new
    assert client.post("/v1/hello", json={}, headers=_auth(old)).status_code == 401
    assert client.post("/v1/hello", json={}, headers=_auth(new)).status_code == 200


def test_repeated_bad_codes_are_throttled(engine: Engine) -> None:
    client = TestClient(create_app(engine, FailureLimiter(limit=3, window=600.0)))
    code, _ = agent_registry.create_enrollment(engine, "bradbury")
    for _ in range(3):
        assert client.post("/v1/enroll", json={"code": "AAAA-AAAA-AAAA"}).status_code == 401
    assert client.post("/v1/enroll", json={"code": code}).status_code == 429  # even a valid code waits


def test_agent_names_are_validated_and_listed(engine: Engine) -> None:
    for bad in ("", "Has Space", "UPPER", "-lead", "x" * 64):
        with pytest.raises(ValueError):
            agent_registry.create_enrollment(engine, bad)
    agent_registry.create_enrollment(engine, "bradbury")
    rows = agent_registry.list_agents(engine)
    assert [row["name"] for row in rows] == ["bradbury"] and rows[0]["pending"] is True


def test_last_seen_and_identity_are_recorded(engine: Engine) -> None:
    client = TestClient(create_app(engine))
    token = _enroll(client, engine)
    client.post("/v1/hello", json={"os": "Linux 6", "agent_version": "0.2.0"}, headers=_auth(token))
    row = agent_registry.list_agents(engine)[0]
    assert row["os"] == "Linux 6" and row["agent_version"] == "0.2.0" and row["last_seen_at"] is not None


@pytest.fixture
def loopback_server(engine: Engine) -> Iterator[str]:
    """The real server on 127.0.0.1 (this machine only) on an OS-chosen port."""
    server = uvicorn.Server(uvicorn.Config(create_app(engine), host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started
    port = server.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def test_real_agent_cli_enrolls_and_says_hello(
    engine: Engine,
    loopback_server: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DOCSTORE_AGENT_CONFIG", str(tmp_path / "agent.json"))
    policy_rules.add_rule(engine, "exclude_dir_names", "isos")
    code, _ = agent_registry.create_enrollment(engine, "bradbury")
    assert agent_cli.main(["enroll", "--server", loopback_server, "--code", code]) == 0
    assert "enrolled as 'bradbury'" in capsys.readouterr().out
    assert agent_cli.main(["hello"]) == 0
    assert "policy: 1 rules in 1 sections" in capsys.readouterr().out
    assert agent_cli.main(["status"]) == 0
    assert agent_cli.main(["enroll", "--server", loopback_server, "--code", code]) == 1  # the code was already used
    assert "invalid or expired" in capsys.readouterr().err
