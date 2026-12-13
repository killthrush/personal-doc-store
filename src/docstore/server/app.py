"""HTTP API for remote agents. Every route except /v1/health and /v1/enroll needs a bearer token.

Binds to loopback by default (see `docstore serve`); exposing it on a network is a deliberate, separate step.
"""

import time
from collections import deque
from collections.abc import Callable
from importlib import metadata
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Engine

from docstore import agent_registry, policy_rules
from docstore.server import PROTOCOL

FAILED_ENROLLS_ALLOWED = 10
FAILED_ENROLL_WINDOW = 600.0


def server_version() -> str:
    try:
        return metadata.version("docstore")
    except metadata.PackageNotFoundError:
        return "0"


class FailureLimiter:
    """Blocks further enrollment attempts after too many failures inside a time window (guards the one-time code)."""

    def __init__(
        self,
        limit: int = FAILED_ENROLLS_ALLOWED,
        window: float = FAILED_ENROLL_WINDOW,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.limit, self.window, self.clock = limit, window, clock
        self.failures: deque[float] = deque()

    def _prune(self) -> None:
        cutoff = self.clock() - self.window
        while self.failures and self.failures[0] < cutoff:
            self.failures.popleft()

    def blocked(self) -> bool:
        self._prune()
        return len(self.failures) >= self.limit

    def record(self) -> None:
        self.failures.append(self.clock())


class EnrollRequest(BaseModel):
    code: str = Field(max_length=64)
    os: str = Field(default="", max_length=64)
    agent_version: str = Field(default="", max_length=32)


class EnrollResponse(BaseModel):
    name: str
    token: str
    protocol: int


class HelloRequest(BaseModel):
    os: str = Field(default="", max_length=64)
    agent_version: str = Field(default="", max_length=32)


class HelloResponse(BaseModel):
    name: str
    protocol: int
    server_version: str
    rules: dict[str, list[str]]  # the index policy: section -> values (see policy.SECTIONS)


def create_app(engine: Engine, limiter: FailureLimiter | None = None) -> FastAPI:
    limiter = limiter or FailureLimiter()
    app = FastAPI(title="docstore", docs_url=None, redoc_url=None, openapi_url=None)

    def bearer(authorization: Annotated[str | None, Header()] = None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(status_code=401, detail="missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        return token.strip()

    @app.get("/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/enroll")
    def enroll(body: EnrollRequest) -> EnrollResponse:
        if limiter.blocked():
            raise HTTPException(status_code=429, detail="too many failed attempts; wait and try again")
        result = agent_registry.exchange_code(engine, body.code, body.os, body.agent_version)
        if result is None:
            limiter.record()
            raise HTTPException(status_code=401, detail="invalid or expired enrollment code")
        name, token = result
        return EnrollResponse(name=name, token=token, protocol=PROTOCOL)

    @app.post("/v1/hello")
    def hello(body: HelloRequest, token: Annotated[str, Depends(bearer)]) -> HelloResponse:
        agent = agent_registry.authenticate(engine, token, body.os, body.agent_version)
        if agent is None:
            raise HTTPException(
                status_code=401, detail="unknown or revoked token", headers={"WWW-Authenticate": "Bearer"}
            )
        return HelloResponse(
            name=agent.name,
            protocol=PROTOCOL,
            server_version=server_version(),
            rules=policy_rules.load_extra(engine),
        )

    return app
