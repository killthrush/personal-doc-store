"""HTTP API for remote agents. Every route except /v1/health and /v1/enroll needs a bearer token.

Binds to loopback by default (see `docstore serve`); exposing it on a network is a deliberate, separate step.
"""

import time
from collections import deque
from collections.abc import Callable
from importlib import metadata
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Engine

from docstore import agent_registry, policy_rules, scans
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


class BeginRequest(BaseModel):
    source: str = Field(max_length=64)
    root: str = Field(max_length=500)
    os: str = Field(default="", max_length=64)


class FileItem(BaseModel):
    path: str = Field(max_length=4096)  # base64 of the root-relative path, '/' separated
    size: int = Field(ge=0)
    mtime: float | None = None
    sha256: str = Field(max_length=64)


class FilesRequest(BaseModel):
    files: list[FileItem] = Field(max_length=1000)


class FlagItem(BaseModel):
    path: str = Field(max_length=4096)
    kind: str = Field(max_length=32)
    rule: str = Field(max_length=200)
    size_bytes: int = Field(default=0, ge=0)
    file_count: int = Field(default=0, ge=0)


class FlagsRequest(BaseModel):
    flags: list[FlagItem] = Field(max_length=1000)


class ErrorItem(BaseModel):
    path: str = Field(max_length=4096)
    reason: str = Field(max_length=300)


class ErrorsRequest(BaseModel):
    errors: list[ErrorItem] = Field(max_length=1000)


class EndRequest(BaseModel):
    complete: bool


def create_app(engine: Engine, limiter: FailureLimiter | None = None) -> FastAPI:
    limiter = limiter or FailureLimiter()
    app = FastAPI(title="docstore", docs_url=None, redoc_url=None, openapi_url=None)

    def bearer(authorization: Annotated[str | None, Header()] = None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(status_code=401, detail="missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        return token.strip()

    def current_agent(token: Annotated[str, Depends(bearer)]) -> agent_registry.AgentInfo:
        agent = agent_registry.authenticate(engine, token)
        if agent is None:
            raise HTTPException(
                status_code=401, detail="unknown or revoked token", headers={"WWW-Authenticate": "Bearer"}
            )
        return agent

    Agent = Annotated[agent_registry.AgentInfo, Depends(current_agent)]

    def guarded[T](call: Callable[[], T]) -> T:
        try:
            return call()
        except scans.ScanProblem as error:
            raise HTTPException(status_code=400, detail=str(error)) from error

    @app.post("/v1/scan/begin")
    def scan_begin(body: BeginRequest, agent: Agent) -> dict[str, int]:
        return {"scan_id": guarded(lambda: scans.begin(engine, agent.id, body.os, body.source, body.root))}

    @app.post("/v1/scan/{scan_id}/files")
    def scan_files(scan_id: int, body: FilesRequest, agent: Agent) -> dict[str, int]:
        items = [item.model_dump() for item in body.files]
        return {"registered": guarded(lambda: scans.add_files(engine, agent.id, scan_id, items))}

    @app.post("/v1/scan/{scan_id}/flags")
    def scan_flags(scan_id: int, body: FlagsRequest, agent: Agent) -> dict[str, int]:
        items = [item.model_dump() for item in body.flags]
        return {"registered": guarded(lambda: scans.add_flags(engine, agent.id, scan_id, items))}

    @app.post("/v1/scan/{scan_id}/errors")
    def scan_errors(scan_id: int, body: ErrorsRequest, agent: Agent) -> dict[str, int]:
        items = [item.model_dump() for item in body.errors]
        return {"registered": guarded(lambda: scans.add_errors(engine, agent.id, scan_id, items))}

    @app.post("/v1/scan/{scan_id}/end")
    def scan_end(scan_id: int, body: EndRequest, agent: Agent) -> dict[str, Any]:
        scan = guarded(lambda: scans.end(engine, agent.id, scan_id, body.complete))
        return {
            "complete": scan.complete,
            "files": scan.files_registered,
            "bytes": scan.bytes_registered,
            "flags": scan.flags_registered,
            "errors": scan.errors_registered,
        }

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
