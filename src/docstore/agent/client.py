"""HTTP client for the docstore server (standard library only)."""

import json
import platform
import urllib.error
import urllib.request
from typing import Any

from docstore.agent import AGENT_VERSION


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"{status}: {message}" if status else message)
        self.status = status


class Client:
    def __init__(self, server: str, token: str | None = None, timeout: float = 30.0) -> None:
        self.server, self.token, self.timeout = server.rstrip("/"), token, timeout

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.server + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        request.add_header("User-Agent", f"docstore-agent/{AGENT_VERSION}")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                result: dict[str, Any] = json.loads(response.read() or b"{}")
                return result
        except urllib.error.HTTPError as error:
            with error:  # releases the connection
                try:
                    detail = json.loads(error.read()).get("detail", error.reason)
                except ValueError:
                    detail = error.reason
            raise ApiError(error.code, str(detail)) from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ApiError(0, f"cannot reach {self.server}: {getattr(error, 'reason', error)}") from error

    @staticmethod
    def _identity() -> dict[str, str]:
        return {"os": f"{platform.system()} {platform.release()}"[:64], "agent_version": AGENT_VERSION}

    def health(self) -> dict[str, Any]:
        return self._call("GET", "/v1/health")

    def enroll(self, code: str) -> dict[str, Any]:
        return self._call("POST", "/v1/enroll", {"code": code, **self._identity()})

    def hello(self) -> dict[str, Any]:
        return self._call("POST", "/v1/hello", self._identity())
