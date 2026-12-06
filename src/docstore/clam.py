"""Malware scanning through the local ClamAV daemon. Files are streamed from our process, never executed."""

import os
import threading
from dataclasses import dataclass
from pathlib import Path

import clamd

DEFAULT_SOCKET = "/opt/homebrew/var/run/clamav/clamd.sock"


@dataclass(frozen=True)
class ScanOutcome:
    result: str  # ok | found | error
    signature: str | None
    engine_version: str | None


class Scanner:
    """Thread-safe: each thread gets its own clamd client (a client holds per-call socket state)."""

    def __init__(self, socket_path: str | None = None) -> None:
        self._socket_path = socket_path or os.environ.get("CLAMD_SOCKET", DEFAULT_SOCKET)
        self._local = threading.local()
        self._version: str | None = None

    @property
    def _client(self) -> clamd.ClamdUnixSocket:
        client = getattr(self._local, "client", None)
        if client is None:
            client = self._local.client = clamd.ClamdUnixSocket(self._socket_path)
        return client  # type: ignore[no-any-return]

    def version(self) -> str | None:
        if self._version is None:
            try:
                self._version = str(self._client.version())
            except Exception:  # noqa: BLE001
                return None
        return self._version

    def scan(self, path: Path) -> ScanOutcome:
        try:
            with path.open("rb") as handle:
                status, signature = self._client.instream(handle)["stream"]
        except Exception:  # noqa: BLE001 - a scan failure is data, not a crash
            return ScanOutcome("error", None, self.version())
        if status == "OK":
            return ScanOutcome("ok", None, self.version())
        if status == "FOUND":
            return ScanOutcome("found", signature, self.version())
        return ScanOutcome("error", None, self.version())
