"""Agent configuration: the server address, this device's name, and its bearer token (a JSON file, mode 0600)."""

import ipaddress
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    server: str
    name: str
    token: str


def config_path() -> Path:
    override = os.environ.get("DOCSTORE_AGENT_CONFIG")
    return Path(override) if override else Path.home() / ".docstore-agent" / "config.json"


def _private_http_host(host: str) -> bool:
    """True for hosts where plain HTTP is acceptable: loopback and the tailnet (which is already encrypted)."""
    if host == "localhost" or host.endswith(".ts.net"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address in TAILNET_V4 or address in TAILNET_V6


def check_server_url(url: str, allow_insecure_http: bool = False) -> str:
    """Normalize the server URL. Plain http is accepted only for loopback and tailnet hosts unless allowed."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("server must look like http://host:port or https://host:port")
    if parsed.scheme == "http" and not allow_insecure_http and not _private_http_host(parsed.hostname):
        raise ConfigError(
            f"refusing plain http to {parsed.hostname}: use https, a tailnet address (100.x or *.ts.net), "
            "or pass --insecure-http if you really mean it"
        )
    return url.rstrip("/")


def save(config: Config, path: Path | None = None) -> Path:
    path = path or config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(asdict(config), indent=2)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # created private, never world-readable
    with os.fdopen(descriptor, "w") as handle:
        handle.write(payload)
    try:
        path.chmod(0o600)  # also tightens a pre-existing file (a no-op on Windows)
    except OSError:
        pass
    return path


def load(path: Path | None = None) -> Config:
    path = path or config_path()
    try:
        data = json.loads(path.read_text())
        return Config(server=data["server"], name=data["name"], token=data["token"])
    except FileNotFoundError as error:
        raise ConfigError(f"not enrolled yet ({path} does not exist): run `enroll` first") from error
    except (ValueError, KeyError) as error:
        raise ConfigError(f"{path} is not a valid agent config") from error
