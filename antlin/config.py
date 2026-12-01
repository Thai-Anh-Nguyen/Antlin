"""Paths and settings.

Secrets never live in the repository:
  ~/.config/antlin/token          bearer token (0600)
  ~/.config/antlin/config.toml    optional overrides
  ~/.local/share/antlin/ca/       private CA (key encrypted with a passphrase, 0600)
  ~/.local/share/antlin/server.*  TLS server key + certificate
"""

from __future__ import annotations

import os
import socket
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PORT = 47823
SERVICE_NAME = "antlin.service"


def _xdg(var: str, fallback: str) -> Path:
    value = os.environ.get(var)
    return Path(value) if value else Path.home() / fallback


def default_hostname() -> str:
    """The mDNS name this machine should answer to, e.g. 'my-laptop.local'."""
    return socket.gethostname().split(".")[0].lower() + ".local"


def default_save_dir() -> Path:
    try:
        out = subprocess.run(
            ["xdg-user-dir", "PICTURES"], capture_output=True, text=True, timeout=2
        ).stdout.strip()
        if out and out != str(Path.home()):
            return Path(out) / "Antlin"
    except (OSError, subprocess.SubprocessError):
        pass
    return Path.home() / "Pictures" / "Antlin"


@dataclass
class Config:
    config_dir: Path = field(default_factory=lambda: _xdg("XDG_CONFIG_HOME", ".config") / "antlin")
    data_dir: Path = field(default_factory=lambda: _xdg("XDG_DATA_HOME", ".local/share") / "antlin")
    hostname: str = field(default_factory=default_hostname)
    bind: str = "::"  # all IPv6 + IPv4 addresses
    port: int = DEFAULT_PORT
    save_dir: Path = field(default_factory=default_save_dir)
    retention_days: int = 7
    max_bytes: int = 25 * 1024 * 1024
    wl_copy: str = "wl-copy"
    notify: bool = True
    mdns: bool = True

    # Derived paths -------------------------------------------------------
    @property
    def token_path(self) -> Path:
        return self.config_dir / "token"

    @property
    def ca_dir(self) -> Path:
        return self.data_dir / "ca"

    @property
    def ca_key(self) -> Path:
        return self.ca_dir / "ca.key"

    @property
    def ca_cert(self) -> Path:
        return self.ca_dir / "ca.crt"

    @property
    def server_key(self) -> Path:
        return self.data_dir / "server.key"

    @property
    def server_cert(self) -> Path:
        return self.data_dir / "server.crt"

    @property
    def url(self) -> str:
        return f"https://{self.hostname}:{self.port}/clip"

    # Loading -------------------------------------------------------------
    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        path = cfg.config_dir / "config.toml"
        if path.exists():
            with path.open("rb") as fh:
                data = tomllib.load(fh)
            for key in ("hostname", "bind", "port", "retention_days", "max_bytes", "wl_copy", "notify", "mdns"):
                if key in data:
                    setattr(cfg, key, data[key])
            if "save_dir" in data:
                cfg.save_dir = Path(data["save_dir"]).expanduser()
        if not cfg.hostname.endswith(".local"):
            cfg.hostname += ".local"
        return cfg


def read_token(cfg: Config) -> str:
    return cfg.token_path.read_text().strip()


def write_private(path: Path, data: str | bytes) -> None:
    """Write a file readable only by the current user (0600), creating parents as 0700."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data.encode() if isinstance(data, str) else data)
    os.chmod(path, 0o600)
