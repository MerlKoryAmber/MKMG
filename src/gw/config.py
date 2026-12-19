"""Bootstrap configuration: only what is needed before the database is reachable.

Everything else (thresholds, timeouts, retention, routes) lives in the ``settings`` table
and is edited through the CLI / console (PLAN.md §1.2 п. 7, ADR-0009).
Values come from environment variables; systemd loads them from ``/etc/mkmg/mkmg.env``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

# Peer authentication over the local Unix socket: no password to store (ADR-0009).
DEFAULT_DATABASE_URL = "postgresql+psycopg://mkmg@/mkmg?host=/run/postgresql"
DEFAULT_WEB_HOST = "127.0.0.1"
DEFAULT_WEB_PORT = 8600
DEFAULT_DATA_DIR = "/var/lib/mkmg"
DEFAULT_POLICY_PORT = 10040  # fixed in the generated Postfix config (gw.mail.postfix.POLICY)
DEFAULT_AD_SECRET_FILE = "/etc/mkmg/ad.secret"
DEFAULT_MAIL_KEY_FILE = "/etc/mkmg/mail.key"  # quarantine encryption key (ADR-0012)
ENV_FILE = "/etc/mkmg/mkmg.env"
# Until the console has TLS and auth (stage 5) the web service must stay on loopback (ADR-0009).
# IPv4 loopback only: install.sh and `mkmg health` probe 127.0.0.1 (no IPv6 URL handling needed).
LOOPBACK_HOSTS = ("127.0.0.1",)


@dataclass(frozen=True)
class BootstrapConfig:
    database_url: str
    web_host: str
    web_port: int
    data_dir: str
    policy_port: int = DEFAULT_POLICY_PORT
    ad_secret_file: str = DEFAULT_AD_SECRET_FILE
    mail_key_file: str = DEFAULT_MAIL_KEY_FILE


def load(env: dict[str, str] | None = None) -> BootstrapConfig:
    env = os.environ if env is None else env
    port_raw = env.get("MKMG_WEB_PORT", str(DEFAULT_WEB_PORT))
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ValueError(f"MKMG_WEB_PORT must be an integer, got {port_raw!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"MKMG_WEB_PORT out of range: {port}")
    host = env.get("MKMG_WEB_HOST", DEFAULT_WEB_HOST)
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"MKMG_WEB_HOST must be a loopback address until stage 5, got {host!r}")
    return BootstrapConfig(
        database_url=env.get("MKMG_DATABASE_URL", DEFAULT_DATABASE_URL),
        web_host=host,
        web_port=port,
        data_dir=env.get("MKMG_DATA_DIR", DEFAULT_DATA_DIR),
        ad_secret_file=env.get("MKMG_AD_SECRET_FILE", DEFAULT_AD_SECRET_FILE),
        mail_key_file=env.get("MKMG_MAIL_KEY_FILE", DEFAULT_MAIL_KEY_FILE),
    )


def read_env_file(path: str = ENV_FILE) -> dict[str, str]:
    """KEY=VALUE lines of the bootstrap file, for processes started without systemd (Postfix pipe)."""
    out: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, _, value = line.partition("=")
                    out[key.strip()] = value.strip()
    except OSError:
        pass
    return out


def load_for_cli() -> BootstrapConfig:
    """Environment first; values missing there come from the bootstrap file."""
    merged = {**read_env_file(), **os.environ}
    return load(merged)
