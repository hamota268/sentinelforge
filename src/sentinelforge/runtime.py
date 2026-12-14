"""Runtime helpers shared by the classic CLI and the interactive interface.

The helpers in this module intentionally contain no presentation logic. Both the
argument-driven Typer commands and the interactive menu resolve configuration and
resources through the same code path, which keeps behaviour consistent.
"""

from __future__ import annotations

from pathlib import Path

from sentinelforge.models import AppConfig, WazuhConfig
from sentinelforge.storage import Database


def get_project_root() -> Path:
    """Return the detected SentinelForge project root."""
    from sentinelforge.core import get_project_root as _get_project_root

    return _get_project_root()


def load_app_config(project_root: Path | None = None) -> AppConfig:
    """Load application configuration using the documented precedence rules."""
    from sentinelforge.core import load_config

    root = project_root or get_project_root()
    config_path = root / "configs" / "default.yaml"
    return load_config(config_path if config_path.exists() else None, root)


def open_database(config: AppConfig) -> Database:
    """Open and initialize the configured SQLite database."""
    db = Database(config.db_path)
    db.initialize()
    return db


def build_wazuh_adapter(config: AppConfig):
    """Build a Wazuh adapter from the effective configuration."""
    from sentinelforge.integrations.wazuh import WazuhAdapter

    return WazuhAdapter(config.wazuh)


def wazuh_config_summary(config: WazuhConfig) -> list[tuple[str, str]]:
    """Return a secret-safe summary of the effective Wazuh configuration."""
    manager_password = "configured" if config.password.get_secret_value() else "not set"
    indexer_password = (
        "configured" if config.indexer_password.get_secret_value() else "inherits manager"
    )
    return [
        ("Manager host", config.host or "not set"),
        ("Manager port", str(config.port)),
        ("Manager username", config.username or "not set"),
        ("Manager password", manager_password),
        ("TLS verification", "enabled" if config.verify_tls else "disabled"),
        ("CA certificate", config.ca_cert or "system trust store"),
        ("Request timeout", f"{config.timeout}s"),
        ("Max retries", str(config.max_retries)),
        ("Indexer host", config.effective_indexer_host() or "not set"),
        ("Indexer port", str(config.indexer_port)),
        ("Indexer username", config.effective_indexer_username() or "not set"),
        ("Indexer password", indexer_password),
        ("Fully configured", "yes" if config.is_configured else "no"),
    ]
