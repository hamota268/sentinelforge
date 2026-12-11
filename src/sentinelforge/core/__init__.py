"""Configuration management for SentinelForge."""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from pydantic import SecretStr

from sentinelforge.core.env import load_dotenv, parse_bool_env
from sentinelforge.models import AppConfig, WazuhConfig

_DEFAULT_CONFIG = {
    "db_path": "data/sentinelforge.db",
    "scenarios_dir": "scenarios",
    "reports_dir": "reports",
    "templates_dir": "templates",
    "default_timeout": 30,
    "detection_window_seconds": 300,
    "grace_period_seconds": 60,
    "clock_skew_seconds": 0.0,
    "log_level": "INFO",
}


def _parse_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def load_wazuh_config(existing: dict | None = None) -> WazuhConfig:
    """Build WazuhConfig from YAML defaults overridden by environment variables."""
    base = dict(existing or {})
    host = os.environ.get("WAZUH_HOST", base.get("host", "")).strip()
    port = _parse_int_env("WAZUH_PORT", int(base.get("port", 55000)))
    username = os.environ.get("WAZUH_USERNAME", base.get("username", "")).strip()
    password_raw = os.environ.get("WAZUH_PASSWORD", base.get("password", ""))
    verify_tls = parse_bool_env(
        os.environ.get("WAZUH_VERIFY_TLS"),
        default=bool(base.get("verify_tls", True)),
    )
    ca_cert = os.environ.get("WAZUH_CA_CERT", base.get("ca_cert", "")).strip()
    timeout = _parse_int_env("WAZUH_TIMEOUT", int(base.get("timeout", 10)))
    max_retries = _parse_int_env("WAZUH_MAX_RETRIES", int(base.get("max_retries", 3)))

    indexer_host = os.environ.get("WAZUH_INDEXER_HOST", base.get("indexer_host", "")).strip()
    indexer_port = _parse_int_env("WAZUH_INDEXER_PORT", int(base.get("indexer_port", 9200)))
    indexer_username = os.environ.get(
        "WAZUH_INDEXER_USERNAME", base.get("indexer_username", "")
    ).strip()
    indexer_password_raw = os.environ.get(
        "WAZUH_INDEXER_PASSWORD", base.get("indexer_password", "")
    )

    return WazuhConfig(
        host=host,
        port=port,
        username=username,
        password=SecretStr(password_raw),
        verify_tls=verify_tls,
        ca_cert=ca_cert,
        timeout=timeout,
        max_retries=max_retries,
        indexer_host=indexer_host,
        indexer_port=indexer_port,
        indexer_username=indexer_username,
        indexer_password=SecretStr(indexer_password_raw),
    )


def load_config(
    config_path: Path | None = None,
    project_root: Path | None = None,
    env_path: Path | None = None,
) -> AppConfig:
    """Load configuration from YAML file, .env file, and environment variables."""
    root = project_root or get_project_root()
    dotenv_file = env_path or (root / ".env")
    load_dotenv(dotenv_file, override=False)

    config_data = dict(_DEFAULT_CONFIG)

    if config_path and config_path.exists():
        with open(config_path, encoding="utf-8") as f:
            user_config = yaml.safe_load(f) or {}
            config_data.update(user_config)

    if os.environ.get("SENTINELFORGE_DB_PATH"):
        config_data["db_path"] = os.environ["SENTINELFORGE_DB_PATH"]
    if os.environ.get("SENTINELFORGE_LOG_LEVEL"):
        config_data["log_level"] = os.environ["SENTINELFORGE_LOG_LEVEL"]

    # Resolve relative paths against project root when project_root was provided
    if project_root:
        for key in ("db_path", "scenarios_dir", "reports_dir", "templates_dir"):
            val = config_data.get(key, "")
            p = Path(val)
            if not p.is_absolute():
                config_data[key] = str(project_root / p)

    wazuh_section = config_data.pop("wazuh", None)
    wazuh_cfg = load_wazuh_config(wazuh_section if isinstance(wazuh_section, dict) else None)
    if wazuh_cfg.ca_cert and project_root:
        ca_p = Path(wazuh_cfg.ca_cert)
        if not ca_p.is_absolute():
            wazuh_cfg = wazuh_cfg.model_copy(update={"ca_cert": str(project_root / ca_p)})

    config_data["wazuh"] = wazuh_cfg
    return AppConfig(**config_data)


def get_project_root() -> Path:
    """Find the project root by looking for pyproject.toml or configs/."""
    cwd = Path.cwd()
    for parent in [cwd, *cwd.parents]:
        if (parent / "pyproject.toml").exists() or (parent / "configs").exists():
            return parent
    return cwd


def ensure_directories(config: AppConfig) -> None:
    """Create necessary directories."""
    for dir_path in (config.reports_dir, Path(config.db_path).parent):
        Path(dir_path).mkdir(parents=True, exist_ok=True)
