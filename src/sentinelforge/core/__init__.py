"""Configuration management for SentinelForge."""

from __future__ import annotations

from pathlib import Path

import yaml

from sentinelforge.models import AppConfig

_DEFAULT_CONFIG = {
    "db_path": "data/sentinelforge.db",
    "scenarios_dir": "scenarios",
    "reports_dir": "reports",
    "templates_dir": "templates",
    "default_timeout": 30,
    "detection_window_seconds": 300,
    "grace_period_seconds": 60,
    "log_level": "INFO",
}


def load_config(config_path: Path | None = None, project_root: Path | None = None) -> AppConfig:
    """Load configuration from YAML file or defaults."""
    config_data = dict(_DEFAULT_CONFIG)

    if config_path and config_path.exists():
        with open(config_path) as f:
            user_config = yaml.safe_load(f) or {}
            config_data.update(user_config)

    if project_root:
        # Resolve relative paths against project root
        for key in ("db_path", "scenarios_dir", "reports_dir", "templates_dir"):
            val = config_data.get(key, "")
            p = Path(val)
            if not p.is_absolute():
                config_data[key] = str(project_root / p)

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
