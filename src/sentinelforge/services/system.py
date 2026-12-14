"""Environment, configuration, and database diagnostics services."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sentinelforge.models import AppConfig
from sentinelforge.runtime import wazuh_config_summary
from sentinelforge.storage import Database


@dataclass
class InitSummary:
    """Result of initializing a SentinelForge project."""

    root: Path
    db_path: str
    scenarios_dir: str
    reports_dir: str
    templates_dir: str


@dataclass
class SystemSnapshot:
    """Local environment information and readiness checks."""

    info: dict[str, str] = field(default_factory=dict)
    checks: list[tuple[str, bool, str]] = field(default_factory=list)


@dataclass
class DatabaseDiagnostics:
    """Read-only SQLite diagnostics."""

    db_path: str
    schema_version: int
    integrity: str
    runs: int
    events: int
    results: int
    health_records: int


def initialize_project(config: AppConfig, path: str | None = None) -> InitSummary:
    """Create the documented project directories and initialize SQLite."""
    from sentinelforge.core import ensure_directories

    root = Path(path) if path else Path.cwd()
    for directory in ("data", "reports", "configs", "scenarios/windows", "scenarios/linux"):
        (root / directory).mkdir(parents=True, exist_ok=True)

    ensure_directories(config)

    db = Database(config.db_path)
    db.initialize()
    db.close()

    return InitSummary(
        root=root,
        db_path=config.db_path,
        scenarios_dir=config.scenarios_dir,
        reports_dir=config.reports_dir,
        templates_dir=config.templates_dir,
    )


def collect_system_snapshot() -> SystemSnapshot:
    """Collect host metadata and readiness checks without touching the network."""
    from sentinelforge.utils import check_system_readiness, get_system_info

    return SystemSnapshot(info=get_system_info(), checks=check_system_readiness())


def collect_database_diagnostics(config: AppConfig) -> DatabaseDiagnostics:
    """Return schema, row-count, and integrity information for the local database."""
    db = Database(config.db_path)
    db.initialize()
    try:
        conn = db.connect()
        integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
        integrity = str(integrity_row[0]) if integrity_row else "unknown"

        def _count(table: str) -> int:
            row = conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()  # noqa: S608
            return int(row["n"]) if row else 0

        return DatabaseDiagnostics(
            db_path=config.db_path,
            schema_version=db.get_schema_version(),
            integrity=integrity,
            runs=_count("simulation_runs"),
            events=_count("normalized_events"),
            results=_count("validation_results"),
            health_records=_count("monitoring_health_records"),
        )
    finally:
        db.close()


def effective_configuration(
    config: AppConfig, project_root: Path | None = None
) -> list[tuple[str, str, str]]:
    """Return a secret-safe flattened view of the effective configuration."""
    rows: list[tuple[str, str, str]] = [
        ("Application", "Project root", str(project_root) if project_root else "auto-detected"),
        ("Application", "Database path", config.db_path),
        ("Application", "Scenarios directory", config.scenarios_dir),
        ("Application", "Reports directory", config.reports_dir),
        ("Application", "Templates directory", config.templates_dir),
        ("Application", "Default timeout", f"{config.default_timeout}s"),
        ("Application", "Detection window", f"{config.detection_window_seconds}s"),
        ("Application", "Grace period", f"{config.grace_period_seconds}s"),
        ("Application", "Clock skew", f"{config.clock_skew_seconds}s"),
        ("Application", "Log level", config.log_level),
    ]
    for key, value in wazuh_config_summary(config.wazuh):
        rows.append(("Wazuh", key, value))
    return rows


def environment_checks(
    config: AppConfig, project_root: Path | None = None
) -> list[tuple[str, bool, str]]:
    """Check presence of project files that SentinelForge relies on."""
    root = project_root or Path(config.scenarios_dir).parent
    checks: list[tuple[str, bool, str]] = []
    checks.append(
        (
            "Configuration file",
            (root / "configs" / "default.yaml").exists(),
            str(root / "configs" / "default.yaml"),
        )
    )
    checks.append(
        ("Scenarios directory", Path(config.scenarios_dir).exists(), str(config.scenarios_dir))
    )
    checks.append(("Reports directory", Path(config.reports_dir).exists(), str(config.reports_dir)))
    checks.append(
        ("Templates directory", Path(config.templates_dir).exists(), str(config.templates_dir))
    )
    checks.append(
        (
            "Database directory",
            Path(config.db_path).parent.exists(),
            str(Path(config.db_path).parent),
        )
    )
    checks.append(("Environment file (.env)", (root / ".env").exists(), str(root / ".env")))
    return checks
