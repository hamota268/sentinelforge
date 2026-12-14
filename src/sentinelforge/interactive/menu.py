"""Declarative menu structure for the SentinelForge interactive interface.

Every entry maps to a verified SentinelForge capability. Entries that exist in
the long-term roadmap but are not implemented are marked ``available=False``
so the interface can label them explicitly instead of advertising dead actions.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MenuItem:
    """One executable action inside a menu section."""

    key: str
    label: str
    description: str
    action: str
    cli_equivalent: str = ""
    available: bool = True
    unavailable_reason: str = ""


@dataclass(frozen=True)
class MenuSection:
    """A top-level menu category."""

    key: str
    title: str
    summary: str
    items: tuple[MenuItem, ...]


SECTIONS: tuple[MenuSection, ...] = (
    MenuSection(
        key="dashboard",
        title="Dashboard",
        summary="Campaign overview, readiness, and recent activity",
        items=(
            MenuItem(
                "overview",
                "Campaign overview",
                "Show run, validation, and detection counts",
                "dashboard",
                "sentinelforge results list",
            ),
        ),
    ),
    MenuSection(
        key="environment",
        title="Environment & System",
        summary="Project initialization, host readiness, configuration, database",
        items=(
            MenuItem(
                "init",
                "Initialize project",
                "Create project directories and initialize the database",
                "system.init",
                "sentinelforge init [PATH]",
            ),
            MenuItem(
                "check",
                "System readiness check",
                "Inspect platform, Python, and dependency readiness",
                "system.check",
                "sentinelforge system check",
            ),
            MenuItem(
                "config",
                "Show effective configuration",
                "Display configuration precedence results with secrets redacted",
                "system.config",
                "environment / configs/default.yaml",
            ),
            MenuItem(
                "database",
                "Database diagnostics",
                "Schema version, integrity check, and row counts",
                "system.database",
                "data/sentinelforge.db",
            ),
        ),
    ),
    MenuSection(
        key="scenarios",
        title="Attack Scenarios",
        summary="Browse, inspect, and validate ATT&CK scenario definitions",
        items=(
            MenuItem(
                "list",
                "List scenarios",
                "Show ID, technique, risk, and review status",
                "scenario.list",
                "sentinelforge scenario list",
            ),
            MenuItem(
                "show",
                "Show scenario details",
                "Display commands, telemetry expectations, and criteria",
                "scenario.show",
                "sentinelforge scenario show <ID>",
            ),
            MenuItem(
                "validate",
                "Validate scenario files",
                "Check every scenario definition for schema and safety issues",
                "scenario.validate",
                "sentinelforge scenario validate",
            ),
        ),
    ),
    MenuSection(
        key="simulation",
        title="Attack Simulation",
        summary="Safe dry-runs, confirmed live simulations, and the automated workflow",
        items=(
            MenuItem(
                "dry-run",
                "Run scenario (dry-run)",
                "Preview resolved commands without executing them",
                "simulation.dry_run",
                "sentinelforge run --scenario <ID> --dry-run",
            ),
            MenuItem(
                "live",
                "Run scenario (live)",
                "Execute allowlisted commands in a controlled lab after confirmation",
                "simulation.live",
                "sentinelforge run --scenario <ID> --execute --acknowledge-lab",
            ),
            MenuItem(
                "workflow-dry",
                "Automated workflow (dry-run)",
                "Run simulation, ingest telemetry, validate, and report",
                "workflow.dry_run",
                "sentinelforge workflow run --scenario <ID> --dry-run",
            ),
            MenuItem(
                "workflow-live",
                "Automated workflow (live)",
                "Execute a fully confirmed end-to-end lab validation",
                "workflow.live",
                "sentinelforge workflow run --scenario <ID> --execute --acknowledge-lab",
            ),
        ),
    ),
    MenuSection(
        key="telemetry",
        title="Telemetry Collection",
        summary="Import endpoint telemetry and attach SIEM alerts to runs",
        items=(
            MenuItem(
                "sysmon",
                "Import Windows Sysmon file",
                "Ingest exported Sysmon JSON or JSONL",
                "telemetry.sysmon",
                "sentinelforge telemetry import --source sysmon --file <FILE> --run-id <ID>",
            ),
            MenuItem(
                "wazuh",
                "Import Wazuh alerts file",
                "Ingest exported Wazuh alerts JSON or JSONL",
                "telemetry.wazuh",
                "sentinelforge telemetry import --source wazuh --file <FILE> --run-id <ID>",
            ),
            MenuItem(
                "auditd",
                "Import Linux auditd file",
                "Ingest exported auditd records with optional fallback hostname",
                "telemetry.auditd",
                "sentinelforge telemetry import --source auditd --file <FILE> --run-id <ID>",
            ),
            MenuItem(
                "collect",
                "Collect live Wazuh alerts",
                "Persist Indexer alerts for a run window",
                "telemetry.collect",
                "sentinelforge wazuh collect --run-id <ID>",
            ),
        ),
    ),
    MenuSection(
        key="validation",
        title="Detection Validation",
        summary="Correlate telemetry with detection criteria and evidence",
        items=(
            MenuItem(
                "manual",
                "Validate run (manual monitoring health)",
                "Correlate stored events using a declared monitoring state",
                "validation.manual",
                "sentinelforge validate --run-id <ID> --monitoring-health healthy",
            ),
            MenuItem(
                "wazuh",
                "Validate run (query Wazuh health)",
                "Verify manager/agent health through the Wazuh API first",
                "validation.wazuh",
                "sentinelforge validate --run-id <ID> --use-wazuh",
            ),
        ),
    ),
    MenuSection(
        key="results",
        title="Results & Evidence",
        summary="Review runs, classifications, criteria, and SHA-256 evidence",
        items=(
            MenuItem(
                "list",
                "List runs and results",
                "Show every run with its validation classification",
                "results.list",
                "sentinelforge results list",
            ),
            MenuItem(
                "show",
                "Show run details",
                "Display result details, evidence digest, and associated events",
                "results.show",
                "sentinelforge results show <RUN-ID>",
            ),
        ),
    ),
    MenuSection(
        key="reports",
        title="Reports & Exports",
        summary="Generate individual and campaign HTML/JSON reports",
        items=(
            MenuItem(
                "individual",
                "Generate individual report",
                "Create an HTML or JSON report for a validated run",
                "report.individual",
                "sentinelforge report generate --run-id <ID> --format html",
            ),
            MenuItem(
                "campaign",
                "Generate campaign report",
                "Create campaign summary HTML and JSON files",
                "report.campaign",
                "sentinelforge report campaign",
            ),
            MenuItem(
                "files",
                "List generated reports",
                "Show report files newest first",
                "report.files",
                "reports/ directory",
            ),
        ),
    ),
    MenuSection(
        key="wazuh",
        title="Wazuh SIEM",
        summary="Manager diagnostics, monitoring health, agents, and alert preview",
        items=(
            MenuItem(
                "test",
                "Test connection",
                "Run DNS, TCP, HTTPS, TLS, authentication, and API checks",
                "wazuh.test",
                "sentinelforge wazuh test-connection",
            ),
            MenuItem(
                "status",
                "Monitoring status",
                "Assess manager and optional agent health",
                "wazuh.status",
                "sentinelforge wazuh status",
            ),
            MenuItem(
                "agents",
                "List agents",
                "Browse registered agents with filters",
                "wazuh.agents",
                "sentinelforge wazuh agents",
            ),
            MenuItem(
                "alerts",
                "Preview alerts",
                "Query the Indexer or an exported file without persisting",
                "wazuh.alerts",
                "sentinelforge wazuh alerts",
            ),
        ),
    ),
    MenuSection(
        key="demo",
        title="Synthetic Demo",
        summary="Self-contained demonstration without external services",
        items=(
            MenuItem(
                "run",
                "Run synthetic demo",
                "Create detected, not-detected, and inconclusive sample results",
                "demo.run",
                "sentinelforge demo",
            ),
        ),
    ),
    MenuSection(
        key="help",
        title="Help & Documentation",
        summary="Menu map, CLI parity, documentation, and operating boundaries",
        items=(
            MenuItem(
                "map",
                "Menu and CLI map",
                "Show every action with its non-interactive equivalent",
                "help.map",
                "sentinelforge --help",
            ),
            MenuItem(
                "docs",
                "Documentation index",
                "List bundled guides and the topics they cover",
                "help.docs",
                "README.md, docs/",
            ),
            MenuItem(
                "limits",
                "Operating limits",
                "Show safety boundaries and external-service limitations",
                "help.limits",
                "docs/limitations.md",
            ),
        ),
    ),
    MenuSection(
        key="unavailable",
        title="Roadmap — Not Available",
        summary="Documented future capabilities that are not implemented",
        items=(
            MenuItem(
                "mitre",
                "MITRE ATT&CK coverage matrix",
                "Not implemented; only per-scenario technique mapping exists",
                "",
                "docs/roadmap.md",
                available=False,
                unavailable_reason=(
                    "No coverage matrix command or data model exists in this release. "
                    "Technique IDs are shown per scenario only."
                ),
            ),
            MenuItem(
                "gaps",
                "Detection gap analysis",
                "Not implemented; review NOT_DETECTED results and reports instead",
                "",
                "docs/roadmap.md",
                available=False,
                unavailable_reason=(
                    "Gap analysis is not implemented. Use Results & Evidence and "
                    "campaign reports to review NOT_DETECTED outcomes."
                ),
            ),
            MenuItem(
                "retest",
                "Automated retesting",
                "Not implemented; re-run and re-validate manually",
                "",
                "docs/roadmap.md",
                available=False,
                unavailable_reason=(
                    "No retest orchestration exists. Re-run the scenario workflow "
                    "and validate again after detection changes."
                ),
            ),
            MenuItem(
                "evidence",
                "Evidence export / management",
                "Not implemented; evidence SHA-256 is recorded per result",
                "",
                "docs/roadmap.md",
                available=False,
                unavailable_reason=(
                    "Evidence bundles are hashed and stored, but no separate "
                    "evidence export, verification, or retention command exists."
                ),
            ),
            MenuItem(
                "endpoints",
                "Endpoint management",
                "Not implemented; Wazuh agents can be viewed read-only",
                "",
                "docs/roadmap.md",
                available=False,
                unavailable_reason=(
                    "SentinelForge does not manage endpoints. The Wazuh SIEM menu "
                    "provides read-only agent inventory from the Manager API."
                ),
            ),
            MenuItem(
                "live-linux",
                "Live auditd tailing / eBPF",
                "Not implemented; only exported auditd files are supported",
                "",
                "docs/limitations.md",
                available=False,
                unavailable_reason=(
                    "Linux telemetry is file-based only. Live audit dispatcher, "
                    "log tailing, and eBPF collection are out of scope."
                ),
            ),
        ),
    ),
)


def section_by_key(key: str) -> MenuSection:
    """Return a section by key, raising ``KeyError`` for unknown keys."""
    for section in SECTIONS:
        if section.key == key:
            return section
    raise KeyError(key)


def all_items() -> list[tuple[MenuSection, MenuItem]]:
    """Return every section/item pair in display order."""
    return [(section, item) for section in SECTIONS for item in section.items]
