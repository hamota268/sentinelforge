# Changelog

All notable changes to SentinelForge will be documented in this file.

## [0.3.1] - 2026-12-14 — Interactive CLI Upgrade

### Added
- **Interactive Terminal Menu** (`src/sentinelforge/interactive/`):
  - Launched automatically when `sentinelforge` is invoked with no arguments; any argument preserves the classic Typer CLI.
  - Twelve categories covering dashboard, system, scenarios, simulation, telemetry, validation, results, reports, Wazuh, demo, help, and explicitly unavailable roadmap items.
  - Guided workflows with input validation, review-before-execution, progress messages, and formatted results.
  - Two-step confirmation for live simulations and live workflows: execution approval and lab authorization.
  - Secret-safe configuration views and error rendering.
- **Shared Service and Runtime Layer** (`src/sentinelforge/services/`, `src/sentinelforge/runtime.py`):
  - Presentation-free adapters over system, simulation, telemetry, validation, reporting, Wazuh, workflow, and demo operations.
  - Shared configuration, project-root, database, and Wazuh adapter helpers.
- **Interactive Test Coverage**:
  - Integration tests for menu navigation, validation, dry-run and live gating, telemetry import, reporting, demo, help, unavailable entries, and secret redaction.
  - Unit tests for prompt validation and retry behavior.

### Improved
- **CLI Usability**: The application now offers a guided default experience while retaining every existing command and flag.
- **Documentation**: Added the [Interactive Menu Guide](docs/interactive-menu.md) and [Troubleshooting](docs/troubleshooting.md), and updated installation, usage, architecture, safety, limitations, roadmap, and README content.

### Compatibility
- The argument-driven Typer CLI, command flags, exit codes, and report formats are unchanged.
- No database schema changes are introduced; schema v3 databases remain compatible.
- No new runtime dependencies are required.

## [0.2.0] - 2026-12-11

### Added
- **Wazuh REST API & Indexer Adapter** (`src/sentinelforge/integrations/wazuh/`):
  - JWT authentication with proactive expiration refresh and 401 retry-once handling.
  - HTTPS/TLS verification, custom CA certificate support (`WAZUH_CA_CERT`), timeouts, retries, and `offset`/`limit` pagination.
  - Layered connection diagnostics (`sentinelforge wazuh test-connection`).
  - Manager and agent health monitoring across 8 explicit states (`sentinelforge wazuh status`, `sentinelforge wazuh agents`).
  - Wazuh Indexer alert querying (`/wazuh-alerts-*/_search`) and exported file collection with filtering and deduplication (`sentinelforge wazuh alerts`, `sentinelforge wazuh collect`).
- **Local `.env` Configuration & Secret Redaction** (`src/sentinelforge/core/env.py`, `.env.example`):
  - Loaded `WAZUH_*` environment settings with Pydantic `SecretStr` and secret scrubbing in exceptions/errors.
- **Automated Validation Workflow** (`src/sentinelforge/core/workflow.py`, `sentinelforge workflow run`):
  - 13-step end-to-end validation lifecycle enforcing preflight safety checks and explicit `--acknowledge-lab`.
- **Advanced Correlation & Explainability** (`src/sentinelforge/detection/`):
  - Multi-signal correlation across `run_id`, hostname, agent ID, UTC time window, `clock_skew_seconds`, `process_id`, `process_guid`, `parent_process`, `rule_id`, `attack_technique`, `alert_keywords`, and `command_line`.
  - Alert deduplication (`duplicate_alerts_filtered`), `matched_criteria`, `unmatched_criteria`, `monitoring_detail`, and `inconclusive_reasons`.
- **Linux `auditd` Ingestion & Cross-Platform Normalization** (`src/sentinelforge/telemetry/linux/`):
  - File-based `auditd` log parser grouping related records by `(node, audit(epoch:serial))`, decoding hex `PROCTITLE`/`EXECVE` arguments, normalizing timestamps to UTC, and handling incomplete/malformed records resiliently.
  - Supports `SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`, `USER_AUTH`, `USER_LOGIN`, `USER_CMD`, `USER_START`, and `CRED_ACQ` records.
  - Uses a guarded `PATH` (`nametype=NORMAL`) executable fallback only for `SYSCALL` process events when `exe=` is absent.
  - Added `--source auditd` to `sentinelforge telemetry import`.
- **Expanded Windows & Linux Discovery Scenarios**:
  - Windows: `SF-WIN-004` (T1057 Process Discovery), `SF-WIN-005` (T1049 System Network Connections Discovery).
  - Linux: `SF-LIN-001` (T1082), `SF-LIN-002` (T1033), `SF-LIN-003` (T1016), `SF-LIN-004` (T1057), plus `ps` in `LINUX_ALLOWLIST`.
- **Evidence Intelligence & Reporting Upgrades** (`src/sentinelforge/core/evidence.py`, `src/sentinelforge/reporting/`):
  - Structured evidence bundles with SHA-256 artifact integrity hashing (`evidence_sha256`, `events_sha256`, `alerts_sha256`).
  - Enhanced HTML and JSON reports with platform, monitoring health, matched telemetry/alerts, evidence hashes, known limitations, and strict HTML autoescaping.
- **Additive SQLite Migrations** (`src/sentinelforge/storage/`):
  - Transactional v1 → v2 → v3 schema migrations preserving all existing v0.1.0 data.
- **Test Isolation** (`tests/conftest.py`):
  - CLI tests now use a temporary database path and never write to the operator's `data/sentinelforge.db`.

## [0.1.0] - 2026-11-29

### Added
- Initial MVP release.
- Python CLI application with Typer and Rich.
- YAML-based scenario management with Pydantic validation.
- Three built-in Windows discovery scenarios (T1082, T1033, T1016).
- Safe simulation execution engine with allowlisting.
- Dry-run mode (default) and explicit lab acknowledgment.
- Sysmon JSON/JSONL telemetry ingestion.
- Wazuh JSON/JSONL alert ingestion.
- Event normalization to common format.
- SQLite persistence layer.
- Detection correlation engine with configurable time windows.
- DETECTED / NOT_DETECTED / INCONCLUSIVE / ERROR / SKIPPED classifications.
- Detection latency calculation.
- Professional HTML reports (individual and campaign).
- JSON report export.
- Self-contained demo command with synthetic data.
- Unit and integration test suite.
- Comprehensive documentation.
