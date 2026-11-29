# Changelog

All notable changes to SentinelForge will be documented in this file.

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
