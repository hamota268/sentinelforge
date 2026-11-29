# Known Limitations & Operating Boundaries

## 1. Scope Limitations of v0.1.0 MVP

- **Discovery Focus**: v0.1.0 focuses exclusively on low-risk discovery techniques (T1082, T1033, T1016).
- **File-Based Telemetry Ingestion**: Telemetry from Sysmon and Wazuh is ingested via exported JSON/JSONL log files. Direct live Wazuh REST API querying is a stretch goal deferred to future versions.
- **Single Host Emulation**: Emulation commands run locally on the current endpoint; multi-host distributed orchestration is not in v0.1.0 scope.
- **Manual SIEM Health Confirmation**: When validating, the operator passes `--monitoring-health healthy` or `--monitoring-health unknown`. Automated SIEM agent heartbeat polling is not yet implemented.
- **No GUI / Dashboard**: The v0.1.0 interface is CLI-driven, generating static, high-fidelity HTML and JSON reports.

## 2. Environment Dependencies for Live Runs

- Running Windows scenarios in live execution mode (`--execute`) requires a Windows operating system where allowlisted executables (`hostname.exe`, `whoami.exe`, `ipconfig.exe`) exist on system PATH.
- On non-Windows platforms, Windows scenarios can be safely validated via `--dry-run` or validated using the autonomous `demo` command.
