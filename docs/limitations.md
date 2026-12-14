# Known Limitations & Operating Boundaries

## 1. Scope Limitations of v0.3.1

- **Discovery Focus**: v0.3.1 covers low-risk discovery techniques only:
  Windows T1082, T1033, T1016, T1057, T1049 and Linux T1082, T1033, T1016,
  T1057. No execution, persistence, privilege escalation, lateral movement,
  credential access, or evasion techniques are implemented.
- **File-Based auditd Ingestion**: Linux `auditd` telemetry is parsed from
  exported files. Live log tailing, the audit dispatcher socket, and eBPF
  collection are out of scope.
- **File-Based Alternative Telemetry**: Sysmon and Wazuh alert ingestion from
  JSON/JSONL is supported. Wazuh Manager/Indexer REST querying exists, but live
  connectivity against a real Wazuh deployment has not been verified.
- **Single Host Emulation**: Commands run locally on the current endpoint;
  multi-host orchestration is not implemented.
- **No GUI / Dashboard**: SentinelForge provides an interactive terminal menu and static HTML/JSON reports. It does not provide a graphical, web, or mouse-driven dashboard.

## 2. Environment Dependencies for Live Runs

- Windows scenarios require Windows and the allowlisted executables
  (`hostname.exe`, `whoami.exe`, `ipconfig.exe`, `systeminfo.exe`,
  `tasklist.exe`, `netstat.exe`).
- Linux scenarios require a Linux host and the allowlisted executables
  (`uname`, `hostname`, `id`, `whoami`, `ip`, `ps`).
- Parsing exported `auditd` files does **not** require root, auditd running, or
  access to `/var/log/audit/`.
- On a non-matching OS, scenarios can still be previewed with `--dry-run` or
  exercised via the self-contained `demo` command.

## 3. Evidence Limitations

- SHA-256 hashes detect changes to the stored artifact after hashing. They do
  **not** prove that the original event is authentic or complete.
- Hashes are not signatures and do not provide a trusted chain of custody.
- Evidence bundles store summarized telemetry and alert fields; full raw event
  payloads remain in `normalized_events.raw_data` and are not re-hashed into the
  bundle.
- If an attacker can modify both the bundle and the stored hash, verification
  will not detect the change.

## 4. Correlation and Classification Limitations

- Temporal correlation uses the configured detection window and
  `clock_skew_seconds`; host clock drift outside that tolerance can cause
  missed matches.
- `INCONCLUSIVE` is returned when monitoring health is `unknown` or `unhealthy`
  and no alert matches. Monitoring failures are never reported as
  `NOT_DETECTED`.
- `NOT_DETECTED` requires a confirmed `healthy` monitoring state. Without that
  confirmation the result remains `INCONCLUSIVE`.
- Alert deduplication is based on alert identity fields; unusual SIEM exports
  with missing identifiers may reduce deduplication accuracy.
- Numeric Linux UIDs are preserved as `uid:<number>` rather than resolved to
  usernames, keeping results independent of the parsing host's user database.

## 5. Compatibility

- Python 3.12+ is declared as the minimum supported version.
- SQLite schema v3 is additive and backward compatible with v0.1.0 and v0.2.0
  databases. Existing data is preserved during migration.
- v0.2.0 added `requests>=2.31.0` as a declared runtime dependency for the
  Wazuh HTTP client. v0.3.1 introduces no new runtime dependencies and no
  database schema changes.
