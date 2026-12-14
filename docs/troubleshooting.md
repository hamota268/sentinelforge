# Troubleshooting

This guide covers common SentinelForge failures in both the interactive menu and
the argument-driven CLI.

## 1. The interactive menu does not open

**Symptom:** `sentinelforge` prints help, exits immediately, or runs an old
version.

**Checks:**

1. Confirm the entry point is installed from this checkout:
   ```bash
   pip install -e .
   sentinelforge --version
   ```
2. Confirm the installed version is `0.3.1`.
3. If another global installation shadows the editable one, use a virtual
   environment and reinstall:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate        # Windows
   source .venv/bin/activate     # Linux/macOS
   pip install -e .
   ```
4. `python -m sentinelforge` uses the same entry point and is a useful fallback.

Launching with **no arguments** opens the menu. `sentinelforge --help` and all
other commands keep the CLI behavior.

## 2. Input closed or Ctrl+C exits the menu

**Symptom:** `Input closed; exiting SentinelForge.`

This happens when stdin reaches end-of-file or the user presses `Ctrl+C`.
Nothing is executed after that point. Start a normal terminal session and run
`sentinelforge` again. When automating an interactive session, provide all
expected inputs, including blank lines for default values.

## 3. "A value is required" repeats

The action needs a non-empty value. Examples:

- A run ID for telemetry import.
- An existing file path.
- A scenario or run selection number.

Selection prompts accept `0` to go back. Text prompts require a value unless the
prompt is marked optional; use `Ctrl+C` to exit the menu if you need to cancel.
File prompts validate existence before running, so a typo does not create
partial data.

## 4. "Operation failed: Wazuh is not configured"

Populate `WAZUH_HOST`, `WAZUH_USERNAME`, and `WAZUH_PASSWORD` in `.env`, or use a
file-based option where the menu offers one:

- **Telemetry Collection → Import Wazuh alerts file**
- **Wazuh SIEM → Preview alerts** with source `2` (exported file)
- **Telemetry Collection → Collect live Wazuh alerts** with source `2`

`WAZUH_VERIFY_TLS=true` is the secure default. `WAZUH_CA_CERT` must point to an
existing PEM file. Restart the menu after editing `.env`.

## 5. Live simulation is cancelled or blocked

The menu asks twice before executing. Declining either prompt cancels without
recording a run. If both are accepted but the simulation still fails:

- Confirm the scenario OS matches the host (`SF-WIN-*` on Windows, `SF-LIN-*`
  on Linux).
- Confirm the scenario is `reviewed` and `low` risk.
- Run **Attack Scenarios → Validate scenario files**.
- Review the error in the simulation result; safety violations are deliberate.

Live Linux scenarios require a Linux endpoint, and live Windows scenarios need
a Windows endpoint.

## 6. No validation result when generating a report

Validate the selected run first with **Detection Validation**. Reports require a
stored `ValidationResult`; a simulation alone is not enough. The error includes
the run ID to use.

## 7. No alerts or no detection

- Verify the telemetry file matches the source type (Sysmon, Wazuh, or auditd).
- Confirm the run ID attached during import is the same run being validated.
- Check the monitoring health. With `unknown` health, a missing alert produces
  `INCONCLUSIVE`, not `NOT_DETECTED`.
- Review time windows and clock skew. Host/SIEM clock differences can move an
  alert outside the configured window.
- Use **Results & Evidence → Show run details** to inspect imported events and
  matched criteria.

## 8. Database errors or a locked database

SentinelForge uses SQLite in WAL mode. Close other processes that hold the file,
then retry. Diagnostics are available at **Environment & System → Database
diagnostics** (`PRAGMA integrity_check`, schema version, row counts).

Existing v1/v2 databases migrate to v3 in place. Do not delete the database to
work around an error unless you have accepted losing local runs and evidence.

## 9. Reports are missing

- Confirm `reports_dir` exists and is writable.
- Confirm `templates_dir` points to the bundled `templates/` directory.
- Generate a campaign report only after at least one validation result exists.
- Use **Reports & Exports → List generated reports** to see actual paths.

## 10. Terminal rendering issues

Rich tables need a reasonably wide terminal. If output wraps badly, widen the
window or set a larger width. On Windows, use Windows Terminal or PowerShell 7
for the best Unicode rendering. Colors can be disabled with the standard
`NO_COLOR` environment variable.

## 11. External services remain unverified

This release exercises Wazuh and auditd with mocks and fixtures only:

- Live Wazuh Manager/Indexer connectivity has not been verified.
- Live Linux auditd collection is not implemented (file import only).
- Live Linux scenario execution has not been verified in this release.

These are environment limitations, not menu failures. See
[Known Limitations](limitations.md) and the Testing and Verification section of
the README.

## 12. Diagnostic commands

```bash
sentinelforge --version
sentinelforge system check
sentinelforge scenario validate
sentinelforge wazuh test-connection
sentinelforge results list
pytest -p no:cacheprovider -q
ruff check src tests
ruff format --check src tests
```
