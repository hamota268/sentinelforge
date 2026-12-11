# SentinelForge Development Log

---

## v0.2.0 Upgrade Sprint (December 7–8, 2026)

**Branch:** `feature/v0.2.0` (from `main` @ `c50a054`)
**Target:** SentinelForge v0.2.0 (Wazuh Integration, Advanced Correlation, Linux auditd, Expanded Scenarios & Evidence Intelligence)

### Baseline Audit (December 7, 2026)
- Verified `main` @ `c50a054`, Python `3.15.2`, SQLite `data/sentinelforge.db` (34 runs, 42 events, 28 validation results).
- Baseline pytest: 43 passed, 1 sandbox-specific `WinError 50` failure on `hostname.exe`. Ruff lint: 0 errors; Ruff format: 1 pre-existing file difference.
- Recorded in `docs/development/v0.2.0-baseline.md`.

### Day 1 — Milestone A: Wazuh Integration & Advanced Correlation (December 7, 2026)
- **Completed:**
  - Implemented `.env` loader (`core/env.py`), `WazuhConfig` (`SecretStr`), `.env.example`, and local `.env` (gitignored).
  - Implemented `SiemAdapter` base abstraction and full Wazuh adapter (`integrations/wazuh/`): JWT auth/refresh, HTTPS/TLS/custom CA client, retries, pagination, `test_connection()`, 8-state manager/agent health monitor, and Wazuh Indexer `/wazuh-alerts-*/_search` + exported file alert collector with deduplication.
  - Upgraded `correlate_events` with multi-signal correlation (PID, Process GUID, parent process, technique, hostname, agent ID, clock skew) and explainable matched/unmatched criteria.
  - Implemented transactional SQLite schema migration v1 → v2 preserving all v0.1.0 records.
  - Added `sentinelforge wazuh` (`test-connection`, `status`, `agents`, `alerts`, `collect`) and `sentinelforge workflow run`.
- **Day 1 Verification (historical handoff):** 63/63 tests reported by the previous agent (mocked Wazuh APIs). Live Wazuh server testing remained *Not Verified* pending credentials.

### Day 2 — Milestone B: Linux Telemetry, Scenarios, Evidence Intelligence & QA
**(Implemented December 8, 2026; independently re-verified December 11, 2026)**
- **Completed:**
  - Implemented file-based Linux `auditd` adapter (`src/sentinelforge/telemetry/linux/`) supporting multi-record `(node, audit(epoch:serial))` grouping, UTC epoch parsing, hex `PROCTITLE`/`EXECVE` decoding, `SYSCALL`/`EXECVE`/`PATH`/`CWD`/`PROCTITLE`/`USER_AUTH`/`USER_LOGIN`/`USER_CMD`/`USER_START`/`CRED_ACQ` records, incomplete records, and resilient error reporting.
  - Added a guarded `PATH` (`nametype=NORMAL`) executable fallback used only for `SYSCALL` process events when `exe=` is absent; file-only events are not misclassified.
  - Extended cross-platform `NormalizedEvent` (`parent_process_id`, `source_event_id`) and `normalize_events`.
  - Added Windows (`SF-WIN-004` T1057, `SF-WIN-005` T1049) and Linux (`SF-LIN-001` T1082, `SF-LIN-002` T1033, `SF-LIN-003` T1016, `SF-LIN-004` T1057) discovery scenarios, added `ps` to `LINUX_ALLOWLIST`, and enforced shell-metacharacter rejection in safety/scenario validation.
  - Implemented SHA-256 evidence intelligence (`core/evidence.py`) and additive SQLite v2 → v3 migration.
  - Upgraded HTML/JSON individual and campaign reports with platform, monitoring health, matched telemetry/alerts, SHA-256 artifact hashes, known limitations, and strict XSS autoescaping.
  - Added `tests/conftest.py` autouse isolation so CLI tests use a temporary database and never write to `data/sentinelforge.db`.
  - Added `docs/telemetry-auditd.md`, `docs/evidence-integrity.md`, `docs/scenarios.md`, and `docs/development/v0.2.0-day2-report.md`; updated safety, limitations, usage, README, and CHANGELOG.
- **Day 2 Verification (actual, OpenCode environment):**
  - `pytest -p no:cacheprovider`: **76 collected. Final QA run: 76 passed.** A repeated run produced **75 passed, 1 environment-limited failure** — `test_execute_simulation_allowlisted_live` returned `[WinError 50] The request is not supported` when launching `hostname.exe` inside the restricted sandbox (same class as the v0.1.0 baseline failure). The intermittent pass confirms sandbox flakiness, not a code regression.
  - `ruff check --no-cache src tests`: **All checks passed**.
  - `ruff format --check --no-cache src tests`: **45 files already formatted**.
  - SQLite: `PRAGMA integrity_check = ok`, schema migrations 1/2/3 applied, existing rows preserved (52 runs, 58 events, 40 results, 1 health record).
  - **Not verified:** live Wazuh Manager/Indexer connectivity and live auditd log collection (file-based fixtures only).

---

## v0.1.0 MVP Sprint (November 29, 2026)

**Status:** Completed (`v0.1.0`)
- Delivered initial CLI, YAML scenarios (`SF-WIN-001`..`003`), safe subprocess execution (`shell=False`), file-based Sysmon & Wazuh JSONL ingestion, SQLite persistence, temporal correlation, HTML/JSON reports, autonomous demo mode, and 44 automated tests.
