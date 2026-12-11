# SIEM and Telemetry Integration

## 1. Supported Telemetry Sources

### A. Windows Sysmon

SentinelForge ingests exported Sysmon records in either JSON array or JSON Lines (JSONL) formats.

**Extracted Fields:**
- `UtcTime` / `SystemTime`: Normalized to UTC datetime
- `Computer` / `hostname`: Endpoint identifier
- `EventID`: Sysmon event type (e.g., Event ID 1: Process Creation)
- `Image`: Executable path and normalized process name
- `ProcessId` / `ProcessGuid`: PID integer and process GUID
- `ParentImage`: Parent process binary
- `CommandLine`: Full invocation arguments
- `User`: Contextual user account

---

### B. Wazuh SIEM (File Export & Live REST API)

SentinelForge supports both **exported Wazuh alerts** (JSON/JSONL) and **direct Wazuh API integration** (`src/sentinelforge/integrations/wazuh/`):

1. **Wazuh Manager REST API (`https://<WAZUH_HOST>:55000`):**
   - `POST /security/user/authenticate` — HTTP Basic Auth to acquire a short-lived JWT (default 900s TTL, proactively refreshed before expiration).
   - `GET /manager/info` — Manager version, type, and ruleset metadata.
   - `GET /manager/status` — Daemon readiness (`wazuh-analysisd` / `ossec-analysisd`, `wazuh-remoted` / `ossec-remoted`).
   - `GET /agents` — Paginated agent inventory and status (`active`, `disconnected`, `never_connected`, `pending`).
2. **Wazuh Indexer REST API (`https://<WAZUH_INDEXER_HOST>:9200`):**
   - `POST /wazuh-alerts-*/_search` — OpenSearch Query DSL queries filtered by time range, `agent.id` / `agent.name`, `rule.id`, and minimum `rule.level`, using `search_after` pagination and deterministic SHA-256/`_id` deduplication.

**Configuration (`.env`):**

```dotenv
WAZUH_HOST=
WAZUH_PORT=55000
WAZUH_USERNAME=
WAZUH_PASSWORD=
WAZUH_VERIFY_TLS=true
WAZUH_CA_CERT=
WAZUH_TIMEOUT=10
```

- TLS verification is enabled by default (`WAZUH_VERIFY_TLS=true`).
- Custom CA bundles are supported via `WAZUH_CA_CERT`.
- `.env` is excluded via `.gitignore` and passwords/tokens are masked via Pydantic `SecretStr` and `redact_secrets`.

**CLI Commands:**
- `sentinelforge wazuh test-connection` — Layered DNS, TCP, HTTPS/TLS, auth, and manager API checks.
- `sentinelforge wazuh status` — Manager and optional `--agent-id` / `--hostname` health assessment.
- `sentinelforge wazuh agents` — List and filter registered Wazuh agents.
- `sentinelforge wazuh alerts` — Query recent alerts from Wazuh Indexer or `--file`.
- `sentinelforge wazuh collect --run-id <RUN_ID>` — Collect and persist deduplicated alerts for a run window.

---

## 2. Ingestion Resilience

The parser handles:
- UTF-8 with and without BOM (`utf-8-sig`).
- Single JSON objects, multi-line JSON arrays, and newline-delimited JSON (`JSONL`).
- Missing or optional fields without raising exceptions.
- Malformed rows: logged with line numbers, valid rows parsed.
