# Roadmap & Future Work

## v0.1.0 — MVP Foundation (Completed)
- [x] CLI-first Purple Team platform with Typer & Rich.
- [x] Windows discovery scenarios (`SF-WIN-001`..`003`: T1082, T1033, T1016).
- [x] Safe simulation execution (`shell=False`, allowlisting, dry-run default, `--acknowledge-lab`).
- [x] File-based Sysmon and Wazuh JSON/JSONL ingestion, SQLite persistence, HTML/JSON reports, and demo mode.

## v0.2.0 — Wazuh Integration, Linux Telemetry & Evidence Intelligence (Completed)
- [x] Direct Wazuh Manager REST API & Indexer query adapter (`sentinelforge.integrations.wazuh`).
- [x] Automated Wazuh manager & agent health verification across 8 states.
- [x] `.env` configuration with `SecretStr` and secret redaction.
- [x] Advanced multi-signal correlation, alert deduplication, clock-skew support, and explainable criteria.
- [x] File-based Linux `auditd` telemetry ingestion adapter (`sentinelforge.telemetry.linux`).
- [x] Cross-platform event normalization and SHA-256 evidence artifact integrity hashing.
- [x] Additional Windows (`T1057`, `T1049`) and Linux (`T1082`, `T1033`, `T1016`, `T1057`) discovery scenarios.

> **Verification note:** Wazuh integration is mock/unit tested; live Wazuh
> connectivity and live auditd log collection were not verified in this release.

## v0.3.0 — SIEM & Detection Engineering Expansion
- [ ] Splunk HTTP Event Collector (HEC) and Search API adapter.
- [ ] Elastic Security (Elasticsearch) query integration.
- [ ] Live Linux eBPF / streaming telemetry collector (explicitly out of scope for v0.2.0).
- [ ] Sigma rule translation and automated test case generation.
- [ ] Atomic Red Team YAML scenario importer with safety sandboxing.

## v1.0.0 — Enterprise Purple Team Automation
- [ ] Distributed agent architecture for multi-host purple team campaigns.
- [ ] Web-based management UI and interactive detection timeline dashboard.
- [ ] Automated regression testing pipeline for detection engineering teams.
