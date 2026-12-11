"""Wazuh alert collection, normalization, filtering, and deduplication."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC
from pathlib import Path
from typing import Any

import requests

from sentinelforge.integrations.wazuh.exceptions import (
    WazuhAPIError,
    WazuhAuthenticationError,
    WazuhConfigError,
    WazuhConnectionError,
    WazuhTimeoutError,
    WazuhTLSError,
)
from sentinelforge.integrations.wazuh.models import WazuhAlertQuery
from sentinelforge.models import NormalizedEvent, TelemetrySource, WazuhConfig
from sentinelforge.telemetry import ingest_wazuh, parse_timestamp

logger = logging.getLogger(__name__)


def compute_alert_uid(record: dict[str, Any], hit_id: str = "") -> str:
    """Compute a deterministic deduplication key for a Wazuh alert record."""
    raw_id = hit_id or str(record.get("id", "")).strip()
    if raw_id:
        return f"wazuh:{raw_id}"

    canonical = json.dumps(record, sort_keys=True, default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"wazuh-sha256:{digest}"


def normalize_wazuh_alert(
    record: dict[str, Any],
    hit_id: str = "",
    run_id: str = "",
) -> NormalizedEvent:
    """Convert a raw Wazuh alert JSON object into a canonical NormalizedEvent."""
    timestamp = parse_timestamp(
        record.get("timestamp")
        or record.get("@timestamp")
        or record.get("alert", {}).get("timestamp")
    )
    if timestamp and timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)

    agent = record.get("agent", {}) if isinstance(record.get("agent"), dict) else {}
    agent_id = str(agent.get("id", ""))
    hostname = (
        str(agent.get("name", ""))
        or str(record.get("hostname", ""))
        or str(record.get("manager", {}).get("name", ""))
    )

    rule = record.get("rule", {}) if isinstance(record.get("rule"), dict) else {}
    rule_id = str(rule.get("id", ""))
    rule_description = str(rule.get("description", ""))
    rule_level = None
    if "level" in rule:
        try:
            rule_level = int(rule["level"])
        except (ValueError, TypeError):
            pass

    attack_tactic = ""
    attack_technique = ""
    mitre = rule.get("mitre", {})
    if isinstance(mitre, dict):
        tactics = mitre.get("tactic", [])
        techniques = mitre.get("id", []) or mitre.get("technique", [])
        if tactics:
            attack_tactic = str(tactics[0]) if isinstance(tactics, list) else str(tactics)
        if techniques:
            attack_technique = (
                str(techniques[0]) if isinstance(techniques, list) else str(techniques)
            )

    data = record.get("data", {})
    if not isinstance(data, dict):
        data = {}

    win_eventdata = data.get("win", {}).get("eventdata", {})
    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    executable_path = str(win_eventdata.get("image", "") or data.get("audit", {}).get("exe", ""))
    process_name = executable_path
    if process_name and ("\\" in process_name or "/" in process_name):
        process_name = process_name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if not process_name:
        process_name = str(data.get("program_name", "") or data.get("srcip", ""))

    command_line = str(
        win_eventdata.get("commandLine", "")
        or data.get("command", "")
        or data.get("audit", {}).get("command", "")
    )

    process_id = None
    pid_raw = win_eventdata.get("processId") or data.get("audit", {}).get("pid")
    if pid_raw is not None:
        try:
            process_id = int(pid_raw)
        except (ValueError, TypeError):
            pass

    process_guid = str(win_eventdata.get("processGuid", ""))
    parent_process = str(win_eventdata.get("parentImage", ""))
    if parent_process and ("\\" in parent_process or "/" in parent_process):
        parent_process = parent_process.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]

    user = str(win_eventdata.get("user", "") or data.get("dstuser", "") or data.get("srcuser", ""))

    platform_name = ""
    if win_eventdata:
        platform_name = "windows"
    elif isinstance(agent.get("os"), dict) and agent["os"].get("platform"):
        platform_name = str(agent["os"]["platform"]).lower()
    elif "audit" in data:
        platform_name = "linux"

    alert_uid = compute_alert_uid(record, hit_id=hit_id)

    return NormalizedEvent(
        source=TelemetrySource.WAZUH,
        platform=platform_name,
        timestamp=timestamp,
        hostname=hostname.lower() if hostname else "",
        agent_id=agent_id,
        event_type=rule_id,
        process_name=process_name.lower() if process_name else "",
        process_id=process_id,
        process_guid=process_guid,
        parent_process=parent_process.lower() if parent_process else "",
        executable_path=executable_path,
        command_line=command_line.lower() if command_line else "",
        user=user,
        rule_id=rule_id,
        rule_description=rule_description,
        rule_level=rule_level,
        attack_tactic=attack_tactic,
        attack_technique=attack_technique,
        alert_uid=alert_uid,
        raw_data=record,
        run_id=run_id,
    )


def deduplicate_events(events: list[NormalizedEvent]) -> tuple[list[NormalizedEvent], int]:
    """Deduplicate alerts by alert_uid (or canonical tuple), preserving order."""
    seen: set[str] = set()
    unique: list[NormalizedEvent] = []
    duplicates = 0

    for ev in events:
        key = ev.alert_uid
        if not key:
            key = (
                f"{ev.source.value}|{ev.timestamp}|{ev.hostname}|{ev.agent_id}|"
                f"{ev.rule_id}|{ev.process_id}|{ev.process_name}|{ev.command_line}"
            )
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(ev)

    return unique, duplicates


class WazuhAlertCollector:
    """
    Collects Wazuh alerts from the Wazuh Indexer OpenSearch REST API
    (POST /wazuh-alerts-*/_search) or exported JSON/JSONL files.
    """

    def __init__(
        self,
        config: WazuhConfig,
        session: requests.Session | None = None,
    ):
        self.config = config
        self._session = session or requests.Session()

    def _secrets(self) -> tuple[str, ...]:
        return tuple(
            s
            for s in (
                self.config.password.get_secret_value(),
                self.config.indexer_password.get_secret_value(),
            )
            if s
        )

    def _verify_arg(self) -> bool | str:
        if not self.config.verify_tls:
            return False
        if self.config.ca_cert.strip():
            return self.config.ca_cert.strip()
        return True

    def _build_opensearch_query(self, query: WazuhAlertQuery) -> dict[str, Any]:
        filters: list[dict[str, Any]] = []

        if query.start_time or query.end_time:
            ts_range: dict[str, str] = {}
            if query.start_time:
                st = (
                    query.start_time.astimezone(UTC)
                    if query.start_time.tzinfo
                    else query.start_time.replace(tzinfo=UTC)
                )
                ts_range["gte"] = st.isoformat().replace("+00:00", "Z")
            if query.end_time:
                et = (
                    query.end_time.astimezone(UTC)
                    if query.end_time.tzinfo
                    else query.end_time.replace(tzinfo=UTC)
                )
                ts_range["lte"] = et.isoformat().replace("+00:00", "Z")
            filters.append({"range": {"timestamp": ts_range}})

        if query.agent_id:
            filters.append({"term": {"agent.id": query.agent_id}})
        if query.agent_name:
            filters.append({"term": {"agent.name.keyword": query.agent_name}})
        if query.rule_ids:
            filters.append({"terms": {"rule.id": query.rule_ids}})
        if query.min_level is not None:
            filters.append({"range": {"rule.level": {"gte": query.min_level}}})

        bool_query: dict[str, Any] = (
            {"filter": filters} if filters else {"must": [{"match_all": {}}]}
        )
        return {
            "size": min(query.page_size, query.limit),
            "query": {"bool": bool_query},
            "sort": [
                {"timestamp": {"order": "asc", "unmapped_type": "date"}},
                {"_id": {"order": "asc"}},
            ],
        }

    def collect_from_indexer(
        self,
        query: WazuhAlertQuery,
        run_id: str = "",
    ) -> list[NormalizedEvent]:
        """Query Wazuh Indexer /wazuh-alerts-*/_search with pagination and deduplication."""
        host = self.config.effective_indexer_host()
        username = self.config.effective_indexer_username()
        password = self.config.effective_indexer_password()

        if not host or not username or not password:
            raise WazuhConfigError(
                "Wazuh Indexer connection requires host, username, and password.",
                secrets=self._secrets(),
            )

        url = f"https://{host}:{self.config.indexer_port}/wazuh-alerts-*/_search"
        collected: list[NormalizedEvent] = []
        search_after: list[Any] | None = None
        offset = 0

        while len(collected) < query.limit:
            remaining = query.limit - len(collected)
            body = self._build_opensearch_query(query)
            body["size"] = min(query.page_size, remaining)
            if search_after is not None:
                body["search_after"] = search_after
            elif offset > 0:
                body["from"] = offset

            try:
                response = self._session.post(
                    url,
                    auth=(username, password),
                    json=body,
                    timeout=self.config.timeout,
                    verify=self._verify_arg(),
                )
            except requests.exceptions.SSLError as exc:
                raise WazuhTLSError(
                    f"TLS verification failed connecting to Wazuh Indexer at {host}:{self.config.indexer_port}: {exc}",
                    secrets=self._secrets(),
                ) from exc
            except requests.exceptions.Timeout as exc:
                raise WazuhTimeoutError(
                    f"Timed out querying Wazuh Indexer after {self.config.timeout}s",
                    secrets=self._secrets(),
                ) from exc
            except requests.exceptions.RequestException as exc:
                raise WazuhConnectionError(
                    f"Connection failed querying Wazuh Indexer at {host}:{self.config.indexer_port}: {exc}",
                    secrets=self._secrets(),
                ) from exc

            if response.status_code in (401, 403):
                raise WazuhAuthenticationError(
                    f"Wazuh Indexer authentication failed (HTTP {response.status_code}).",
                    secrets=self._secrets(),
                )

            if response.status_code >= 400:
                raise WazuhAPIError(
                    f"Wazuh Indexer returned HTTP {response.status_code}.",
                    status_code=response.status_code,
                    detail=response.text[:300],
                    secrets=self._secrets(),
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise WazuhAPIError(
                    "Wazuh Indexer response was not valid JSON.",
                    status_code=response.status_code,
                    secrets=self._secrets(),
                ) from exc

            hits = payload.get("hits", {}).get("hits", [])
            if not isinstance(hits, list) or not hits:
                break

            for hit in hits:
                if not isinstance(hit, dict):
                    continue
                source = hit.get("_source", hit)
                if isinstance(source, dict):
                    hit_id = str(hit.get("_id", ""))
                    collected.append(normalize_wazuh_alert(source, hit_id=hit_id, run_id=run_id))

            last_sort = hits[-1].get("sort") if isinstance(hits[-1], dict) else None
            if isinstance(last_sort, list) and last_sort:
                search_after = last_sort
            else:
                offset += len(hits)

            if len(hits) < body["size"]:
                break

        unique, dup_count = deduplicate_events(collected)
        if dup_count:
            logger.info("Filtered %d duplicate Wazuh alert(s).", dup_count)
        return unique[: query.limit]

    def collect_from_file(
        self,
        file_path: Path,
        query: WazuhAlertQuery | None = None,
        run_id: str = "",
    ) -> list[NormalizedEvent]:
        """Load exported Wazuh alerts from file and apply query filters & deduplication."""
        events = ingest_wazuh(file_path, run_id=run_id)
        # Re-normalize raw_data to populate v0.2.0 fields (agent_id, alert_uid, etc.)
        normalized = [
            normalize_wazuh_alert(ev.raw_data, run_id=run_id) if ev.raw_data else ev
            for ev in events
        ]

        if query is not None:
            filtered: list[NormalizedEvent] = []
            for ev in normalized:
                if query.start_time and ev.timestamp:
                    st = (
                        query.start_time.replace(tzinfo=UTC)
                        if query.start_time.tzinfo is None
                        else query.start_time
                    )
                    if ev.timestamp < st:
                        continue
                if query.end_time and ev.timestamp:
                    et = (
                        query.end_time.replace(tzinfo=UTC)
                        if query.end_time.tzinfo is None
                        else query.end_time
                    )
                    if ev.timestamp > et:
                        continue
                if query.agent_id and ev.agent_id != query.agent_id:
                    continue
                if query.agent_name and ev.hostname.lower() != query.agent_name.lower():
                    continue
                if query.rule_ids and ev.rule_id not in query.rule_ids:
                    continue
                if query.min_level is not None and (
                    ev.rule_level is None or ev.rule_level < query.min_level
                ):
                    continue
                filtered.append(ev)
            normalized = filtered

        unique, _ = deduplicate_events(normalized)
        limit = query.limit if query else len(unique)
        return unique[:limit]
