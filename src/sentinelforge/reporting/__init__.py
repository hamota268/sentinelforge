"""Reporting engine for SentinelForge."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import BaseLoader, Environment, FileSystemLoader

from sentinelforge import __version__
from sentinelforge.models import (
    DetectionClassification,
    SimulationRun,
    ValidationResult,
)

logger = logging.getLogger(__name__)

DEFAULT_KNOWN_LIMITATIONS: list[str] = [
    "Scope is restricted to low-risk, read-only discovery simulations using allowlisted binaries.",
    "Linux auditd ingestion operates on exported log files (no automatic auditd setup or eBPF).",
    "SHA-256 evidence hashes verify artifact integrity after collection, not upstream log authenticity.",
    "INCONCLUSIVE classifications occur when SIEM monitoring health is unknown or unhealthy.",
]


# --- Inline templates as fallback (kept synchronized with templates/*.html) ---

INDIVIDUAL_REPORT_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SentinelForge - Validation Report</title>
    <style>
        :root {
            --bg: #0d1117; --surface: #161b22; --border: #30363d;
            --text: #e6edf3; --text-muted: #8b949e;
            --green: #3fb950; --red: #f85149; --yellow: #d29922;
            --blue: #58a6ff; --purple: #bc8cff;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
            background: var(--bg); color: var(--text); line-height: 1.6; padding: 2rem;
        }
        .container { max-width: 960px; margin: 0 auto; }
        h1 { color: var(--blue); margin-bottom: 0.5rem; font-size: 1.8rem; }
        h2 { color: var(--purple); margin: 1.5rem 0 0.75rem; font-size: 1.3rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
        .subtitle { color: var(--text-muted); margin-bottom: 2rem; }
        .card {
            background: var(--surface); border: 1px solid var(--border);
            border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem;
        }
        .badge {
            display: inline-block; padding: 0.25rem 0.75rem; border-radius: 20px;
            font-weight: 600; font-size: 0.85rem; text-transform: uppercase;
        }
        .badge-detected { background: rgba(63,185,80,0.15); color: var(--green); border: 1px solid var(--green); }
        .badge-not-detected { background: rgba(248,81,73,0.15); color: var(--red); border: 1px solid var(--red); }
        .badge-inconclusive { background: rgba(210,153,34,0.15); color: var(--yellow); border: 1px solid var(--yellow); }
        .badge-error { background: rgba(248,81,73,0.15); color: var(--red); border: 1px solid var(--red); }
        .badge-skipped { background: rgba(139,148,158,0.15); color: var(--text-muted); border: 1px solid var(--text-muted); }
        table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; }
        th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }
        th { color: var(--text-muted); font-weight: 600; font-size: 0.85rem; text-transform: uppercase; }
        code { word-break: break-all; font-size: 0.85rem; }
        .evidence-list { list-style: none; padding: 0; }
        .evidence-list li { padding: 0.4rem 0; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
        .recommendation { padding: 0.5rem 0; border-left: 3px solid var(--blue); padding-left: 1rem; margin: 0.5rem 0; }
        .muted-note { color: var(--text-muted); font-size: 0.88rem; }
        .synthetic-banner {
            background: rgba(210,153,34,0.1); border: 1px solid var(--yellow);
            border-radius: 8px; padding: 0.75rem 1rem; margin-bottom: 1.5rem;
            color: var(--yellow); font-weight: 600; text-align: center;
        }
        .footer { text-align: center; color: var(--text-muted); margin-top: 2rem; font-size: 0.85rem; }
    </style>
</head>
<body>
<div class="container">
    <h1>🛡️ SentinelForge Validation Report</h1>
    <p class="subtitle">Individual Run Validation &amp; Evidence Report</p>

    {% if synthetic %}
    <div class="synthetic-banner">⚠️ SYNTHETIC DEMONSTRATION DATA — Not from a real environment</div>
    {% endif %}

    <div class="card">
        <h2>Scenario &amp; Run Summary</h2>
        <table>
            <tr><th>Run ID</th><td><code>{{ run.run_id }}</code></td></tr>
            <tr><th>Scenario</th><td>{{ run.scenario_id }} — {{ run.scenario_name }}</td></tr>
            <tr><th>ATT&amp;CK Technique</th><td>{{ attack_technique or "N/A" }}</td></tr>
            <tr><th>Platform / OS</th><td>{{ platform_label }}</td></tr>
            <tr><th>Endpoint</th><td>{{ run.hostname or "N/A" }}{% if run.agent_id %} (Agent {{ run.agent_id }}){% endif %}</td></tr>
            <tr><th>Execution Status</th><td>{{ run.status.value }}</td></tr>
            <tr><th>Start Time</th><td>{{ run.start_time }}</td></tr>
            <tr><th>End Time</th><td>{{ run.end_time }}</td></tr>
            <tr><th>Dry Run</th><td>{{ "Yes" if run.dry_run else "No" }}</td></tr>
        </table>
    </div>

    <div class="card">
        <h2>Detection Status &amp; Monitoring Health</h2>
        <p style="margin-bottom: 1rem;">
            <span class="badge badge-{{ result.classification.value | lower | replace('_', '-') }}">
                {{ result.classification.value }}
            </span>
        </p>
        <table>
            <tr><th>Monitoring Health</th><td>{{ result.monitoring_health.value }}{% if result.monitoring_detail %} ({{ result.monitoring_detail }}){% endif %}</td></tr>
            <tr><th>Detection Latency</th><td>{{ "%.2f s" | format(result.detection_latency_seconds) if result.detection_latency_seconds is not none else "N/A" }}</td></tr>
            <tr><th>Events Collected / Considered</th><td>{{ result.events_collected }} / {{ result.events_considered or result.events_collected }}</td></tr>
            <tr><th>Alerts Observed / Considered</th><td>{{ result.alerts_observed }} / {{ result.alerts_considered or result.alerts_observed }}{% if result.duplicate_alerts_filtered %} ({{ result.duplicate_alerts_filtered }} duplicate(s) filtered){% endif %}</td></tr>
            <tr><th>Matching Alerts</th><td>{{ result.matching_alert_ids | length }}</td></tr>
            <tr><th>Matched Criteria</th><td>{{ result.matched_criteria | join(", ") if result.matched_criteria else "None" }}</td></tr>
            <tr><th>Unmatched Criteria</th><td>{{ result.unmatched_criteria | join(", ") if result.unmatched_criteria else "None" }}</td></tr>
        </table>
    </div>

    <div class="card">
        <h2>Correlation Explanation</h2>
        <p>{{ result.explanation }}</p>
        {% if result.inconclusive_reasons %}
        <ul class="evidence-list" style="margin-top: 0.75rem;">
            {% for reason in result.inconclusive_reasons %}
            <li><strong>Inconclusive Reason:</strong> {{ reason }}</li>
            {% endfor %}
        </ul>
        {% endif %}
    </div>

    {% if result.evidence_bundle and result.evidence_bundle.relevant_events %}
    <div class="card">
        <h2>Matching Telemetry</h2>
        <table>
            <tr><th>Source</th><th>Timestamp</th><th>Process</th><th>PID</th><th>Command Line</th></tr>
            {% for ev in result.evidence_bundle.relevant_events[:20] %}
            <tr>
                <td>{{ ev.source }}{% if ev.platform %} ({{ ev.platform }}){% endif %}</td>
                <td>{{ ev.timestamp or "N/A" }}</td>
                <td>{{ ev.process_name or ev.executable_path or "N/A" }}</td>
                <td>{{ ev.process_id if ev.process_id is not none else "N/A" }}</td>
                <td><code>{{ ev.command_line or "N/A" }}</code></td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}

    {% if result.evidence_bundle and result.evidence_bundle.matching_alerts %}
    <div class="card">
        <h2>Matching Alerts</h2>
        <table>
            <tr><th>Rule ID</th><th>Level</th><th>Technique</th><th>Description</th><th>Alert UID</th></tr>
            {% for al in result.evidence_bundle.matching_alerts[:20] %}
            <tr>
                <td>{{ al.rule_id or "N/A" }}</td>
                <td>{{ al.rule_level if al.rule_level is not none else "N/A" }}</td>
                <td>{{ al.attack_technique or "N/A" }}</td>
                <td>{{ al.rule_description or "N/A" }}</td>
                <td><code>{{ al.alert_uid or al.event_id }}</code></td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}

    {% if result.evidence %}
    <div class="card">
        <h2>Evidence Details</h2>
        <ul class="evidence-list">
            {% for e in result.evidence %}
            <li>
                <strong>{{ e.matched_field }}</strong>:
                expected <code>{{ e.expected_value }}</code>,
                found <code>{{ e.actual_value }}</code>
                {% if e.matched_event_id %}<span class="muted-note">(event {{ e.matched_event_id }})</span>{% endif %}
            </li>
            {% endfor %}
        </ul>
    </div>
    {% endif %}

    {% if result.matching_alert_ids %}
    <div class="card">
        <h2>Evidence References &amp; Integrity</h2>
        <table>
            <tr><th>Matching Alert IDs</th><td><code>{{ result.matching_alert_ids | join(", ") }}</code></td></tr>
            <tr><th>Evidence Bundle SHA-256</th><td><code>{{ result.evidence_sha256 or "Not computed" }}</code></td></tr>
            {% if result.evidence_bundle and result.evidence_bundle.artifact_hashes %}
            <tr><th>Events Artifact SHA-256</th><td><code>{{ result.evidence_bundle.artifact_hashes.events_sha256 }}</code></td></tr>
            <tr><th>Alerts Artifact SHA-256</th><td><code>{{ result.evidence_bundle.artifact_hashes.alerts_sha256 }}</code></td></tr>
            {% endif %}
        </table>
        <p class="muted-note" style="margin-top: 0.5rem;">
            SHA-256 verifies evidence artifact integrity after collection; it does not prove upstream log or event authenticity.
        </p>
    </div>
    {% elif result.evidence_sha256 %}
    <div class="card">
        <h2>Evidence References &amp; Integrity</h2>
        <table>
            <tr><th>Evidence Bundle SHA-256</th><td><code>{{ result.evidence_sha256 }}</code></td></tr>
        </table>
        <p class="muted-note" style="margin-top: 0.5rem;">
            SHA-256 verifies evidence artifact integrity after collection; it does not prove upstream log or event authenticity.
        </p>
    </div>
    {% endif %}

    {% if result.recommendations %}
    <div class="card">
        <h2>Recommendations</h2>
        {% for rec in result.recommendations %}
        <div class="recommendation">{{ rec }}</div>
        {% endfor %}
    </div>
    {% endif %}

    <div class="card">
        <h2>Known Limitations</h2>
        <ul class="evidence-list">
            {% for lim in known_limitations %}
            <li>{{ lim }}</li>
            {% endfor %}
        </ul>
    </div>

    <div class="footer">
        Generated by SentinelForge v{{ app_version }} at {{ generated_at }}<br>
        Automated Purple Team Validation Platform
    </div>
</div>
</body>
</html>
"""

CAMPAIGN_REPORT_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SentinelForge - Campaign Report</title>
    <style>
        :root {
            --bg: #0d1117; --surface: #161b22; --border: #30363d;
            --text: #e6edf3; --text-muted: #8b949e;
            --green: #3fb950; --red: #f85149; --yellow: #d29922;
            --blue: #58a6ff; --purple: #bc8cff;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
            background: var(--bg); color: var(--text); line-height: 1.6; padding: 2rem;
        }
        .container { max-width: 1040px; margin: 0 auto; }
        h1 { color: var(--blue); margin-bottom: 0.5rem; font-size: 1.8rem; }
        h2 { color: var(--purple); margin: 1.5rem 0 0.75rem; font-size: 1.3rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
        .subtitle { color: var(--text-muted); margin-bottom: 2rem; }
        .card {
            background: var(--surface); border: 1px solid var(--border);
            border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem;
        }
        .metrics-grid {
            display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 1rem; margin: 1rem 0;
        }
        .metric-box {
            background: var(--surface); border: 1px solid var(--border);
            border-radius: 8px; padding: 1rem; text-align: center;
        }
        .metric { font-size: 2rem; font-weight: 700; }
        .metric-green { color: var(--green); }
        .metric-red { color: var(--red); }
        .metric-yellow { color: var(--yellow); }
        .metric-blue { color: var(--blue); }
        .metric-muted { color: var(--text-muted); }
        .metric-label { font-size: 0.8rem; color: var(--text-muted); text-transform: uppercase; margin-top: 0.25rem; }
        .badge {
            display: inline-block; padding: 0.2rem 0.6rem; border-radius: 20px;
            font-weight: 600; font-size: 0.75rem; text-transform: uppercase;
        }
        .badge-detected { background: rgba(63,185,80,0.15); color: var(--green); border: 1px solid var(--green); }
        .badge-not-detected { background: rgba(248,81,73,0.15); color: var(--red); border: 1px solid var(--red); }
        .badge-inconclusive { background: rgba(210,153,34,0.15); color: var(--yellow); border: 1px solid var(--yellow); }
        .badge-error { background: rgba(248,81,73,0.15); color: var(--red); border: 1px solid var(--red); }
        .badge-skipped { background: rgba(139,148,158,0.15); color: var(--text-muted); border: 1px solid var(--text-muted); }
        table { width: 100%; border-collapse: collapse; margin: 0.75rem 0; }
        th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: top; }
        th { color: var(--text-muted); font-weight: 600; font-size: 0.85rem; text-transform: uppercase; }
        code { font-size: 0.8rem; word-break: break-all; }
        .evidence-list { list-style: none; padding: 0; }
        .evidence-list li { padding: 0.35rem 0; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
        .progress-bar {
            height: 24px; background: var(--border); border-radius: 12px; overflow: hidden;
            margin: 1rem 0; display: flex;
        }
        .progress-detected { background: var(--green); }
        .progress-not-detected { background: var(--red); }
        .synthetic-banner {
            background: rgba(210,153,34,0.1); border: 1px solid var(--yellow);
            border-radius: 8px; padding: 0.75rem 1rem; margin-bottom: 1.5rem;
            color: var(--yellow); font-weight: 600; text-align: center;
        }
        .footer { text-align: center; color: var(--text-muted); margin-top: 2rem; font-size: 0.85rem; }
    </style>
</head>
<body>
<div class="container">
    <h1>🛡️ SentinelForge Campaign Report</h1>
    <p class="subtitle">Purple Team Validation Summary</p>

    {% if synthetic %}
    <div class="synthetic-banner">⚠️ SYNTHETIC DEMONSTRATION DATA — Not from a real environment</div>
    {% endif %}

    <div class="metrics-grid">
        <div class="metric-box">
            <div class="metric metric-blue">{{ stats.total }}</div>
            <div class="metric-label">Total Scenarios</div>
        </div>
        <div class="metric-box">
            <div class="metric metric-blue">{{ stats.executed }}</div>
            <div class="metric-label">Executed</div>
        </div>
        <div class="metric-box">
            <div class="metric metric-green">{{ stats.detected }}</div>
            <div class="metric-label">Detected</div>
        </div>
        <div class="metric-box">
            <div class="metric metric-red">{{ stats.not_detected }}</div>
            <div class="metric-label">Not Detected</div>
        </div>
        <div class="metric-box">
            <div class="metric metric-yellow">{{ stats.inconclusive }}</div>
            <div class="metric-label">Inconclusive</div>
        </div>
        <div class="metric-box">
            <div class="metric metric-muted">{{ stats.skipped }}</div>
            <div class="metric-label">Skipped</div>
        </div>
    </div>

    <div class="card">
        <h2>Detection Rate</h2>
        <div class="metric metric-{% if stats.detection_rate >= 70 %}green{% elif stats.detection_rate >= 40 %}yellow{% else %}red{% endif %}" style="font-size: 3rem; text-align: center;">
            {{ "%.1f" | format(stats.detection_rate) }}%
        </div>
        <p style="text-align: center; color: var(--text-muted); margin-top: 0.5rem;">
            {{ stats.detected }} detected / {{ stats.detected + stats.not_detected }} validated
            (excluding inconclusive, errors, and skipped)
        </p>
        {% if stats.detected + stats.not_detected > 0 %}
        <div class="progress-bar">
            {% if stats.detected > 0 %}
            <div class="progress-detected" style="width: {{ (stats.detected / (stats.detected + stats.not_detected) * 100) | round(1) }}%"></div>
            {% endif %}
            {% if stats.not_detected > 0 %}
            <div class="progress-not-detected" style="width: {{ (stats.not_detected / (stats.detected + stats.not_detected) * 100) | round(1) }}%"></div>
            {% endif %}
        </div>
        {% endif %}
    </div>

    {% if stats.avg_latency is not none %}
    <div class="card">
        <h2>Average Detection Latency</h2>
        <div class="metric metric-blue" style="font-size: 2rem; text-align: center;">
            {{ "%.2f" | format(stats.avg_latency) }}s
        </div>
        <p style="text-align: center; color: var(--text-muted);">Where detection latency could be measured</p>
    </div>
    {% endif %}

    <div class="card">
        <h2>Results by Scenario</h2>
        <table>
            <tr>
                <th>Scenario</th>
                <th>Platform</th>
                <th>Technique</th>
                <th>Monitoring</th>
                <th>Classification</th>
                <th>Latency</th>
                <th>Evidence SHA-256</th>
            </tr>
            {% for item in results %}
            <tr>
                <td>{{ item.scenario_id }}</td>
                <td>{{ item.platform or "N/A" }}</td>
                <td>{{ item.attack_technique }}</td>
                <td>{{ item.monitoring_health }}</td>
                <td>
                    <span class="badge badge-{{ item.classification | lower | replace('_', '-') }}">
                        {{ item.classification }}
                    </span>
                </td>
                <td>{{ "%.2fs" | format(item.latency) if item.latency is not none else "N/A" }}</td>
                <td><code>{{ item.evidence_sha256[:12] ~ "…" if item.evidence_sha256 else "—" }}</code></td>
            </tr>
            {% endfor %}
        </table>
    </div>

    {% if technique_groups %}
    <div class="card">
        <h2>Results by ATT&amp;CK Technique</h2>
        <table>
            <tr>
                <th>Technique</th>
                <th>Detected</th>
                <th>Not Detected</th>
                <th>Inconclusive</th>
            </tr>
            {% for tech, counts in technique_groups.items() %}
            <tr>
                <td>{{ tech }}</td>
                <td>{{ counts.detected }}</td>
                <td>{{ counts.not_detected }}</td>
                <td>{{ counts.inconclusive }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>
    {% endif %}

    <div class="card">
        <h2>Known Limitations</h2>
        <ul class="evidence-list">
            {% for lim in known_limitations %}
            <li>{{ lim }}</li>
            {% endfor %}
        </ul>
    </div>

    <div class="footer">
        Generated by SentinelForge v{{ app_version }} at {{ generated_at }}<br>
        Automated Purple Team Validation Platform
    </div>
</div>
</body>
</html>
"""


class ReportGenerator:
    """Generate HTML and JSON reports."""

    def __init__(self, templates_dir: Path | None = None, reports_dir: Path | None = None):
        self.reports_dir = reports_dir or Path("reports")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # Try filesystem templates first, fall back to inline; autoescape=True prevents XSS
        if templates_dir and templates_dir.exists():
            self.jinja_env = Environment(
                loader=FileSystemLoader(str(templates_dir)),
                autoescape=True,
            )
        else:
            self.jinja_env = Environment(loader=BaseLoader(), autoescape=True)

    def _resolve_platform_label(self, run: SimulationRun, result: ValidationResult) -> str:
        if result.evidence_bundle and result.evidence_bundle.get("platform"):
            return str(result.evidence_bundle["platform"])
        if run.os_type:
            return run.os_type
        return "Unknown"

    def generate_individual_html(
        self,
        run: SimulationRun,
        result: ValidationResult,
        attack_technique: str = "",
        synthetic: bool = False,
    ) -> Path:
        """Generate an individual run HTML report."""
        try:
            template = self.jinja_env.get_template("individual_report.html")
        except Exception:
            template = self.jinja_env.from_string(INDIVIDUAL_REPORT_TEMPLATE)

        html = template.render(
            run=run,
            result=result,
            attack_technique=attack_technique,
            platform_label=self._resolve_platform_label(run, result),
            known_limitations=DEFAULT_KNOWN_LIMITATIONS,
            app_version=__version__,
            synthetic=synthetic,
            generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )

        filename = f"report_{run.run_id[:8]}.html"
        path = self.reports_dir / filename
        path.write_text(html, encoding="utf-8")
        logger.info("Generated individual report: %s", path)
        return path

    def generate_individual_json(
        self,
        run: SimulationRun,
        result: ValidationResult,
        attack_technique: str = "",
        synthetic: bool = False,
    ) -> Path:
        """Generate an individual run JSON report."""
        report_data = {
            "report_type": "individual",
            "version": __version__,
            "synthetic": synthetic,
            "generated_at": datetime.now(UTC).isoformat(),
            "platform": self._resolve_platform_label(run, result),
            "attack_technique": attack_technique,
            "run": run.model_dump(mode="json"),
            "result": result.model_dump(mode="json"),
            "evidence_integrity": {
                "evidence_sha256": result.evidence_sha256,
                "artifact_hashes": (
                    result.evidence_bundle.get("artifact_hashes", {})
                    if result.evidence_bundle
                    else {}
                ),
            },
            "known_limitations": DEFAULT_KNOWN_LIMITATIONS,
        }

        filename = f"report_{run.run_id[:8]}.json"
        path = self.reports_dir / filename
        path.write_text(json.dumps(report_data, indent=2, default=str), encoding="utf-8")
        logger.info("Generated JSON report: %s", path)
        return path

    def generate_campaign_html(
        self,
        runs: list[SimulationRun],
        results: list[ValidationResult],
        scenarios: dict[str, Any] | None = None,
        synthetic: bool = False,
    ) -> Path:
        """Generate a campaign summary HTML report."""
        stats = self._calculate_stats(results)
        result_items = self._build_result_items(runs, results, scenarios)
        technique_groups = self._group_by_technique(result_items)

        try:
            template = self.jinja_env.get_template("campaign_report.html")
        except Exception:
            template = self.jinja_env.from_string(CAMPAIGN_REPORT_TEMPLATE)

        html = template.render(
            stats=stats,
            results=result_items,
            technique_groups=technique_groups,
            known_limitations=DEFAULT_KNOWN_LIMITATIONS,
            app_version=__version__,
            synthetic=synthetic,
            generated_at=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )

        filename = f"campaign_report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.html"
        path = self.reports_dir / filename
        path.write_text(html, encoding="utf-8")
        logger.info("Generated campaign report: %s", path)
        return path

    def generate_campaign_json(
        self,
        runs: list[SimulationRun],
        results: list[ValidationResult],
        scenarios: dict[str, Any] | None = None,
        synthetic: bool = False,
    ) -> Path:
        """Generate a campaign summary JSON report."""
        stats = self._calculate_stats(results)
        result_items = self._build_result_items(runs, results, scenarios)

        report_data = {
            "report_type": "campaign",
            "version": __version__,
            "synthetic": synthetic,
            "generated_at": datetime.now(UTC).isoformat(),
            "statistics": stats,
            "results": result_items,
            "known_limitations": DEFAULT_KNOWN_LIMITATIONS,
        }

        filename = f"campaign_report_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.json"
        path = self.reports_dir / filename
        path.write_text(json.dumps(report_data, indent=2, default=str), encoding="utf-8")
        return path

    def _calculate_stats(self, results: list[ValidationResult]) -> dict[str, Any]:
        """Calculate campaign statistics."""
        total = len(results)
        detected = sum(1 for r in results if r.classification == DetectionClassification.DETECTED)
        not_detected = sum(
            1 for r in results if r.classification == DetectionClassification.NOT_DETECTED
        )
        inconclusive = sum(
            1 for r in results if r.classification == DetectionClassification.INCONCLUSIVE
        )
        error = sum(1 for r in results if r.classification == DetectionClassification.ERROR)
        skipped = sum(1 for r in results if r.classification == DetectionClassification.SKIPPED)
        executed = detected + not_detected + inconclusive + error

        denominator = detected + not_detected
        detection_rate = (detected / denominator * 100) if denominator > 0 else 0.0

        latencies = [
            r.detection_latency_seconds for r in results if r.detection_latency_seconds is not None
        ]
        avg_latency = sum(latencies) / len(latencies) if latencies else None

        return {
            "total": total,
            "executed": executed,
            "detected": detected,
            "not_detected": not_detected,
            "inconclusive": inconclusive,
            "error": error,
            "skipped": skipped,
            "detection_rate": detection_rate,
            "avg_latency": avg_latency,
        }

    def _build_result_items(
        self,
        runs: list[SimulationRun],
        results: list[ValidationResult],
        scenarios: dict[str, Any] | None,
    ) -> list[dict[str, Any]]:
        """Build result items for report tables."""
        run_map = {r.run_id: r for r in runs}
        items = []
        for result in results:
            run_obj = run_map.get(result.run_id)
            scenario_id = result.scenario_id
            attack_technique = ""
            platform_val = run_obj.os_type if run_obj and run_obj.os_type else ""
            if scenarios and scenario_id in scenarios:
                sc = scenarios[scenario_id]
                if hasattr(sc, "attack_mapping"):
                    attack_technique = (
                        f"{sc.attack_mapping.technique_id} - {sc.attack_mapping.technique_name}"
                    )
                    if not platform_val and hasattr(sc, "os"):
                        platform_val = sc.os
                elif isinstance(sc, dict):
                    am = sc.get("attack_mapping", {})
                    attack_technique = (
                        f"{am.get('technique_id', '')} - {am.get('technique_name', '')}"
                    )
                    if not platform_val:
                        platform_val = str(sc.get("os", ""))

            items.append(
                {
                    "scenario_id": scenario_id,
                    "platform": platform_val,
                    "attack_technique": attack_technique,
                    "monitoring_health": result.monitoring_health.value,
                    "classification": result.classification.value,
                    "latency": result.detection_latency_seconds,
                    "evidence_sha256": result.evidence_sha256,
                    "explanation": result.explanation,
                    "run_id": result.run_id,
                }
            )
        return items

    def _group_by_technique(self, items: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
        """Group results by ATT&CK technique."""
        groups: dict[str, dict[str, int]] = {}
        for item in items:
            tech = item.get("attack_technique", "Unknown")
            if tech not in groups:
                groups[tech] = {"detected": 0, "not_detected": 0, "inconclusive": 0}
            classification = item.get("classification", "")
            if classification == "DETECTED":
                groups[tech]["detected"] += 1
            elif classification == "NOT_DETECTED":
                groups[tech]["not_detected"] += 1
            elif classification == "INCONCLUSIVE":
                groups[tech]["inconclusive"] += 1
        return groups
