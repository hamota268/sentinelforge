# Detection Validation Engine

## 1. Overview

The Detection Validation Engine is the core analysis component of SentinelForge. It assesses whether defensive security controls effectively alerted on executed adversary behaviors.

---

## 2. Classification Matrix

SentinelForge implements five distinct status classifications:

| Classification | Meaning | Criteria |
|---|---|---|
| **`DETECTED`** | True Positive Defensive Detection | A matching SIEM alert exists within the detection window that satisfies the scenario's detection criteria (rule ID, keywords, rule level, process name). |
| **`NOT_DETECTED`** | Confirmed Defensive Gap | The simulation executed successfully, SIEM monitoring health was confirmed as **healthy**, but no matching alerts were generated. |
| **`INCONCLUSIVE`** | Insufficient Evidence | Monitoring health is unknown or unhealthy, or critical telemetry is absent. Absence of alerts cannot be confirmed as a detection gap. |
| **`ERROR`** | Operational Execution Failure | The simulation failed to execute due to timeout, permission error, or system failure. |
| **`SKIPPED`** | Simulation Not Executed | The scenario was executed in dry-run mode or skipped due to OS incompatibility. |

> **Critical Purple Team Rule**: Never classify missing evidence as `NOT_DETECTED` when monitoring health is unverified. SentinelForge requires explicit confirmation (`--monitoring-health healthy`) to declare a detection gap.

---

## 3. Correlation Window

The detection window is defined as:

$$
\text{Window Start} = \text{Start Time} - \text{Grace Period}
$$

$$
\text{Window End} = \text{End Time} + \text{Detection Window} + \text{Grace Period}
$$

- **Default detection window**: 300 seconds (5 minutes)
- **Default grace period**: 60 seconds (1 minute)

---

## 4. Detection Latency Calculation

Detection latency measures the delay between adversary action execution and defensive alert generation:

$$
\text{Detection Latency} = \text{Timestamp}_{\text{First Matching Alert}} - \text{Timestamp}_{\text{Simulation Start}}
$$

- Latency is stored in floating-point seconds.
- Latency is only calculated when the alert timestamp follows the simulation start. If an alert precedes the simulation (e.g. historical log drift), latency is recorded as `N/A` to avoid false metrics.

---

## 5. Metrics & Scoring

$$
\text{Detection Rate} = \frac{\text{DETECTED}}{\text{DETECTED} + \text{NOT}\_\text{DETECTED}} \times 100
$$

- Inconclusive, Error, and Skipped runs are explicitly excluded from the denominator.
- Both the percentage and the underlying fraction ($X / Y$) are displayed in reports for audit transparency.
