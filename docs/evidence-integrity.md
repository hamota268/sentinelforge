# Evidence Integrity & SHA-256 Hashing

Every validated run stores a structured evidence bundle. SentinelForge adds
deterministic SHA-256 artifact hashes so an operator can detect accidental or
malicious post-collection modification of the stored evidence.

## 1. What Is Preserved

`ValidationResult.evidence_bundle` records:

- run ID and scenario ID/name,
- ATT&CK technique,
- start and end timestamps,
- platform and host identity (`hostname`, `agent_id`),
- telemetry sources,
- summarized relevant telemetry events,
- summarized matching SIEM alerts,
- correlation criteria (expected rules, keywords, minimum rule level,
  matched/unmatched criteria),
- correlation explanation,
- monitoring health status and detail,
- detection latency,
- final classification,
- artifact hashes,
- an explicit integrity note.

Raw event `raw_data` is **not** copied into the bundle; summaries are used to
avoid unnecessary sensitive-data duplication.

## 2. Deterministic Serialization

Hashes are computed over canonical JSON:

```python
json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
```

- Keys are sorted.
- Whitespace is removed.
- Values are UTF-8 encoded.
- Non-JSON values degrade through `default=str`.

The same structured payload therefore always produces the same digest.

## 3. Hash Layers

| Hash | Scope |
|---|---|
| `events_sha256` | Canonical JSON of the summarized telemetry event list |
| `alerts_sha256` | Canonical JSON of the summarized matching alert list |
| `evidence_sha256` | Canonical JSON of the full bundle **excluding** the `evidence_sha256` field itself |

`evidence_sha256` is also persisted in its own SQLite column
(`validation_results.evidence_sha256`), while the complete bundle is stored in
`validation_results.evidence_bundle`.

## 4. Verification

```python
from sentinelforge.core.evidence import verify_evidence_bundle

ok = verify_evidence_bundle(stored_bundle, stored_sha256)
```

Verification recomputes the digest over the bundle with `evidence_sha256`
removed and compares it to the recorded digest. Any changed classification,
timestamp, event summary, alert, criterion, or hash causes verification to fail.

Missing bundles or empty hashes return `False`. No exception is raised for
malformed/missing evidence.

## 5. Reporting

Individual and campaign JSON reports include:

```json
{
  "evidence_integrity": {
    "evidence_sha256": "<64 hex characters>",
    "artifact_hashes": {
      "events_sha256": "<64 hex characters>",
      "alerts_sha256": "<64 hex characters>"
    }
  }
}
```

HTML reports display the same hashes with the integrity disclaimer.

## 6. Important Limitation

> A SHA-256 hash demonstrates that the evidence artifact has not changed since
> the hash was computed. It does **not** prove the authenticity, completeness, or
> trustworthiness of the original upstream event or log source.

Hash verification is not a digital signature, does not establish a trusted
chain of custody, and does not protect against an attacker who modifies both the
bundle and the stored hash before verification.
