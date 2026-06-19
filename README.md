# NetSage

NetSage v3 is a C++17 enterprise network analytics prototype for turning NetFlow-style, DNS, and connection telemetry into contextual anomaly findings. It is built to look and behave like the core of a security analytics engine: strict timestamp parsing, sliding windows, identity-based profile baselines, versioned rules, structured evidence, dedupe/suppression, risk scoring, malformed-record quarantine, unit tests, and CI.

It is still a prototype, not a production SIEM, UEBA platform, or NDR product. It does not include a database, dashboard, packet capture, ML training pipeline, live capture, or production alert sink.

## Architecture

```mermaid
flowchart LR
    A["JSONL Telemetry<br/>NetFlow, DNS, Connections"] --> B["Ingestion Layer<br/>parse + quarantine"]
    B --> C["Event Normalizer<br/>schema v2 + typed time"]
    C --> D["Sliding Window Builder"]
    E["baseline_profiles.json"] --> F["Historical/Profile Baseline Engine"]
    G["rules.json"] --> H["Rule Catalog"]
    D --> I["Detector Framework"]
    F --> I
    H --> I
    I --> J["Contextual Risk Scoring"]
    J --> K["Alert Engine<br/>JSON findings"]
```

## What V2 Adds

- Typed ISO-8601 timestamp parsing and validation
- Configurable sliding windows
- Historical per-host baseline profiles with known destinations, ports, peers, ASNs, countries, DNS domains, and processes
- Rich normalized event schema
- Versioned detection content with MITRE metadata
- Window-aware detectors
- Contextual risk scoring
- Duplicate suppression across overlapping windows
- Structured alert evidence
- Malformed JSONL quarantine to `outputs/rejected_events.json`
- Source ingestion statistics
- Tests for detector behavior and alert shape

## Build And Test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
ctest --test-dir build --output-on-failure
```

## Run

```bash
./build/netsage \
  --rules config/rules.json \
  --baselines config/baseline_profiles.json \
  --netflow samples/netflow.jsonl \
  --dns samples/dns.jsonl \
  --connections samples/connections.jsonl \
  --rejected outputs/rejected_events.json \
  --alerts outputs/alerts.json
```

Windows PowerShell:

```powershell
.\build\netsage.exe --rules config\rules.json --baselines config\baseline_profiles.json --netflow samples\netflow.jsonl --dns samples\dns.jsonl --connections samples\connections.jsonl --rejected outputs\rejected_events.json --alerts outputs\alerts.json
```

## Output Locations

NetSage always prints the alert envelope to stdout. It also writes the exact same envelope to `outputs/alerts.json` by default using an atomic temp-file-and-rename write. Malformed JSONL and timestamp rejects are written to `outputs/rejected_events.json`. The `outputs` directory is created automatically when needed.

## Event Schema

NetSage normalizes supported JSONL fields into `NormalizedEvent`:

```json
{
  "event_id": "nf-001",
  "schema_version": "netsage.event.v2",
  "sensor_id": "sensor-east-1",
  "tenant": "acme",
  "timestamp": "2026-06-18T13:00:00Z",
  "src_ip": "10.40.7.21",
  "dst_ip": "203.0.113.88",
  "direction": "outbound",
  "duration_ms": 42000,
  "packets": 1200,
  "bytes_in": 24000,
  "bytes_out": 950000,
  "action": "allowed",
  "tcp_flags": "PA",
  "dns_query": "object-store-partner.example.com",
  "dns_rcode": "NOERROR",
  "process_name": "curl",
  "username": "svc-finance-sync",
  "asset_id": "fin-etl-07",
  "asset_role": "etl_server",
  "asset_criticality": 5,
  "geo_country": "US",
  "asn": "AS64500"
}
```

Timestamps are parsed and validated. Invalid timestamps are rejected during normalization and written to the rejected-events output.

## Baseline Profile Schema

`config/baseline_profiles.json` supplies historical host profiles:

```json
{
  "schema": "netsage.baseline_profiles.v1",
  "profiles": [
    {
      "entity": "10.40.7.21",
      "avg_bytes_out": 180000,
      "p95_bytes_out": 400000,
      "normal_dst_count": 1,
      "normal_port_count": 3,
      "normal_dns_query_count": 8,
      "normal_peer_count": 1,
      "known_destinations": ["203.0.113.10"],
      "known_ports": [443, 8443, 53],
      "known_peers": ["10.40.7.10"],
      "known_asns": ["AS64510"],
      "known_countries": ["US"],
      "known_dns_domains": ["object-store-partner.example.com"],
      "known_processes": ["backup-agent"],
      "first_seen": "2026-05-01T00:00:00Z",
      "last_seen": "2026-06-17T23:59:00Z"
    }
  ]
}
```

If a host has no baseline profile, NetSage can still alert, but it sets `baseline_status` to `missing`, lowers confidence, and applies a missing-baseline risk penalty. When a baseline exists, novelty is identity-based: detectors compare observed destinations, ports, peers, ASNs, countries, DNS domains, and processes against known profile identities instead of relying only on normal counts.

## Rule Catalog Schema

`config/rules.json` contains versioned detection content:

```json
{
  "rule_id": "NS-EXFIL-001",
  "rule_version": "2.0.0",
  "enabled": true,
  "detector": "exfiltration",
  "severity": "high",
  "description": "Outbound transfer exceeds host baseline and includes novel destinations.",
  "recommended_action": "Validate the destination and inspect host process activity.",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1041 - Exfiltration Over C2 Channel",
  "detector_reliability": 0.82,
  "thresholds": {
    "p95_multiplier": 2,
    "min_bytes_out": 1000000
  },
  "allowlists": ["10.40.7.250"],
  "owner": "Detection Engineering",
  "tags": ["network", "exfiltration", "baseline"]
}
```

## Detectors

- **Exfiltration** compares outbound bytes against p95 profile and destination novelty.
- **Beaconing** detects regular outbound intervals using mean interval and jitter.
- **Port Sweep** detects many destination ports and targets in a window with denied/failed context.
- **Lateral Movement** detects internal admin-port fan-out with peer rarity and asset criticality.

## Risk Scoring

Risk uses severity, anomaly magnitude, asset criticality, detector reliability, novelty, recurrence, allowlist penalty, missing-baseline penalty, and multi-signal correlation boost.

Every alert includes `risk_factors` so the score can be explained and reviewed:

```json
{
  "risk_factors": {
    "anomaly_magnitude": 1,
    "asset_criticality": 5,
    "detector_reliability": 0.82,
    "novelty": 1,
    "missing_baseline_penalty": 0,
    "correlation_boost": 0,
    "allowlist_penalty": 0
  }
}
```

## Dedupe And Suppression

Sliding windows can overlap. NetSage suppresses duplicate findings across overlapping windows using a `dedupe_key` built from detector id, rule id, entity, and major evidence such as destination endpoint, target fan-out, or peer fan-out. This keeps repeated windows from producing duplicate alerts for the same behavior.

## Sample Alert

```json
{
  "finding_id": "NS-EXFIL-001:10.40.7.21:2026-06-18T13:00:00Z",
  "rule_id": "NS-EXFIL-001",
  "rule_version": "2.0.0",
  "severity": "high",
  "confidence": 0.84,
  "risk_score": 70,
  "entity": "10.40.7.21",
  "entity_type": "host",
  "detector": "Data Exfiltration Detector",
  "summary": "Outbound transfer exceeds host profile and includes destination novelty",
  "recommended_action": "Validate the destination, inspect host process activity, and contain the asset if transfer is unauthorized.",
  "mitre_tactic": "Exfiltration",
  "mitre_technique": "T1041 - Exfiltration Over C2 Channel",
  "window_start": "2026-06-18T13:00:00Z",
  "window_end": "2026-06-18T13:05:00Z",
  "related_event_ids": ["nf-001", "nf-002"],
  "dedupe_key": "NS-EXFIL-001:10.40.7.21",
  "baseline_status": "available",
  "structured_evidence": {
    "bytes_out": "1830000",
    "baseline_p95_bytes_out": "400000",
    "distinct_external_destinations": "1",
    "unknown_destinations": "1"
  },
  "risk_factors": {
    "anomaly_magnitude": 1,
    "asset_criticality": 5,
    "detector_reliability": 0.82,
    "novelty": 1,
    "missing_baseline_penalty": 0,
    "correlation_boost": 0,
    "allowlist_penalty": 0
  },
  "confidence_rationale": "Host exceeded p95 outbound profile with external destination novelty."
}
```

## Ingestion Hardening

NetSage accepts JSONL and continues processing when individual records are malformed. Rejected records are written to `outputs/rejected_events.json` with source path, line number, raw record, and rejection reason. The alert envelope includes `source_stats` with `total_records`, `valid_records`, and `rejected_records`.

## Limitations

- Baselines are loaded from static JSON rather than learned or updated online.
- Timestamp parsing requires UTC `Z` or explicit numeric timezone offsets.
- There is no persistent state, database, dashboard, live capture, or alert delivery integration.
- Detectors are deterministic heuristics, not ML models.
- Dedupe is in-memory for a single run, not a durable suppression store.
- The homegrown JSON parser is adequate for this prototype but should be replaced or hardened for production.
