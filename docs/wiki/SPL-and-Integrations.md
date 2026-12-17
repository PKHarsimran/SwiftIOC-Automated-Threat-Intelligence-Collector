> **Local reference only.** This page describes the earlier full dashboard or optional integrations. The [public site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) now publishes only CISA KEV statistics. Historical deployment, credential and feed instructions are retired. Check [current permissions and operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/PUBLICATION.md) before enabling any source.

# Published feeds and integration references

The website displays intelligence and provides downloadable public files. It does not connect to your security tools or execute searches.

## Optional Splunk references

The row menu can copy a quick SPL example for one indicator. Index scopes support `*`, wildcard names, and comma-separated indexes. Common field candidates and raw-value terms make these broad starting points; validate field names, time range, permissions, and search cost in your own deployment.

A CVE-text search finds logged mentions, such as scanner results. It does not determine installed-software applicability. Network ranges need CIDR matching, and URL paths/query components can be case-sensitive. Missing or transformed telemetry can cause false negatives.

The [Splunk reference library](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/splunk/) provides full-feed templates and lookup examples. Its source is in `public/splunk/` and `scripts/build_splunk_guide.py`. These references are optional; all intelligence is readable directly on the site.

## Snapshot and Delta consumers

```mermaid
flowchart TD
  A[Start or recover consumer] --> B[Load full snapshot]
  B --> C[Record generation timestamp]
  C --> D[Poll Delta envelope]
  D --> E{Previous generation matches checkpoint?}
  E -->|Yes| F[Idempotently apply events]
  F --> C
  E -->|No or no baseline| B
```

Delta is the latest comparison, not an indefinitely retained message queue. A consumer that misses runs can miss intermediate changes. Use the JSON envelope's generation/baseline fields, checkpoint successfully applied generations, and recover from the full snapshot when continuity is lost. JSONL is convenient for streaming events but does not carry the whole envelope.

Use `(type, indicator)` as the upsert/delete key while preserving URL identity. `added` and `updated` carry `current`; `removed_from_feed` carries `previous`. Removal withdraws an IOC from this working set, not from every security control or investigation automatically.

Elastic and Sentinel require your own ingestion/mapping process; the repository provides [integration starters](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/integrations/README.md), not a managed connector. MISP and STIX exports offer other interoperability paths. The TAXII-formatted envelope is a file, not a TAXII API service.

## Verify before consuming

Canonical feeds can have Sigstore bundles from the signing workflow. Download the exact matching feed/bundle generation and verify using the identity/issuer policy documented in the [integration guide](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/integrations/README.md). Feeds are signed before publication, and the downstream verification workflow checks the exact deployed artifact. Use `snapshot.json` and its immutable manifest to obtain matching feed/signature files; independently fetching mutable latest paths can cross publication boundaries. Never bypass failed verification.

Detection-pack checksums serve a different purpose: [pack consistency verification](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Detection-Packs) is not publisher authentication.

---
[Wiki home](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) · [Interview guide](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Interview-Guide) · [Documentation map](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary)

*For current feed counts and timestamps, check the published diagnostics.*
