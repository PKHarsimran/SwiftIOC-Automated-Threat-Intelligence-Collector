# SwiftIOC

**Public security reports, with the sources and dates behind them.**

SwiftIOC is an open-source Python collector and static web dashboard. It gathers indicators of compromise (IOCs) and vulnerability reports from configured sources, normalizes them, publishes downloadable feeds, and presents the evidence in a read-only intelligence site. You can [use the live dashboard](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) without installing anything or creating an account.

[**Open the live site →**](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) · [Explore ransomware groups](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/groups.html) · [Known exploited vulnerabilities](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/known-exploited-vulnerabilities.html) · [Ransomware CVEs](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/ransomware-cves.html) · [Documentation](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) · [Report an issue](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/issues)

An **indicator of compromise (IOC)** is a value such as an IP address or file hash that can help investigate a threat. A **CVE** identifies a software vulnerability. A report about either does not establish that your own systems are affected.

[![CI](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/ci.yml)
[![Collection](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/collect.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/collect.yml)
[![CodeQL](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector)](LICENSE)
[![Retained snapshot and collection time](https://img.shields.io/endpoint?url=https%3A%2F%2Fharsim.ca%2FSwiftIOC-Automated-Threat-Intelligence-Collector%2Fbadge.json&label=Snapshot&cacheSeconds=3600)](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/run.json)

> **Start browsing:** The hosted site needs no account, installation, upload, or API key. Reports are a bounded collection, not proof that an address is malicious now or a device is compromised.

Badges can be cached; the linked diagnostics give the actual collection time and source status.

## Find what you need

| I want to… | Start here |
| --- | --- |
| Check an IP, domain, URL, or hash | [IOC lookup](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/#ioc-lookup) to read sources, observation dates, and reported group associations. |
| Review exploited vulnerabilities | [CVE intelligence](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/#vulnerabilities) to read exploitation evidence, severity, remediation, and group associations. |
| Research ransomware-group reporting | [Groups](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/groups.html) for reported IOCs, CVEs, techniques, history, and evidence maps. |
| Use data in another tool | [Feed map](#published-files) and [integration guide](integrations/README.md). |
| Run or change the collector | [Local setup](#run-it-locally) and the [wiki installation guide](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Installation). |

New to the project? Read the wiki's [How it works](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/How-It-Works) for a record-by-record walkthrough, or use the [wiki home](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) to choose an analyst, maintainer, or developer path.

## How the pieces fit

```mermaid
flowchart LR
  A[Configured public feeds] --> B[Python collection and normalization]
  B --> C[Quality checks, scoring, and retention]
  C --> D[Published static files]
  D --> E[Browser dashboard]
  D --> F[Your SIEM or other tools]
  G[Optional permitted ransomware.live PRO data] --> H[Cached group/context sidecars]
  H --> E
```

1. **Collect.** YAML configuration selects feeds and parsers. The collector fetches them, records source failures, normalizes values, filters configured false positives, and merges identical `(type, indicator)` records while retaining provenance.
2. **Decide what to publish.** Quality gates can reject a bad collection without replacing the previous feed. With `--persist-feed`, prior records can carry forward, age, and be rescored. Score and retention settings bound the published set.
3. **Write files.** The collector produces separate observable and CVE collections, compatibility feeds, a one-run change feed, detection drafts, and diagnostics. GitHub Actions normally collects every four hours and deploys the resulting `public/` tree. A schedule is not a freshness guarantee; check [run diagnostics](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/summary.html).
4. **Browse the intelligence.** The static site reads published files. The latest intelligence summary appears automatically; lookup, filters, CVE details, group pages, and graphs are available directly. Browsing requires no account, personal setup, file imports, or upstream API calls.

The same CVE may contain separate CISA KEV and NVD reports. Different CVE IDs remain different records even when they name the same product. Publisher-group counts and scores help order review; they are **not** proof of independent corroboration, attack attribution, or compromise. Shipped aliases from one publisher count once, and aggregate/context lists add no corroboration bonus.

## What the site shows

| Area | Information available |
| --- | --- |
| **Latest intelligence** | Automatic summaries of retained known exploited CVEs and group associations. Expand the ransomware reporting sample for sector, country, group and daily breakdowns, with explicit sample coverage. |
| **Group directory** | Browse groups by partial name, CVE, product, or technique. Filter by available evidence and open matching records directly. |
| **IOC feed and lookup** | Raw or defanged values, source evidence, relevance scores, observation dates, exact archive matches, and group links. |
| **Vulnerabilities** | CISA exploitation evidence, NVD severity, official CVE details, EPSS forecasts, remediation text, and group-linked CVE filters. |
| **Groups and graphs** | Reported IOC/CVE/ATT&CK associations, collection coverage, evidence timelines, and interactive relationship maps. |
| **Downloads** | Published feed formats, filtered evidence exports, and integration reference material. |

All information is available without completing tasks or supplying files. Filters change what you see; they do not alter the published intelligence. A match or group association does not prove local compromise or current exploitation by a named actor.

## Run it locally

You need Git and **Python 3.10+**. Browsing the [hosted site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) needs neither. To collect the complete example source set, obtain an [abuse.ch Auth-Key](https://auth.abuse.ch/) and set `ABUSECH_AUTH_KEY` in your shell before collecting. Without it, authenticated abuse.ch feeds cannot be fetched; other sources may still produce a partial collection. `NVD_API_KEY` is optional. Keep keys out of committed files.

### macOS or Linux

```bash
git clone https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector.git
cd SwiftIOC-Automated-Threat-Intelligence-Collector
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cp sources.example.yml sources.yml
# Set ABUSECH_AUTH_KEY in your shell before this collection.
python -m swiftioc --self-test
python -m swiftioc --sources sources.yml --out-dir public --persist-feed --max-age-days 30 --max-store 10000
python -m swiftioc.snapshot --root public
python -m http.server 8765 --directory public
```

### Windows PowerShell

```powershell
git clone https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector.git
Set-Location SwiftIOC-Automated-Threat-Intelligence-Collector
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
Copy-Item sources.example.yml sources.yml
# Set $env:ABUSECH_AUTH_KEY before this collection.
.\.venv\Scripts\python.exe -m swiftioc --self-test
.\.venv\Scripts\python.exe -m swiftioc --sources sources.yml --out-dir public --persist-feed --max-age-days 30 --max-store 10000
.\.venv\Scripts\python.exe -m swiftioc.snapshot --root public
.\.venv\Scripts\python.exe -m http.server 8765 --directory public
```

Open [http://localhost:8765](http://localhost:8765). The collection step makes network requests and can take time; the self-test does not. The snapshot command creates the local manifest used by the dashboard; local snapshots are not automatically signed. The basic collector does not run every optional enrichment step from the scheduled workflow. Generated `public/collections/` files may be absent from a fresh clone until collection runs. Do not open `index.html` directly as a local file. Read `public/diagnostics/REPORT.md` and `public/diagnostics/run.json` if data is missing. For Docker, fork deployment, and detailed recovery steps, use [Installation](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Installation) and [Operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Operations-and-Troubleshooting).

## Published files

The paths below are relative to `public/` locally or the [published site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/). The compact dashboard preview is **not** the full retained feed.

| Path | Use |
| --- | --- |
| [`collections/observables.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/collections/observables.jsonl) | Non-CVE values for telemetry matching. |
| [`collections/vulnerabilities.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/collections/vulnerabilities.json) | One retained record per CVE, with separate provider reports. |
| [`iocs/latest.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/latest.jsonl) | Full retained compatibility snapshot, including CVEs. CSV/TSV/JSON variants are also written. |
| [`iocs/delta.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/delta.json) | Changes against the last validated snapshot; one collection interval, not a permanent event queue. |
| [`iocs/high_confidence.jsonl`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/iocs/high_confidence.jsonl) | Score-threshold or multi-source subset for review, not automatic blocking. |
| [`group_evidence.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/group_evidence.json) / [`ransomware_context.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/ransomware_context.json) | Derived group associations and aggregate context when permitted PRO enrichment is configured. |
| [`cve_signals.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/cve_signals.json) | Cached daily FIRST EPSS lookup for retained/group CVEs and bounded official CVE/CISA SSVC details for group-linked CVEs. No PRO calls. |
| [`attack_guidance.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/attack_guidance.json) | Bounded MITRE ATT&CK technique-to-detection-strategy and analytic references, refreshed at most weekly. No PRO calls. |
| `detections/`, `misp/`, `iocs/stix2.json`, `feed.xml` | Draft detections and interoperability outputs; validate before deployment. |
| [`diagnostics/run.json`](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/diagnostics/run.json) / `diagnostics/collection-attempt.json` | Published run and latest quality-check attempt; compare timestamps and status. |

Start with a full snapshot, then consume Delta only while its previous-generation checkpoint matches yours. If you miss an interval, reconcile with the full snapshot. `removed_from_feed` means absent from SwiftIOC's retained set, **not** benign. See [SPL and integrations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/SPL-and-Integrations), [Detection packs](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Detection-Packs), and the [complete output map](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary).

The scheduled URLhaus, MalwareBazaar, and ThreatFox collections require a free abuse.ch Auth-Key in the repository secret `ABUSECH_AUTH_KEY` (or the same environment variable for local runs). Obtain it from the [abuse.ch Authentication Portal](https://auth.abuse.ch/). This is separate from `RANSOMWARE_LIVE_API_KEY`. The two CSV exports use authenticated URLs, so the collector redacts those URLs from diagnostics and errors; never paste the key into YAML, logs, or browser code. If this secret is absent, the scheduled collector stops before fetching feeds and preserves the last published snapshot.

## Optional ransomware.live enrichment

The core collector works without a PRO key. If you have permission to use and publish derived ransomware.live data, store the key in the GitHub repository secret `RANSOMWARE_LIVE_API_KEY`. The collector uses cached responses, request pacing, provider cooldowns, and a configurable monthly guard. Visitors browse static data and make **zero PRO API calls**. Provider confirmation and local feed checks have separate timestamps.

Reported group associations are research leads: they do not automatically add an indicator to a blocklist or prove current use. See the [ransomware guide](docs/wiki/Ransomware-Intelligence.md) and [collection and evidence reference](docs/PROJECT-REFERENCE.md) for rate limits, caches, and recovery.

## Reading the evidence

- **Scores prioritize review.** They are not a probability of maliciousness or proof of independent confirmation; multiple feeds can share a publisher.
- **Known exploitation is not local exposure.** Check affected products and versions against current provider guidance.
- **Shared links need context.** A common source, tag, hostname, or file does not establish common ownership or a shared attack.
- **An absent record does not prove safety.** Collection windows, outages, and retention limits affect coverage.
- **Detection rules and SPL are drafts.** Validate them against your own data and policy before use. Source licenses and attribution requirements still apply.

## Development and contributing

The collector lives in [`swiftioc/`](swiftioc/), the site in [`public/`](public/), and Python tests in [`tests/`](tests/). To run the main checks after creating a Python environment:

```bash
python -m pip install -r requirements-dev.txt
python -m swiftioc --self-test
python -m pytest -q
node --test public/assets/*.test.js
```

The JavaScript command needs Node.js and a shell that expands the wildcard. See [Development and testing](docs/wiki/Development-and-Testing.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md).

**More documentation:** [How it works](docs/wiki/How-It-Works.md) · [Data and scoring](docs/wiki/Data-and-Scoring.md) · [Graphs and discovery](docs/wiki/Graph-and-Discovery.md) · [CVE and exposure](docs/wiki/CVE-and-Exposure.md) · [Full wiki](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) · [Collection and evidence reference](docs/PROJECT-REFERENCE.md)

SwiftIOC is released under the [MIT License](LICENSE). Individual data sources retain their own terms.
