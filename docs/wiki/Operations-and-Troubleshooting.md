> **Local reference only.** This page describes the earlier full dashboard or optional integrations. The [public site](https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/) now publishes only CISA KEV statistics. Historical deployment, credential and feed instructions are retired. Check [current permissions and operations](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/PUBLICATION.md) before enabling any source.

# Operate a dependable snapshot

The repository collection workflow is scheduled every four hours and supports manual runs. It collects, verifies detection outputs, builds summaries, commits selected outputs and deploys the built public tree. Scheduled jobs can be delayed. Site uptime and data freshness are different signals.

## Deploy your own fork

1. Review `sources.yml`, credentials and provider terms.
2. Enable Actions and set Pages to deploy through Actions.
3. Set the appropriate `--site-url` for generated links; review workflow settings such as `ENABLE_PAGES`.
4. Store provider credentials in secrets/environment variables, not YAML or public artifacts.
5. Run collection manually and inspect diagnostics before relying on the schedule.
6. Confirm the generated CVE/observable collections and detection files are present on the deployed site.

Optional ransomware.live PRO enrichment requires permission to use and publish derived data plus the `RANSOMWARE_LIVE_API_KEY` secret. Do not add the key to YAML or the public tree. The group and aggregate-context collectors use independent 24-hour caches; intervening scheduled runs can reuse each sidecar with zero provider calls. A full refresh does consume calls, so reserve `--force-refresh` for a deliberate recovery. The group collector caps the provider listing at 500 groups and retains the last good sidecar if an API request fails. See [Ransomware intelligence](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Ransomware-Intelligence) for the exact data boundary.

For another scheduler, preserve the output directory between runs and prevent simultaneous writers. Collection and history workflows share a concurrency group because both update main. History builds a compact summary from Git; signing is a separate workflow. See the [workflow directory](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/tree/main/.github/workflows) for current triggers and permissions.

## Quality gates before publication

| Gate | Rejects when… | Caveat |
| --- | --- | --- |
| `--fail-on-empty SOURCE` | A required source returns zero. | Does not establish complete upstream coverage. |
| `--fail-if-stale SOURCE=HOURS` | Newest valid, non-future source `first_seen` is too old. | Measures recent entries, not HTTP availability/poll time; 1–876000 hours. |
| `--fail-if-volume-drop SOURCE=PERCENT` | Count falls by at least the threshold versus the last published positive baseline. | 1–100%; comparable settings required; missing positive baseline is disclosed and skipped. |
| `--warn-if-volume-drop SOURCE=PERCENT` | Configured volume change warrants a warning. | A warning does not prevent publication. |

```bash
python -m swiftioc --sources sources.yml --out-dir public \
  --persist-feed --max-age-days 30 --max-store 10000 \
  --fail-on-empty urlhaus_recent_urls \
  --fail-if-volume-drop urlhaus_recent_urls=50
```

An unknown source in required checks fails. Choose thresholds from observed source behavior; adding arbitrary strict checks can reject valid collections. Freshness timestamps are collected per source before cross-source deduplication, so another provider cannot make a stale source appear fresh.

## Two diagnostic records, two meanings

- `diagnostics/run.json` describes the published run and acts as the next baseline.
- `diagnostics/collection-attempt.json` records quality-check acceptance/rejection, attempted counts, source failures and reasons. “Accepted” means the quality phase passed, not that all later writes or deployment finished.

`source_coverage` in the attempt and successful-run JSON distinguishes `failed`, `empty`, `truncated` (local per-source cap), and `collected`. The dashboard health banner counts the first three as issues, and the diagnostics page lists each state. `collected` means records returned within the configured window; it does **not** certify complete upstream pagination or a comprehensive provider catalog. A gracefully tolerated failure is still shown as failed coverage.

On quality rejection, the command exits with code 1 without replacing feed exports or their baseline. The attempt report remains available locally/in failed-run artifacts. Individual output files are atomic; the full directory is not transactional. For publication write failures, inspect both process status and output generation consistency.

## Troubleshooting decision table

The scheduled collector signs canonical feeds, freezes immutable generations under `snapshots/`, signs the generation manifest, and switches `snapshot.json` before upload/deployment. The downstream signing workflow verifies the exact uploaded artifact rather than signing a potentially newer checkout. Browser data loads are pinned and hash-checked. Displayed component dates come from the checked manifest, and invalid/future dates are marked degraded. The initial manifest request is bounded to 15 seconds; aborting one data request does not cancel other consumers of the publication. Run `python -m swiftioc.snapshot --root public --verify` to check a built publication; consumers can verify `manifest.json.sigstore.json` with the Collect workflow's OIDC identity. A failed build does not deploy its partial files. The three-generation Actions cache supports older open tabs; when their generation is unavailable, reload rather than mixing files.

An incomplete NVD request rejects publication without advancing the accepted timestamp. The next scheduled request catches up from that timestamp with overlap, bounded to 119 days. `NVD_API_KEY` is optional; anonymous pagination waits six seconds between pages. The cold archive contains eligible, post-filter observations excluded by retention, and the UI distinguishes an archive match from retained-feed membership.

| Symptom | First checks | Recovery |
| --- | --- | --- |
| Dashboard unavailable locally | HTTP server URL and directory; browser errors. | Serve `public/` over HTTP and generate data. |
| CVEs missing after clone | Generated collections may be ignored by Git. | Run collector; inspect source failures. |
| Source returns zero | HTTP status, authentication, parser format, time window. | Fix cause; rerun with an appropriate window. |
| abuse.ch exports fail or the collector reports `ABUSECH_AUTH_KEY` missing | Check that a free abuse.ch Auth-Key is stored under that exact repository-secret name; `RANSOMWARE_LIVE_API_KEY` is unrelated. | Add the secret, then rerun Collect. Keep the non-empty publication gates enabled so a missing feed cannot replace the last good snapshot. |
| Lower retained count | Filter omissions, score expiry, age and storage caps. | Separate ingestion count from retained count before adjusting limits. |
| Quality check rejects | Attempt report and previous published counts. | Investigate source/config change; preserve baseline. |
| Delta empty on first run | `baseline_available`. | Expected: establish a baseline without an alert flood. |
| Detection verification fails | Missing files, sizes/hashes, registry state. | Recover a coherent pack and rerun verification. |
| Signature mismatch | Feed and bundle may be from different generations. | Fetch a coherent pair and verify; do not bypass. |
| Pages artifact missing or duplicated | Artifact upload/metadata propagation and the run attempt. | Deployments use an attempt-specific artifact name and wait for the exact uploaded ID. Rerun the failed deployment job to reuse collected data without repeating provider calls. |
| Group evidence appears older than the core feed | Sidecar `generated_at`, 24-hour provider cache, key permissions, and collection warnings. | Distinguish intentional cache reuse from API failure; core-feed freshness does not date provider associations. |

## Inspect raw responses privately

Use an explicit private directory only when needed:

```bash
python -m swiftioc --sources sources.yml --out-dir public --save-raw-dir _private/diagnostics/raw
```

Raw responses are not sanitized. `--ci-safe` does not implicitly enable capture. CI and collection keep captures outside the public tree and exclude legacy raw paths from uploaded public artifacts. Public diagnostics can still contain operational source context; review what your custom adapters log.

**Implementation:** [quality checks](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/swiftioc/quality.py), [CLI](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/swiftioc/cli.py), [collection workflow](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/blob/main/.github/workflows/collect.yml).

---
[Wiki home](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki) · [Interview guide](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Interview-Guide) · [Documentation map](https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector/wiki/Reference-and-Glossary)

*For current feed counts and timestamps, check the published diagnostics.*
