"""Argument parsing and the ``main()`` entry point (``python -m swiftioc``)."""
from __future__ import annotations

import argparse
import json
import logging
import math
import os
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from . import http_client
from .archive import write_archive
from .collect import collect_from_yaml, parse_name_int_pairs, top_tags, type_breakdown
from .host_relationships import write_host_relationships
from .observable_evidence import write_observable_evidence
from .collections import write_collections
from .detections import write_detection_pack
from .http_client import UA_POOL, get_fetch_metrics, logger
from .logging_utils import configure_logging
from .models import classify, defang_min, iso, now_utc, parse_dt
from .publication import filter_public_rows
from .quality import publication_failures, source_rule
from .scoring import (
    apply_retention,
    compute_score,
    high_confidence_rows,
    load_previous_feed,
    merge_with_previous,
    source_count,
    review_basis,
)
from .writers import (
    write_badge_json,
    build_stix_bundle,
    write_changelog,
    build_delta,
    write_csv,
    write_dashboard_feed,
    write_delta,
    write_history,
    write_json,
    write_json_document,
    write_jsonl,
    write_misp_feed,
    write_rss_feed,
    write_stix,
    write_taxii_envelope,
    write_tsv,
)


def _load_ua_file(path: Optional[Path]) -> None:
    if not path:
        return
    if not path.exists():
        logger.warning("UA file not found: %s", path)
        return
    try:
        pool = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
        if pool:
            UA_POOL.clear()
            UA_POOL.extend(pool)
            logger.info("Loaded %d User-Agents from %s", len(pool), path)
    except Exception as e:
        logger.warning("Failed loading UA file: %s", e)


# ---------------- small helpers ----------------
def gh_summary_path() -> Optional[Path]:
    p = os.environ.get("GITHUB_STEP_SUMMARY")
    return Path(p) if p else None


def append_gh_summary(lines: List[str]) -> None:
    p = gh_summary_path()
    if not p:
        return
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass


def _self_tests() -> int:
    assert classify("1.2.3.4") == "ipv4"
    assert classify("2001:db8::1") == "ipv6"
    assert classify("https://x.com") == "url"
    assert classify("example.com") == "domain"
    assert classify("CVE-2025-12345") == "cve"
    assert classify("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert classify("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "sha1"
    assert classify("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "sha256"
    df = defang_min("https://a.b")
    assert df.startswith("hxxps://") and "[.]" in df
    print("Self-tests passed.")
    return 0


# ---------------- CLI ----------------
def main() -> int:
    ap = argparse.ArgumentParser(description="SwiftIOC — collect IOCs from YAML-defined sources (CI-friendly)")
    ap.add_argument("--out-dir", type=Path, default=Path("public"))
    ap.add_argument("--sources", type=Path, default=Path("sources.yml"))
    ap.add_argument("--window-hours", type=int, default=48)
    ap.add_argument("--skip-rss", action="store_true")
    ap.add_argument("--max-per-source", type=int, default=None)
    ap.add_argument("--max-workers", type=int, default=8, help="Concurrent source fetches (1 disables threading)")
    ap.add_argument("--no-fp-filter", dest="fp_filter", action="store_false", help="Disable bogon / false-positive filtering")
    ap.set_defaults(fp_filter=True)
    ap.add_argument("--persist-feed", action="store_true",
                    help="Living feed: merge the previously published latest.jsonl, decay scores by age, expire stale entries")
    ap.add_argument("--min-score", type=int, default=20,
                    help="Expire indicators whose decayed score falls below this (default 20)")
    ap.add_argument("--max-age-days", type=int, default=None,
                    help="Retention: drop indicators whose last_seen is older than N days")
    ap.add_argument("--max-store", type=int, default=None,
                    help="Retention: keep at most N; recently checked KEV CVEs first, then score/recency")
    ap.add_argument("--diversity-share", type=float, default=0.2,
                    help="Share of a capped feed reserved for strong, type/publisher-diverse candidates (default 0.2)")
    ap.add_argument("--dashboard-rows", type=int, default=1000,
                    help="Rows in the compact dashboard.jsonl the web dashboard downloads (default 1000)")
    ap.add_argument("--site-url", type=str,
                    default="https://github.com/PKHarsimran/SwiftIOC-Automated-Threat-Intelligence-Collector",
                    help="Public site URL used as the <link> in the RSS feed (override for forks/custom domains)")
    ap.add_argument("--rss-limit", type=int, default=50, help="Number of items in feed.xml (default 50)")
    ap.add_argument("--no-misp-feed", dest="misp_feed", action="store_false", help="Disable writing the MISP feed directory")
    ap.set_defaults(misp_feed=True)
    ap.add_argument("--high-confidence-score", type=int, default=80,
                    help="Score at/above which an indicator enters the curated high_confidence feed (default 80)")
    ap.add_argument("--urlhaus-status", choices=["any", "online", "offline"], default="any")
    ap.add_argument("--source-window", action="append", default=[], help="Override lookback per source: name=HOURS")
    ap.add_argument("--fail-on-empty", nargs="+", default=None, help="Fail if any listed sources return zero")
    ap.add_argument("--fail-if-incomplete", action="append", default=[],
                    help="Keep the previous published snapshot unless SOURCE completed without failure or truncation")
    ap.add_argument("--fail-if-stale", action="append", type=source_rule, default=[],
                    help="Keep the published snapshot if source newest first_seen is older than HOURS (1-876000): name=HOURS")
    ap.add_argument("--fail-if-volume-drop", action="append", type=lambda value: source_rule(value, 100), default=[],
                    help="Keep the published snapshot if a source count drops by PERCENT (1-100): name=PERCENT")
    ap.add_argument("--warn-if-volume-drop", action="append", default=[],
                    help="Warn if a source's count drops by PERCENT versus the previous run: name=PERCENT")
    ap.add_argument("--grace-on-404", action="append", default=[], help="Treat 404 on these sources as empty but non-fatal: name")

    # logging / diag
    ap.add_argument("-v", "--verbose", action="count", default=0)
    ap.add_argument("--log-file", type=Path, default=None)
    ap.add_argument("--log-format", choices=["text", "json"], default="text")
    ap.add_argument("--log-file-level", choices=["ERROR", "WARNING", "INFO", "DEBUG"], default="DEBUG")
    ap.add_argument("--save-raw-dir", type=Path, default=None)
    # Default to None so unset paths can follow --out-dir instead of always
    # landing in ./public (which silently wrote into the repo when running
    # with a custom --out-dir).
    ap.add_argument("--diag-json", type=Path, default=None, help="Diagnostics JSON path (default: <out-dir>/diagnostics/run.json)")
    ap.add_argument("--report", type=Path, default=None, help="Markdown run report path (default: <out-dir>/diagnostics/REPORT.md)")
    ap.add_argument("--ua-file", type=Path, default=None, help="Optional file with one UA per line")

    # CI helpers
    ap.add_argument("--ci-safe", action="store_true", help="CI convenience: JSON logs, ensure diagnostics dirs, tolerate missing RSS dep")

    ap.add_argument("--self-test", action="store_true")

    args = ap.parse_args()

    if not 0 <= args.diversity_share <= 0.5:
        ap.error("--diversity-share must be between 0 and 0.5")

    if args.self_test:
        return _self_tests()

    # CI-aware tweaks
    on_ci = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    if args.ci_safe:
        args.log_format = "json"
        # Raw upstream bodies can contain credentials. CI conveniences must
        # not enable capture implicitly into a directory that gets published.
        # Operators can opt in with an explicit private --save-raw-dir.
        # RSS still runs; fetch_rss tolerates a missing feedparser dependency.
    if on_ci and args.verbose == 0:
        # default to INFO on CI to get more signal in logs
        args.verbose = 1

    # logging
    console_level = logging.WARNING
    if args.verbose == 1:
        console_level = logging.INFO
    elif args.verbose >= 2:
        console_level = logging.DEBUG
    file_level = getattr(logging, args.log_file_level, logging.DEBUG) if isinstance(args.log_file_level, str) else logging.DEBUG
    configure_logging(console_level, log_file=args.log_file, file_level=file_level, fmt=args.log_format)

    # Set on the http_client module itself (not a local rebind): http_get()/
    # save_raw() read these as http_client's own globals, so assigning a
    # same-named local in cli.py would silently decouple from what they see.
    http_client._SAVE_RAW_DIR = args.save_raw_dir
    http_client.HTTP_DEBUG = (console_level == logging.DEBUG or file_level == logging.DEBUG)

    # UA file
    _load_ua_file(args.ua_file)

    # Derive unset diagnostics paths from --out-dir, then ensure the dirs
    # exist (nice for GH Artifacts).
    if args.diag_json is None:
        args.diag_json = args.out_dir / "diagnostics" / "run.json"
    if args.report is None:
        args.report = args.out_dir / "diagnostics" / "REPORT.md"
    args.diag_json.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    if args.save_raw_dir:
        args.save_raw_dir.mkdir(parents=True, exist_ok=True)

    # YAML (auto fallback to example)
    if not args.sources.exists():
        ex = Path("sources.example.yml")
        if ex.exists():
            logger.warning("Sources file %s not found; using %s", args.sources, ex)
            args.sources = ex
        else:
            logger.error("Sources file not found: %s", args.sources)
            return 1
    with args.sources.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}

    out_dir: Path = args.out_dir
    previous_feed_path = out_dir / "iocs" / "latest.jsonl"
    previous_rows = load_previous_feed(previous_feed_path) if previous_feed_path.exists() else []
    baseline_available = False
    previous_counts: Dict[str, int] = {}
    previous_generated_at: Optional[str] = None
    previous_total: Optional[int] = None
    # Read the same diagnostics location that successful runs publish to,
    # including --diag-json overrides; otherwise volume checks lose baseline.
    previous_diag = args.diag_json
    if previous_diag.exists():
        try:
            raw_previous = json.loads(previous_diag.read_text(encoding="utf-8"))
            if isinstance(raw_previous, dict) and isinstance(raw_previous.get("counts"), dict):
                previous_counts = {str(k): int(v) for k, v in raw_previous["counts"].items()}
            if isinstance(raw_previous, dict) and isinstance(raw_previous.get("ts"), str):
                previous_generated_at = raw_previous["ts"]
            if isinstance(raw_previous, dict) and isinstance(raw_previous.get("total"), int):
                previous_total = raw_previous["total"]
        except (OSError, ValueError, TypeError):
            logger.warning("Could not read previous source counts from %s", previous_diag)
    if previous_feed_path.exists() and previous_total is not None and previous_total == len(previous_rows):
        baseline_available = True
    elif previous_feed_path.exists():
        logger.warning(
            "Ignoring unvalidated SOC Delta baseline: diagnostics expected %s rows, loaded %d",
            previous_total if previous_total is not None else "unknown",
            len(previous_rows),
        )

    source_windows = parse_name_int_pairs(args.source_window, "--source-window")
    # A rejected run does not advance run.json. Widen the next NVD request to
    # the last accepted snapshot plus overlap, so outages longer than the
    # normal 48-hour window do not silently lose modified CVEs.
    if "nist_nvd_recent" in args.fail_if_incomplete and "nist_nvd_recent" not in source_windows:
        last_complete = parse_dt(previous_generated_at)
        if last_complete and last_complete <= now_utc():
            catchup_hours = math.ceil((now_utc() - last_complete).total_seconds() / 3600) + 6
            if catchup_hours > 119 * 24:
                logger.error("NVD catch-up exceeds the 119-day bounded query; manually backfill before publishing")
                return 1
            source_windows["nist_nvd_recent"] = max(args.window_hours, catchup_hours)

    # collect
    rows, counts, stats = collect_from_yaml(
        cfg,
        window_hours=args.window_hours,
        skip_rss=args.skip_rss,
        max_per_source=args.max_per_source,
        urlhaus_status=args.urlhaus_status,
        source_window=source_windows,
        grace_on_404=set(args.grace_on_404 or []),
        ci_safe_rss=args.ci_safe,
        max_workers=args.max_workers,
        fp_filter=args.fp_filter,
    )
    # A failed collection must not replace live exports or the baseline used
    # for the next Delta. Keep rejected-attempt diagnostics separate from run.json.
    failures = publication_failures(
        counts, stats.get("source_newest_first_seen", {}), previous_counts,
        required=args.fail_on_empty or [], stale=dict(args.fail_if_stale),
        volume_drop=dict(args.fail_if_volume_drop), now=now_utc(),
        source_coverage=stats.get("source_coverage", {}), complete=args.fail_if_incomplete,
    )
    attempt = {
        "phase": "quality_checks",
        "ts": iso(now_utc()), "status": "rejected" if failures else "accepted",
        "counts": counts, "source_newest_first_seen": stats.get("source_newest_first_seen", {}),
        "quality_failures": failures, "source_failures": stats.get("failures", []),
        "source_coverage": stats.get("source_coverage", {}),
        "volume_baseline_missing": [name for name, _ in args.fail_if_volume_drop if previous_counts.get(name, 0) <= 0],
    }
    write_json_document(out_dir / "diagnostics" / "collection-attempt.json", attempt)
    if failures:
        for failure in failures:
            logger.error("Publication rejected: %s (%s)", failure["source"], failure["reason"])
        append_gh_summary(["### SwiftIOC collection rejected", "", "Previous published snapshot retained.",
                           *[f"- {f['source']}: {f['reason']}" for f in failures]])
        return 1

    # Snapshot the post-dedup, pre-persist/expiry/retention count: rows is
    # about to be grown (carried-forward indicators) and shrunk (expiry,
    # retention) below, and duplicates_removed must reflect cross-source
    # dedup alone, not get conflated with those later mutations.
    deduped_count = len(rows)

    # Apply the same publication boundary to fresh and retained records. The
    # previous snapshot also feeds Delta removals and their previous payloads.
    rows, sensitive_rows_omitted = filter_public_rows(rows)
    previous_rows, sensitive_previous_omitted = filter_public_rows(previous_rows)
    if sensitive_rows_omitted or sensitive_previous_omitted:
        logger.warning(
            "Omitted credential-shaped records from publication: %d current, %d previous",
            sensitive_rows_omitted, sensitive_previous_omitted,
        )

    # Living feed: merge the previously published feed so indicators persist
    # across runs. Re-observed entries refresh (score resets to full); entries
    # no longer being reported decay by age until they expire below --min-score.
    fresh_sources = {r.key(): tuple(filter(None, r.source.split(","))) for r in rows if r.type != "cve"}
    carried_forward = 0
    if args.persist_feed:
        rows, carried_forward = merge_with_previous(rows, previous_rows)
        logger.info("Persisted feed: carried forward %d indicators from previous run", carried_forward)

    score_now = now_utc()
    for r in rows:
        r.score = compute_score(r, score_now)
    before_expiry = len(rows)
    rows = [r for r in rows if r.score >= args.min_score]
    expired = before_expiry - len(rows)
    if expired:
        logger.info("Expired %d indicators below score threshold %d", expired, args.min_score)

    # Retention — keep the stored feed to the most recent + highest-signal
    # indicators ("top IOCs", KEVIntel-style). Applied here, before writing,
    # so the persisted latest.jsonl stays bounded run over run instead of
    # growing without limit.
    eligible_rows = ([row for row in rows if (parse_dt(row.last_seen) or score_now) >= score_now - timedelta(days=args.max_age_days)]
                     if args.max_age_days is not None else rows)
    rows, aged_out, pruned_over_cap = apply_retention(
        rows, max_age_days=args.max_age_days, max_store=args.max_store,
        diversity_share=args.diversity_share, now=score_now
    )
    if aged_out:
        logger.info("Aged out %d indicators last seen over %d days ago", aged_out, args.max_age_days)
    if pruned_over_cap:
        logger.info("Retained top %d indicators (pruned %d over --max-store)", args.max_store, pruned_over_cap)

    run_ts = iso(now_utc())
    retained_keys = {row.key() for row in rows}
    archive_manifest = write_archive(
        out_dir / "iocs", (row for row in eligible_rows if row.key() not in retained_keys),
        generated_at=run_ts,
    )

    # Keep exact-host relationships across both retained and eligible archive records.
    write_host_relationships(out_dir, eligible_rows, retained_keys, run_ts)

    # outputs
    write_csv(out_dir / "iocs" / "latest.csv", rows)
    write_tsv(out_dir / "iocs" / "latest.tsv", rows)
    write_json(out_dir / "iocs" / "latest.json", rows)
    write_jsonl(out_dir / "iocs" / "latest.jsonl", rows)
    stix_bundle = build_stix_bundle(rows)
    write_stix(out_dir / "iocs" / "stix2.json", rows, bundle=stix_bundle)
    taxii_objects = write_taxii_envelope(
        out_dir / "iocs" / "taxii2-envelope.json", rows, bundle=stix_bundle
    )
    logger.info("Static TAXII 2.1 envelope: %d objects", taxii_objects)

    # Curated review feed: only high-score or multi-reporting-group records.
    # indicators, sorted strongest-first so the top of the file is the most
    # dangerous. Compact, so it is committed to git for direct raw-URL use.
    high_conf = sorted(
        high_confidence_rows(rows, min_score=args.high_confidence_score),
        key=lambda r: (-r.score, -source_count(r), r.type, r.indicator),
    )
    write_csv(out_dir / "iocs" / "high_confidence.csv", high_conf)
    write_jsonl(out_dir / "iocs" / "high_confidence.jsonl", high_conf)
    logger.info(
        "Review feed: %d of %d indicators (score>=%d or 2+ reporting groups; NVD-only CVEs excluded)",
        len(high_conf), len(rows), args.high_confidence_score,
    )

    write_observable_evidence(out_dir, rows, previous_rows, fresh_sources, run_ts,
                              previous_generated_at if baseline_available else None,
                              eligible_keys={row.key() for row in eligible_rows if row.type != "cve"},
                              source_coverage=stats.get("source_coverage", {}))
    retained_keys = {row.key() for row in rows}
    write_json_document(out_dir / "collections/source-observations.json", {
        "generated_at": run_ts, "items": [r for r in stats.get("observations", [])
                                         if (r["type"], r["indicator"]) in retained_keys],
    })
    collection_counts = write_collections(out_dir / "collections", rows, generated_at=run_ts)
    detection_manifest = write_detection_pack(
        out_dir / "detections", high_conf, generated_at=run_ts
    )
    logger.info(
        "Detection pack: %d Sigma rules, %d Suricata rules, %d RPZ domains",
        detection_manifest["artifacts"]["sigma_rules"],
        detection_manifest["artifacts"]["suricata_rules"],
        detection_manifest["artifacts"]["rpz_domains"],
    )

    dashboard_written = write_dashboard_feed(
        out_dir / "iocs" / "dashboard.jsonl", rows, limit=args.dashboard_rows
    )
    logger.info("Dashboard feed: top %d rows written", dashboard_written)

    delta = build_delta(
        previous_rows,
        rows,
        generated_at=run_ts,
        previous_generated_at=previous_generated_at,
        baseline_available=baseline_available,
    )
    write_delta(out_dir / "iocs" / "delta.json", out_dir / "iocs" / "delta.jsonl", delta)
    logger.info(
        "SOC Delta: %d added, %d updated, %d removed",
        delta["counts"]["added"], delta["counts"]["updated"], delta["counts"]["removed"],
    )

    if args.misp_feed:
        misp_count = write_misp_feed(out_dir / "misp", high_conf, run_ts=run_ts)
        logger.info("MISP feed: %d attributes in %s/misp", misp_count, out_dir)

    rss_written = write_rss_feed(
        out_dir / "feed.xml", high_conf, site_url=args.site_url, limit=args.rss_limit
    )
    logger.info("RSS feed: %d items written", rss_written)

    write_badge_json(out_dir / "badge.json", total=len(rows), generated=run_ts)

    write_history(
        out_dir / "diagnostics" / "history.json",
        {
            "ts": run_ts,
            "total": len(rows),
            "high_confidence": len(high_conf),
            "score_avg": round(sum(r.score for r in rows) / len(rows), 1) if rows else None,
        },
    )

    write_changelog(out_dir / "changelog" / "CHANGELOG.md", counts, total=len(rows))

    # diagnostics / summary
    type_totals = type_breakdown(rows)
    first_seen_dates: List[datetime] = []
    for r in rows:
        dt = parse_dt(r.first_seen)
        if dt:
            first_seen_dates.append(dt)
    earliest = iso(min(first_seen_dates)) if first_seen_dates else None
    latest = iso(max(first_seen_dates)) if first_seen_dates else None
    raw_total = stats.get("raw_total", deduped_count)
    duplicates_removed = max(raw_total - deduped_count, 0)
    empty_sources = sorted([name for name, count in counts.items() if count == 0])
    volume_drops = []
    for name, threshold in parse_name_int_pairs(args.warn_if_volume_drop, "--warn-if-volume-drop").items():
        previous = previous_counts.get(name)
        current = counts.get(name)
        if previous is None or previous <= 0 or current is None:
            continue
        drop_pct = round((previous - current) * 100 / previous, 1)
        if drop_pct >= threshold:
            volume_drops.append({"source": name, "previous": previous, "current": current, "drop_percent": drop_pct})
            logger.warning("%s volume dropped %.1f%% (%d -> %d)", name, drop_pct, previous, current)
    scores = [r.score for r in rows]
    # Full-feed aggregates the dashboard renders without downloading the whole
    # feed: score bands, corroboration count, and top tags.
    score_bands = {
        "critical": sum(1 for s in scores if s >= 80),
        "high": sum(1 for s in scores if 60 <= s < 80),
        "medium": sum(1 for s in scores if 40 <= s < 60),
        "low": sum(1 for s in scores if s < 40),
    }
    corroborated_total = sum(1 for r in rows if source_count(r) >= 2)
    # Per-source contribution to the STORED feed (post-dedup/expiry/retention),
    # so the dashboard's "Sources" table reflects what actually shipped rather
    # than raw pre-dedup fetch counts (which could show a single source at
    # 15,000 inside a 10,000-row feed). A merged multi-source row counts once
    # per contributing source.
    stored_counts: Dict[str, int] = {}
    for r in rows:
        for s in (p.strip() for p in r.source.split(",")):
            if s:
                stored_counts[s] = stored_counts.get(s, 0) + 1
    stored_counts = dict(sorted(stored_counts.items(), key=lambda kv: kv[1], reverse=True))
    eligible_key_set = {row.key() for row in eligible_rows}
    diag = {
        "window_hours": args.window_hours,
        "total": len(rows),
        "total_before_dedup": raw_total,
        "collections": collection_counts,
        "duplicates_removed": duplicates_removed,
        "false_positives_removed": stats.get("false_positives_removed", 0),
        "sensitive_rows_omitted": sensitive_rows_omitted,
        "sensitive_previous_rows_omitted": sensitive_previous_omitted,
        "persist_feed": bool(args.persist_feed),
        "carried_forward": carried_forward,
        "expired_low_score": expired,
        "aged_out": aged_out,
        "pruned_over_cap": pruned_over_cap,
        "archive_count": archive_manifest["count"],
        "archive_types": archive_manifest["types"],
        "diversity_share": args.diversity_share,
        "stored": len(rows),
        "max_age_days": args.max_age_days,
        "max_store": args.max_store,
        "score_min": min(scores) if scores else None,
        "score_avg": round(sum(scores) / len(scores), 1) if scores else None,
        "score_max": max(scores) if scores else None,
        "score_bands": score_bands,
        "review_basis_counts": dict(Counter(review_basis(row) for row in rows)),
        "score_meaning": "Collector relevance, not severity, exploitation probability, or local exposure",
        "corroborated_total": corroborated_total,
        "high_confidence_total": len(high_conf),
        "high_confidence_score": args.high_confidence_score,
        "detection_pack": detection_manifest["artifacts"],
        "delta_counts": delta["counts"],
        "delta_left_still_eligible": (sum(1 for prior in previous_rows if prior.key() not in retained_keys
                                          and prior.key() in eligible_key_set)
                                       if baseline_available else None),
        "delta_baseline_available": delta["baseline_available"],
        "counts": counts,
        "source_newest_first_seen": stats.get("source_newest_first_seen", {}),
        "stored_counts": stored_counts,
        "type_counts": {k: v for k, v in type_totals},
        "tag_counts": {k: v for k, v in top_tags(rows, 25)},
        "fetch_metrics": get_fetch_metrics(),
        "earliest_first_seen": earliest,
        "newest_first_seen": latest,
        "empty_sources": empty_sources,
        "volume_drops": volume_drops,
        "failures": stats.get("failures", []),
        "source_coverage": stats.get("source_coverage", {}),
        "version": 5,
        "ts": run_ts,
    }
    if args.diag_json:
        write_json_document(args.diag_json, diag)

    if args.report:
        report_lines: List[str] = [
            "# SwiftIOC Run Report",
            "",
            "## Overview",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| Generated | {run_ts} |",
            f"| Window (hours) | {args.window_hours} |",
            f"| Total indicators | {len(rows)} |",
            f"| Duplicates removed | {duplicates_removed} |",
        ]
        if args.persist_feed:
            report_lines.append(f"| Carried forward | {carried_forward} |")
            report_lines.append(f"| Expired (score < {args.min_score}) | {expired} |")
        if args.max_age_days is not None:
            report_lines.append(f"| Aged out (> {args.max_age_days}d) | {aged_out} |")
        if args.max_store is not None:
            report_lines.append(f"| Pruned over cap ({args.max_store}) | {pruned_over_cap} |")
            report_lines.append(f"| Stored | {len(rows)} |")
        if scores:
            report_lines.append(f"| Score (min / avg / max) | {min(scores)} / {round(sum(scores) / len(scores), 1)} / {max(scores)} |")
        report_lines.append(f"| High-confidence indicators | {len(high_conf)} |")
        if earliest:
            report_lines.append(f"| Earliest first_seen | {earliest} |")
        if latest:
            report_lines.append(f"| Newest first_seen | {latest} |")
        report_lines.append("")
        report_lines.extend(["## Per-source coverage", "", "Collected means records returned in the configured window, not a guarantee of complete upstream coverage.", ""])
        report_lines.append("| Source | Indicators | State |")
        report_lines.append("| --- | ---: | --- |")
        if counts:
            for name, count in sorted(counts.items()):
                state = stats.get("source_coverage", {}).get(name, {}).get("state", "not reported")
                report_lines.append(f"| {name} | {count} | {state} |")
        else:
            report_lines.append("| _None_ | 0 | not reported |")
        report_lines.append("")
        if type_totals:
            report_lines.extend(["## Indicator types", "", "| Type | Indicators |", "| --- | ---: |"])
            for t, count in type_totals:
                report_lines.append(f"| {t} | {count} |")
            report_lines.append("")
        issues: List[str] = []
        for failure in stats.get("failures", []):
            src = failure.get("source", "unknown")
            err = failure.get("error", "")
            issues.append(f"- ⚠️ **{src}**: {err}")
        for src in empty_sources:
            issues.append(f"- ⚠️ **{src}** returned zero indicators")
        for drop in volume_drops:
            issues.append(f"- ⚠️ **{drop['source']}** volume dropped {drop['drop_percent']}% ({drop['previous']} → {drop['current']})")
        if issues:
            report_lines.extend(["## Issues", "", *issues, ""])
        args.report.write_text("\n".join(report_lines), encoding="utf-8")

    # Append a brief GH step summary (if available)
    summary_lines: List[str] = [
        "### SwiftIOC",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Total indicators | {len(rows)} |",
        f"| Duplicates removed | {duplicates_removed} |",
    ]
    if earliest:
        summary_lines.append(f"| Earliest first_seen | {earliest} |")
    if latest:
        summary_lines.append(f"| Newest first_seen | {latest} |")
    summary_lines.extend([
        "",
        "#### Per-source counts",
        "",
        "| Source | Indicators |",
        "| --- | ---: |",
    ])
    if counts:
        for name, count in sorted(counts.items()):
            summary_lines.append(f"| {name} | {count} |")
    else:
        summary_lines.append("| _None_ | 0 |")
    if type_totals:
        summary_lines.extend([
            "",
            "#### Indicator types",
            "",
            "| Type | Indicators |",
            "| --- | ---: |",
        ])
        for t, count in type_totals:
            summary_lines.append(f"| {t} | {count} |")
    issues_summary: List[str] = []
    for failure in stats.get("failures", []):
        src = failure.get("source", "unknown")
        err = failure.get("error", "")
        issues_summary.append(f"- ⚠️ **{src}**: {err}")
    for src in empty_sources:
        issues_summary.append(f"- ⚠️ **{src}** returned zero indicators")
    for drop in volume_drops:
        issues_summary.append(f"- ⚠️ **{drop['source']}** volume dropped {drop['drop_percent']}% ({drop['previous']} → {drop['current']})")
    if issues_summary:
        summary_lines.extend(["", "#### Issues", "", *issues_summary])
    summary_lines.append("")
    append_gh_summary(summary_lines)

    if args.skip_rss:
        logger.info("RSS skipped — install 'feedparser' to enable RSS")
    logger.info("Wrote %d indicators to %s/iocs", len(rows), out_dir)
    logger.info("Per-source counts: %s", dict(counts))
    return 0
