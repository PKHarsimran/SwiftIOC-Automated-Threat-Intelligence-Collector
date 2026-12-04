"""Relevance scoring, corroboration, retention, and living-feed merge."""
from __future__ import annotations

import json
from collections import deque
from copy import deepcopy
from dataclasses import fields as dataclass_fields, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .fp import is_false_positive
from .models import Indicator, classify, merge_conf, normalize_value, now_utc, parse_dt
from .provenance import source_provenance


# ---------------- scoring: corroboration + age decay ----------------
# Base score by source-assigned confidence.
SCORE_BASE = {"low": 40, "medium": 60, "high": 80}
# Each distinct reporting group beyond the first adds a modest bonus. Feodo
# and ThreatFox share a publisher; an aggregate list is not another observer.
CORROBORATION_BONUS = 8
CORROBORATION_CAP = 16
# Exponential decay half-life per indicator type, in hours. Network
# infrastructure churns fast (a C2 IP from a month ago is likely someone
# else's VPS today); file hashes stay malicious essentially forever, so they
# decay slowly and CVEs slower still.
DECAY_HALF_LIFE_HOURS: Dict[str, float] = {
    "url": 24 * 7.0,
    "ipv4": 24 * 7.0,
    "ipv6": 24 * 7.0,
    "domain": 24 * 14.0,
    "ipv4_cidr": 24 * 30.0,
    "ipv6_cidr": 24 * 30.0,
    "ja3": 24 * 30.0,
    "ja3s": 24 * 30.0,
    "email": 24 * 30.0,
    "btc_address": 24 * 90.0,
    "md5": 24 * 180.0,
    "sha1": 24 * 180.0,
    "sha256": 24 * 180.0,
    "sha512": 24 * 180.0,
    "cve": 24 * 365.0,
}
DEFAULT_HALF_LIFE_HOURS = 24 * 14.0


def explain_score(indicator: Indicator, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return the score and the factors used to calculate it."""
    now = now or now_utc()
    base = SCORE_BASE.get(indicator.confidence, 50)
    provenance = source_provenance(indicator.source)
    n_sources = len(provenance["reporting_groups"])
    bonus = min(max(n_sources - 1, 0) * CORROBORATION_BONUS, CORROBORATION_CAP)
    last = parse_dt(indicator.last_seen) or now
    age_hours = max((now - last).total_seconds() / 3600.0, 0.0)
    half_life = DECAY_HALF_LIFE_HOURS.get(indicator.type, DEFAULT_HALF_LIFE_HOURS)
    decay = 0.5 ** (age_hours / half_life)
    score = max(0, min(100, round((base + bonus) * decay)))
    return {
        "score": score,
        "confidence_base": base,
        "source_count": n_sources,
        **provenance,
        "corroboration_bonus": bonus,
        "age_hours": round(age_hours, 1),
        "half_life_hours": half_life,
        "decay_factor": round(decay, 4),
    }


def compute_score(indicator: Indicator, now: Optional[datetime] = None) -> int:
    """Score an indicator 0-100: confidence base + corroboration, decayed by age.

    Decay is exponential on hours since ``last_seen`` with a per-type
    half-life, so a freshly observed indicator keeps its full score and a
    stale one fades until it drops below the expiry threshold.
    """
    return int(explain_score(indicator, now)["score"])


def source_count(indicator: Indicator) -> int:
    """Number of distinct reporting groups; not verified independent observations."""
    return len(source_provenance(indicator.source)["reporting_groups"])


def review_basis(indicator: Indicator) -> str:
    """Evidence category, deliberately separate from numeric confidence/severity."""
    if indicator.type == "cve":
        return "known_exploited" if indicator.vulnerability.get("cisa_kev") else "vulnerability_metadata"
    count = source_count(indicator)
    return "multiple_reports" if count >= 2 else "single_report" if count == 1 else "context"


def high_confidence_rows(rows: List[Indicator], *, min_score: int = 80) -> List[Indicator]:
    """Curated subset for human review, not automatic blocking.

    An indicator qualifies if it has a reporting source and scores at or above
    ``min_score``, or has two distinct reporting groups. NVD-only CVEs are
    excluded because metadata is not exploitation evidence. This is not an
    automatic blocklist or proof that publishers observed it separately.
    """
    def review_ready(row: Indicator) -> bool:
        if source_count(row) < 1 or not (row.score >= min_score or source_count(row) >= 2):
            return False
        # NVD describes a vulnerability, but does not establish exploitation.
        # KEV or an independently reporting source is required for CVEs in this
        # action-oriented export; NVD-only CVEs remain in the full feed.
        if row.type == "cve" and not row.vulnerability.get("cisa_kev"):
            return source_count(row) >= 2
        return True
    return [row for row in rows if review_ready(row)]


def apply_retention(
    rows: List[Indicator],
    *,
    max_age_days: Optional[int] = None,
    max_store: Optional[int] = None,
    diversity_share: float = 0.0,
    now: Optional[datetime] = None,
) -> Tuple[List[Indicator], int, int]:
    """Curate the stored feed to the most recent + top-scoring indicators.

    This is the "top IOCs" retention (KEVIntel-style): first drop anything not
    seen within ``max_age_days``. Within ``max_store``, non-rejected CVEs with
    KEV evidence checked within 24 hours take priority (newest additions first).
    Remaining rows retain score/corroboration/recency ordering.
    Returns ``(rows, aged_out, pruned)``.
    Both bounds are optional and off by default.
    """
    now = now or now_utc()
    aged_out = 0
    if max_age_days is not None:
        cutoff = now - timedelta(days=max_age_days)
        before = len(rows)
        rows = [r for r in rows if (parse_dt(r.last_seen) or now) >= cutoff]
        aged_out = before - len(rows)
    pruned = 0
    if max_store is not None and len(rows) > max_store:
        # Tie-break on first_seen, not last_seen: last_seen is refreshed to
        # this run's fetch-completion wall-clock time for every re-observed
        # indicator regardless of how long it's actually been known, so
        # within one run it's nearly identical across huge swaths of rows
        # (a fetch-order artifact) rather than a real recency signal.
        # first_seen is stable across runs and reflects genuine discovery
        # recency.
        def retention_key(row: Indicator) -> tuple:
            kev = row.vulnerability.get("cisa_kev")
            nvd = row.vulnerability.get("nvd")
            checked = parse_dt(kev.get("catalog_checked_at")) if isinstance(kev, dict) else None
            rejected = isinstance(nvd, dict) and str(nvd.get("status") or "").strip().lower() == "rejected"
            protected = bool(row.type == "cve" and checked and timedelta(0) <= now - checked <= timedelta(hours=24) and not rejected)
            added = parse_dt(kev.get("date_added")) if protected and isinstance(kev, dict) else None
            kev_recency = added.timestamp() if added and added <= now else float("-inf")
            return protected, kev_recency, row.score, source_count(row), row.first_seen, row.indicator

        rows = sorted(rows, key=retention_key, reverse=True)
        pruned = len(rows) - max_store
        if diversity_share > 0 and max_store > 1:
            # Give a bounded slice of the hot feed to strong candidates from
            # less-represented type/publisher pairs. Do not displace fresh KEV
            # evidence, or drag weak candidates in merely to fill a quota.
            protected = [row for row in rows if retention_key(row)[0]][:max_store]
            selected = {row.key() for row in protected}
            budget = min(max_store - len(protected), round(max_store * min(diversity_share, 0.5)))
            cutoff = rows[max_store - 1].score
            floor = max(50, cutoff - 25)
            buckets: Dict[tuple[str, str], deque[Indicator]] = {}
            for row in rows:
                if row.key() in selected or row.score < floor:
                    continue
                groups = source_provenance(row.source)["reporting_groups"]
                bucket = (row.type, groups[0] if groups else row.source.split(",")[0])
                buckets.setdefault(bucket, deque()).append(row)
            queue = deque(sorted(buckets, key=lambda key: (key[0], key[1])))
            while budget and queue:
                bucket = queue.popleft()
                row = buckets[bucket].popleft()
                selected.add(row.key())
                budget -= 1
                if buckets[bucket]:
                    queue.append(bucket)
            for row in rows:
                if len(selected) >= max_store:
                    break
                selected.add(row.key())
            rows = [row for row in rows if row.key() in selected][:max_store]
        else:
            rows = rows[:max_store]
    return rows, aged_out, pruned


def load_previous_feed(path: Path) -> List[Indicator]:
    """Load a previously published latest.jsonl so the feed can persist.

    Tolerant of missing files, malformed lines, and schema drift (unknown
    keys are ignored; rows with missing or incompatible fields are skipped).
    Stream lines so large snapshots do not require a second full-file copy
    in memory; a malformed encoding on one line does not discard later rows.
    Entries that
    the current false-positive rules would reject are dropped on load, so an
    improved FP list retroactively cleans the carried-forward feed. File
    hashes are validated and reclassified to repair legacy type mismatches
    (notably MalwareBazaar SHA-1 values previously labeled as SHA-256).
    """
    if not path.exists():
        return []
    field_names = {f.name for f in dataclass_fields(Indicator)}
    out: List[Indicator] = []
    with path.open("rb") as snapshot:
        for line in snapshot:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(data, dict):
                continue
            try:
                ind = Indicator(**{k: v for k, v in data.items() if k in field_names})
            except TypeError:
                continue
            # Dataclasses do not enforce annotations. Reject incompatible rows
            # before key(), split(), false-positive checks or scoring use them.
            text_fields = ("indicator", "type", "source", "first_seen", "last_seen",
                           "confidence", "tlp", "tags", "reference", "context")
            if any(not isinstance(getattr(ind, name), str) for name in text_fields):
                continue
            if not ind.indicator.strip() or not ind.type.strip():
                continue
            if type(ind.score) is not int or not 0 <= ind.score <= 100:
                continue
            if type(ind.sightings) is not int or ind.sightings < 1:
                continue
            if ind.type in {"md5", "sha1", "sha256", "sha512"}:
                if not isinstance(ind.indicator, str):
                    continue
                actual_type = classify(ind.indicator)
                if actual_type not in {"md5", "sha1", "sha256", "sha512"}:
                    continue
                ind.type = actual_type
                ind.indicator = ind.indicator.strip().lower()
            if ind.type == "cve":
                if not isinstance(ind.indicator, str) or classify(ind.indicator.strip()) != "cve":
                    continue
                ind.indicator = normalize_value("cve", ind.indicator)
            if not isinstance(ind.vulnerability, dict):
                ind.vulnerability = {}
            if is_false_positive(ind.type, ind.indicator):
                continue
            out.append(ind)
    return out


def merge_with_previous(current: List[Indicator], previous: List[Indicator]) -> Tuple[List[Indicator], int]:
    """Merge the previous feed into this run's results ("living feed").

    Indicators re-observed this run keep their fresh ``last_seen`` (so their
    score resets to full) while inheriting the earliest ``first_seen``, the
    accumulated source/tag history, and an incremented ``sightings`` count.
    Indicators seen only previously are carried forward untouched — their
    stale ``last_seen`` makes the decay scoring fade them out until expiry.
    Returns (merged, carried_forward).
    """
    uniq: Dict[Tuple[str, str], Indicator] = {i.key(): i for i in current}
    current_keys = set(uniq)
    carried = 0
    for prev in previous:
        k = prev.key()
        if k not in uniq:
            # Keep the loaded snapshot immutable. The CLI rescoring pass
            # mutates current rows; sharing this object with ``previous`` made
            # SOC Delta compare the new score with itself and hid decay/band
            # changes. It also corrupted removal payloads with the new score.
            uniq[k] = replace(prev, vulnerability=deepcopy(prev.vulnerability))
            carried += 1
            continue
        cur = uniq[k]
        if cur.type == "cve":
            cur.vulnerability = deepcopy({**prev.vulnerability, **cur.vulnerability})
        p_first = parse_dt(prev.first_seen)
        c_first = parse_dt(cur.first_seen)
        if p_first and (c_first is None or p_first < c_first):
            cur.first_seen = prev.first_seen
        merged_tags = set(filter(None, cur.tags.split(","))) | set(filter(None, prev.tags.split(",")))
        cur.tags = ",".join(sorted(t for t in merged_tags if t))
        merged_sources = set(filter(None, cur.source.split(","))) | set(filter(None, prev.source.split(",")))
        cur.source = ",".join(sorted(merged_sources))
        cur.confidence = merge_conf(cur.confidence, prev.confidence)
        if k in current_keys:
            # Multiple legacy rows can converge after hash-type repair.
            # Count this run once, retaining the largest historical count.
            cur.sightings = max(cur.sightings, max(prev.sightings, 1) + 1)
        else:
            # Duplicate previous-only rows are not a fresh observation.
            p_last = parse_dt(prev.last_seen)
            c_last = parse_dt(cur.last_seen)
            if p_last and (c_last is None or p_last > c_last):
                cur.last_seen = prev.last_seen
            cur.sightings = max(cur.sightings, prev.sightings, 1)
    merged = sorted(uniq.values(), key=lambda r: (r.type, r.indicator, r.source))
    return merged, carried
