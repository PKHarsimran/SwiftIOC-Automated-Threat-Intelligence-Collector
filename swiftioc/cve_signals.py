"""Small, cached public CVE signal sidecar. Never uses the ransomware.live key."""
from __future__ import annotations

import argparse
import csv
import gzip
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from .ransomware_live import _write_atomic

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVE_URL = "https://cveawg.mitre.org/api/cve/"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
MAX_GROUP_CVES = 120
OFFICIAL_REFRESH_SECONDS = 120


def target_ids(feed: Path, group: dict) -> tuple[set[str], list[str]]:
    ids: set[str] = set()
    with feed.open(encoding="utf-8") as stream:
        for line in stream:
            item = json.loads(line)
            value = item.get("indicator")
            if item.get("type") == "cve" and isinstance(value, str) and CVE_ID.fullmatch(value):
                ids.add(value)
    group_ids = sorted({item["cve_id"] for item in group.get("cves", [])
                        if isinstance(item, dict) and isinstance(item.get("cve_id"), str) and CVE_ID.fullmatch(item["cve_id"])})
    return ids | set(group_ids), group_ids


def parse_epss(data: bytes, wanted: set[str]) -> tuple[str | None, dict[str, dict]]:
    if len(data) > 30_000_000:
        raise ValueError("EPSS download exceeds size limit")
    content = gzip.decompress(data).decode("utf-8-sig")
    if len(content) > 50_000_000:
        raise ValueError("EPSS CSV exceeds size limit")
    lines = content.splitlines()
    comment = next((line for line in lines[:4] if line.startswith("#")), "")
    reader = csv.DictReader(line for line in lines if not line.startswith("#"))
    if not {"cve", "epss", "percentile"}.issubset(reader.fieldnames or []):
        raise ValueError("EPSS CSV missing required columns")
    result = {}
    for row in reader:
        cve = row.get("cve", "")
        if cve not in wanted:
            continue
        try:
            score, percentile = float(row["epss"]), float(row["percentile"])
        except (ValueError, TypeError):
            continue
        if 0 <= score <= 1 and 0 <= percentile <= 1:
            result[cve] = {"probability": score, "percentile": percentile}
    if not result:
        raise ValueError("EPSS CSV contained no requested CVEs")
    return comment[:200] or None, result


def _object(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _array(value: object) -> list:
    return value if isinstance(value, list) else []


def concise_cve(record: object, expected: str) -> dict | None:
    meta = _object(_object(record).get("cveMetadata"))
    if meta.get("cveId") != expected or not isinstance(meta.get("state"), str) or meta["state"] not in {"PUBLISHED", "REJECTED"}:
        return None
    status = meta.get("state")
    containers = _object(_object(record).get("containers"))
    cna = _object(containers.get("cna"))
    description = next((entry["value"] for entry in _array(cna.get("descriptions"))
                        if isinstance(entry, dict) and isinstance(entry.get("lang"), str)
                        and entry["lang"].lower().startswith("en") and isinstance(entry.get("value"), str)), "")
    affected = []
    for item in _array(cna.get("affected"))[:15]:
        if not isinstance(item, dict):
            continue
        entry: dict[str, object] = {key: str(item[key])[:160] for key in ("vendor", "product", "packageURL") if isinstance(item.get(key), str)}
        entry["versions"] = [{key: str(version[key])[:100] for key in ("version", "status", "lessThan", "lessThanOrEqual")
                              if isinstance(version.get(key), str)} for version in _array(item.get("versions"))[:10] if isinstance(version, dict)]
        affected.append(entry)
    ssvc = None
    for adp in _array(containers.get("adp")):
        if not isinstance(adp, dict) or "CISA" not in str(_object(adp.get("providerMetadata")).get("shortName", "")).upper():
            continue
        for metric in _array(adp.get("metrics")):
            for entry in metric.values() if isinstance(metric, dict) else []:
                content = entry.get("content", entry) if isinstance(entry, dict) and entry.get("type") == "ssvc" else entry
                raw_options = content.get("options") if isinstance(content, dict) else None
                if isinstance(content, dict) and isinstance(raw_options, list):
                    options = {key: value for option in raw_options if isinstance(option, dict)
                               for key, value in option.items() if key in {"Exploitation", "Automatable", "Technical Impact"}}
                    if options:
                        ssvc = {"options": options, "version": content.get("version")}
                        break
    references = [item["url"] for item in _array(cna.get("references"))[:8]
                  if isinstance(item, dict) and isinstance(item.get("url"), str) and item["url"].startswith("https://")]
    return {"status": status, "updated_at": meta.get("dateUpdated") if isinstance(meta.get("dateUpdated"), str) else None, "description": description[:1200],
            "affected": affected, "cisa_ssvc": ssvc, "references": references[:5],
            "source_url": f"https://www.cve.org/CVERecord?id={expected}"}


def fresh_cache(path: Path, now: datetime) -> dict | None:
    try:
        if path.stat().st_size > 5_000_000:
            return None
        cached = json.loads(path.read_text(encoding="utf-8"))
        generated = datetime.fromisoformat(cached["generated_at"])
        if cached.get("schema_version") == 1 and isinstance(cached.get("items"), dict) and generated.tzinfo and \
                timedelta(0) <= now - generated < timedelta(hours=24):
            return cached
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def previous_cache(path: Path) -> dict:
    try:
        if path.stat().st_size > 5_000_000:
            return {}
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if value.get("schema_version") == 1 and isinstance(value.get("items"), dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def epss_history(previous: dict, items: dict, group_ids: list[str], header: str | None) -> None:
    """Keep up to 30 published daily scores for group CVEs; no extra API calls."""
    def metadata(value):
        date = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", value or "")
        model = re.search(r"model_version:([^,\s]+)", value or "")
        return (date.group(1), model.group(1) if model else None) if date else (None, None)
    today, model = metadata(header)
    prior_date, prior_model = metadata(previous.get("epss_header"))
    old_items = previous.get("items", {})
    for cve in group_ids:
        old = _object(old_items.get(cve))
        days = {point["date"]: point for point in _array(old.get("epss_history"))
                if isinstance(point, dict) and isinstance(point.get("date"), str) and isinstance(point.get("probability"), (float, int))}
        prior_score = _object(old.get("epss")).get("probability")
        if prior_date and isinstance(prior_score, (float, int)) and 0 <= prior_score <= 1:
            days[prior_date] = {"date": prior_date, "probability": prior_score, "model": prior_model}
        score = _object(items[cve].get("epss")).get("probability")
        if today and isinstance(score, (float, int)) and 0 <= score <= 1:
            days[today] = {"date": today, "probability": score, "model": model}
        if days:
            items[cve]["epss_history"] = [days[day] for day in sorted(days)[-30:]]

def build(feed: Path, group_file: Path, output: Path, *, session: requests.Session | None = None,
          now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    group = json.loads(group_file.read_text(encoding="utf-8"))
    wanted, group_ids = target_ids(feed, group)
    cached = fresh_cache(output, now)
    # A new CVE during a four-hour collection must not defeat the daily cache.
    # It appears in the next public-signal refresh; the core feed is unaffected.
    if cached:
        return cached
    previous = previous_cache(output)
    client = session or requests.Session()
    items = {cve: {} for cve in sorted(wanted)}
    epss_date = None
    try:
        response = client.get(EPSS_URL, timeout=30)
        response.raise_for_status()
        epss_date, scores = parse_epss(response.content, wanted)
        for cve, score in scores.items():
            items[cve]["epss"] = score
    except (requests.RequestException, OSError, ValueError, EOFError):
        if previous:
            return previous
        raise
    epss_history(previous, items, group_ids, epss_date)
    # Keep earlier successful details with their original check date. A fresh
    # EPSS download must never make an old CVE detail look freshly confirmed.
    previous_items = previous.get("items", {})
    for cve in group_ids:
        old = _object(previous_items.get(cve))
        if isinstance(old.get("official_cve"), dict):
            items[cve]["official_cve"] = old["official_cve"]
        if isinstance(old.get("official_cve_last_attempt_at"), str):
            items[cve]["official_cve_last_attempt_at"] = old["official_cve_last_attempt_at"]

    def last_attempt(cve: str) -> float:
        old = _object(previous_items.get(cve))
        value = old.get("official_cve_last_attempt_at") or _object(old.get("official_cve")).get("checked_at")
        if not isinstance(value, str):
            return 0
        try:
            date = datetime.fromisoformat(value)
            return date.timestamp() if date.tzinfo and date <= now else 0
        except (ValueError, TypeError):
            return 0

    # Oldest/unattempted records rotate into a bounded daily batch. Growing
    # past the batch size no longer disables EPSS or the entire sidecar.
    selected = sorted(group_ids, key=lambda cve: (last_attempt(cve), cve))[:MAX_GROUP_CVES]
    deadline = time.monotonic() + OFFICIAL_REFRESH_SECONDS
    attempted = refreshed = 0
    rate_limited = False
    for cve in selected:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempted += 1
        items[cve]["official_cve_last_attempt_at"] = now.isoformat()
        try:
            response = client.get(CVE_URL + cve, timeout=min(15, remaining), headers={"Accept": "application/json"})
            if getattr(response, "status_code", 200) == 429:
                rate_limited = True
                break
            response.raise_for_status()
            if len(response.content) > 500_000:
                raise ValueError("CVE record exceeds size limit")
            detail = concise_cve(response.json(), cve)
            if detail:
                detail["checked_at"] = now.isoformat()
                items[cve]["official_cve"] = detail
                refreshed += 1
        except (requests.RequestException, ValueError, TypeError):
            continue
    detailed = sum("official_cve" in items[cve] for cve in group_ids)
    data = {"schema_version": 1, "generated_at": now.isoformat(), "group_snapshot_at": group.get("generated_at"),
            "official_coverage": {"group_cves": len(group_ids), "requested": attempted, "refreshed": refreshed,
                                  "retained": detailed - refreshed, "without_details": len(group_ids) - detailed,
                                  "deferred": len(group_ids) - attempted, "rate_limited": rate_limited},
            "epss_header": epss_date, "scope": "EPSS is a forecast, not exploitation evidence. CVE/SSVC claims remain source-specific.",
            "sources": {"epss": "https://www.first.org/epss/data", "cve": "https://www.cve.org/"}, "items": items}
    _write_atomic(output, data)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh public EPSS and official CVE signal sidecar")
    parser.add_argument("--feed", type=Path, default=Path("public/iocs/latest.jsonl"))
    parser.add_argument("--groups", type=Path, default=Path("public/group_evidence.json"))
    parser.add_argument("--output", type=Path, default=Path("public/cve_signals.json"))
    args = parser.parse_args()
    try:
        data = build(args.feed, args.groups, args.output)
        print(f"Public CVE signals: {len(data['items'])} identities; no ransomware.live calls")
    except (OSError, ValueError, TypeError, requests.RequestException) as error:
        print(f"::warning::Public CVE signals unavailable: {error}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
