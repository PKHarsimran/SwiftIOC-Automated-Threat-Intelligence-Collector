"""Build defensive evidence exports from published metadata and bounded provider lookups."""
import gzip
import ipaddress
import json
import os
import re
from collections import defaultdict
from datetime import timedelta
from pathlib import Path
from typing import TypedDict

import requests

from .models import defang_min, iso, normalize_value, parse_dt, refang
from .writers import write_json_document


class HashAudit(TypedDict):
    group_hashes_checked: int
    resolved_group_hashes: int
    unique_matched_files: int
    new_via_alias: int
    ambiguous_excluded: int
    unique_resolved_files: int
    labeled_files: int
    links: list[dict]


class LookupCounts(TypedDict):
    eligible: int
    due: int
    requests: int


class LookupCoverage(LookupCounts, total=False):
    error: str
    http_status: int
    status: str
    priority_error: str
    archive_status: str
    retained_eligible: int
    archive_eligible: int


def cutoff_at(stamp, days):
    parsed = parse_dt(stamp)
    if parsed is None:
        raise ValueError("Invalid correlation snapshot timestamp")
    return iso(parsed - timedelta(days=days))


def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def identity(kind, value):
    value = normalize_value(kind, refang(value))
    if kind in {"md5", "sha1", "sha256"}:
        value = value.lower()
    return kind + ":" + defang_min(value)


def hash_audit(rows, aliases, current) -> HashAudit:
    candidates = defaultdict(set)
    for sha, record in aliases.items():
        candidates["sha256", sha].add(sha)
        for kind, values in record["aliases"].items():
            for value in values:
                candidates[kind, value].add(sha)
    checked, resolved, ambiguous, matched, new = set(), set(), set(), set(), set()
    links = []
    for row in rows:
        kind, value = row["type"], row["indicator"].lower()
        if kind not in {"md5", "sha1", "sha256"}:
            continue
        key = kind, value
        checked.add(key)
        values = candidates[key]
        if len(values) > 1:
            ambiguous.add(key)
        elif len(values) == 1 or (kind == "sha256" and identity(kind, value) in current):
            sha = next(iter(values)) if values else value
            resolved.add(key)
            if identity("sha256", sha) in current:
                matched.add(sha)
                if identity(kind, value) not in current:
                    new.add(sha)
            link = dict(type=kind, indicator=value, sha256=sha, groups=row["groups"],
                        basis="exact SHA-256" if kind == "sha256" else "MalwareBazaar same-file hashes")
            if label := aliases.get(sha, {}).get("malware_label"):
                link["malware_label"] = label
            links.append(link)
    return HashAudit(group_hashes_checked=len(checked), resolved_group_hashes=len(resolved),
                unique_matched_files=len(matched), new_via_alias=len(new),
                unique_resolved_files=len({x["sha256"] for x in links}),
                labeled_files=len({x["sha256"] for x in links if "malware_label" in x}),
                ambiguous_excluded=len(ambiguous), links=links)


HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}


def signature(value):
    if not isinstance(value, str):
        return None
    name = value.strip()
    if not name or len(name) > 120 or not name.isprintable():
        return None
    if name.casefold().startswith("unknown") or name.casefold() in {"n/a", "na", "none", "null", "malware", "-"}:
        return None
    return name


def remember_label(item, name, stamp):
    if name and stamp >= item.get("malware_label", {}).get("checked_at", ""):
        item["malware_label"] = {"name": name, "source": "MalwareBazaar", "checked_at": stamp}


def lookup_sample(session, value, key):
    kind, digest = value.split(":", 1)
    response = session.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": digest},
                            headers={"Auth-Key": key}, timeout=(10, 25), allow_redirects=False)
    response.raise_for_status()
    doc = response.json()
    if doc.get("query_status") == "hash_not_found":
        return []
    if doc.get("query_status") != "ok":
        raise ValueError("Unexpected MalwareBazaar response")
    matches = []
    for row in doc["data"]:
        hashes = {k: row[k + "_hash"].lower() for k, size in HASH_LENGTH.items()
                  if re.fullmatch(rf"[0-9a-fA-F]{{{size}}}", str(row.get(k + "_hash")))}
        if hashes.get(kind) != digest or "sha256" not in hashes:
            raise ValueError("MalwareBazaar response did not identify the requested sample")
        # Presence of this key distinguishes a checked but unnamed file from old cache entries.
        hashes["signature"] = signature(row.get("signature"))
        matches.append(hashes)
    if not matches:
        raise ValueError("Missing MalwareBazaar sample metadata")
    return matches


def lookup_urls(session, value, key):
    response = session.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": refang(value)},
                            headers={"Auth-Key": key}, timeout=10, allow_redirects=False)
    response.raise_for_status()
    data = response.json()
    if data.get("query_status") == "no_results":
        return []
    if data.get("query_status") != "ok" or refang(value) != data.get("url"):
        raise ValueError("Unexpected URLhaus response")
    return [{"sha256": p["response_sha256"].lower(), "first_seen": p.get("firstseen"),
             "last_seen": p.get("lastseen")} for p in (data.get("payloads") or [])
            if re.fullmatch("[a-fA-F0-9]{64}", str(p.get("response_sha256")))]


def lookup_network(session, value):
    addr = ipaddress.ip_address(refang(value))
    response = session.get("https://stat.ripe.net/data/network-info/data.json",
                           params={"resource": str(addr)}, timeout=10)
    response.raise_for_status()
    doc = response.json()
    if doc.get("status") != "ok":
        raise ValueError("Unexpected RIPEstat response")
    data = doc["data"]
    if not data.get("prefix") and not data.get("asns"):
        return {}
    net = ipaddress.ip_network(data["prefix"])
    if addr not in net:
        raise ValueError("Prefix does not contain queried IP")
    return {"prefix": str(net), "origin_asns": sorted(map(int, data["asns"]))}


def refresh(cache, values, lookup, stamp, budget, priority=None):
    cutoff = cutoff_at(stamp, 7)
    values = set(values)
    due = sorted((v for v in values if cache.get(v, {}).get("checked_at", "") < cutoff),
                 key=lambda v: (0 if priority and v in priority else 1, cache.get(v, {}).get("checked_at", ""), v))
    status = LookupCoverage(eligible=len(values), due=len(due), requests=0)
    for attempt, value in enumerate(due[:budget], 1):
        status["requests"] = attempt
        try:
            result = lookup(value)
        except (requests.RequestException, KeyError, ValueError, TypeError) as exc:
            status["error"] = type(exc).__name__
            if isinstance(exc, requests.HTTPError) and exc.response is not None:
                status["http_status"] = exc.response.status_code
            break
        cache[value] = {"checked_at": stamp, "result": result}
    return status


def refresh_url_batch(cache, urls, priority_urls, lookup, stamp, budget):
    """Reserve capacity for exact group-linked URLs without starving other URLs."""
    urls = set(urls)
    priority_urls = set(priority_urls) & urls
    if not priority_urls or budget < 2:
        return refresh(cache, urls, lookup, stamp, budget, priority_urls)
    # Record the total due before the first pass changes the cache.
    initial = refresh(cache, urls, lookup, stamp, 0)
    priority_status = refresh(cache, priority_urls, lookup, stamp, budget // 2)
    if priority_status.get("error"):
        initial["requests"] = priority_status["requests"]
        initial["error"] = priority_status.get("error", "Unknown error")
        if "http_status" in priority_status:
            initial["http_status"] = priority_status["http_status"]
        return initial
    remainder = refresh(cache, urls, lookup, stamp, budget - priority_status["requests"])
    if "error" in remainder:
        initial["error"] = remainder["error"]
    if "http_status" in remainder:
        initial["http_status"] = remainder["http_status"]
    initial["requests"] = priority_status["requests"] + remainder["requests"]
    return initial


def refresh_scoped_url_batch(cache, urls, priority_urls, retained_urls, lookup, stamp, budget):
    """Share the fixed URL budget between retained and archived URLs."""
    urls, retained_urls = set(urls), set(retained_urls) & set(urls)
    priority_urls = set(priority_urls) & urls
    status = refresh(cache, urls, lookup, stamp, 0)
    priority_budget = budget // 3 if priority_urls else 0
    attempts = 0
    for values, allocation in ((priority_urls, priority_budget),
                               (retained_urls, (budget - priority_budget) // 2),
                               (urls - retained_urls, budget - priority_budget - (budget - priority_budget) // 2),
                               (urls, budget)):
        available = min(allocation, budget - attempts)
        if available <= 0:
            continue
        result = refresh(cache, values, lookup, stamp, available)
        attempts += result["requests"]
        if result.get("error"):
            status["error"] = result.get("error", "Unknown error")
            if "http_status" in result:
                status["http_status"] = result["http_status"]
            break
    status["requests"] = attempts
    return status

def build(root, cache_dir, url_budget=24, network_budget=12, sample_budget=12):
    folder = root / "collections"
    receipts = read(folder / "source-observations.json")
    stamp = receipts["generated_at"]
    cutoff = cutoff_at(stamp, 90)
    group_doc = read(root / "group_evidence.json")
    groups = group_doc.get("iocs", [])
    current = {}
    with (folder / "observables.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            current[identity(row["type"], row["indicator"])] = row
    archive = {}
    archive_path = root / "iocs/archive.jsonl.gz"
    archive_available = False
    try:
        manifest = read(root / "iocs/archive-manifest.json")
        if manifest.get("generated_at") == stamp:
            with gzip.open(archive_path, "rt", encoding="utf-8") as stream:
                for line in stream:
                    row = json.loads(line)
                    if row.get("type") in {"url", "sha256"}:
                        archive[identity(row["type"], row["indicator"])] = row
            archive_available = True
    except (OSError, ValueError, KeyError, TypeError):
        archive = {}
    state_path = cache_dir / "state.json"
    state = read(state_path)
    aliases = {k: v for k, v in state.get("aliases", {}).items() if v["at"] >= cutoff}
    for item in aliases.values():
        if item.get("malware_label", {}).get("checked_at", "") < cutoff:
            item.pop("malware_label", None)
    for row in receipts["items"]:
        if row.get("aliases"):
            item = aliases.setdefault(row["indicator"], {"aliases": {}})
            item["at"] = stamp
            if row.get("source") == "malwarebazaar_recent" and row.get("context", "").startswith("MalwareBazaar:"):
                remember_label(item, signature(row["context"].partition(":")[2]), stamp)
            for kind, value in row["aliases"].items():
                bucket = item["aliases"].setdefault(kind, [])
                if value not in bucket:
                    bucket.append(value)
    # Positive alias observations outlive the response cache. Negative results
    # expire after seven days so newly added provider records can be discovered.
    group_hashes = {identity(r["type"], r["indicator"]) for r in groups if r["type"] in HASH_LENGTH}
    known = {identity("sha256", sha) for sha in aliases}
    known.update(identity(kind, digest) for item in aliases.values()
                 for kind, values in item["aliases"].items() for digest in values)
    pending = group_hashes - known - {k for k in current if k.startswith("sha256:")}
    key = os.getenv("ABUSECH_AUTH_KEY")
    samples = state.get("samples", {})
    # Backfill old hash-only cache entries once per distinct file, within the existing cap.
    recheck = cutoff_at(stamp, 30)
    previous_links = hash_audit(groups, aliases, current)["links"]
    backfill = {"sha256:" + link["sha256"] for link in previous_links
                if "malware_label" not in link
                and aliases.get(link["sha256"], {}).get("signature_checked_at", "") < recheck}
    budget = max(0, sample_budget) if key else 0
    with requests.Session() as session:
        def fetch_sample(value):
            return lookup_sample(session, value, key)

        # Favor known files while catching up. Reserve a quarter for discovery
        # and return unused slots immediately when fewer files need labels.
        older = refresh(samples, backfill, fetch_sample, stamp, budget * 3 // 4)
        remaining = 0 if older.get("error") else budget - older["requests"]
        sample_status = refresh(samples, pending, fetch_sample, stamp, remaining)
    sample_status["eligible"] += older["eligible"]
    sample_status["due"] += older["due"]
    sample_status["requests"] += older["requests"]
    if "error" in older:
        sample_status["error"] = older["error"]
        if "http_status" in older:
            sample_status["http_status"] = older["http_status"]
    if not key:
        sample_status["status"] = "missing authentication"
    for digest in sorted((group_hashes | backfill) & samples.keys()):
        response = samples[digest]
        if response["checked_at"] < cutoff:
            continue
        for hashes in response["result"]:
            item = aliases.setdefault(hashes["sha256"], {"aliases": {}, "at": response["checked_at"]})
            item["at"] = max(item["at"], response["checked_at"])
            if "signature" in hashes:
                item["signature_checked_at"] = max(item.get("signature_checked_at", ""), response["checked_at"])
                remember_label(item, signature(hashes["signature"]), response["checked_at"])
            for kind, value in hashes.items():
                if kind in {"md5", "sha1"} and value not in item["aliases"].get(kind, []):
                    item["aliases"].setdefault(kind, []).append(value)
    audit = hash_audit(groups, aliases, current)
    for link in audit["links"]:
        link["currently_archived"] = identity("sha256", link["sha256"]) in archive if archive_available else None
    seen = {k: v for k, v in state.get("seen", {}).items() if v[1] >= cutoff}
    for key, feeds in read(root / "iocs/observable-history.json").get("items", {}).items():
        kind, value = key.split(":", 1)
        key = identity(kind, value)
        for dates in feeds.values():
            if dates[1] >= cutoff:
                old = seen.get(key, dates)
                seen[key] = [min(old[0], dates[0]), max(old[1], dates[1])]
    for link in audit["links"]:
        link["currently_retained"] = identity("sha256", link["sha256"]) in current
        historical = seen.get(identity("sha256", link["sha256"]))
        if historical:
            link["first_collected"] = historical[0]
            link["last_collected"] = historical[1]
    aligned = {(x["type"], x["indicator"]): x for x in audit["links"]}
    delayed = []
    for obs in group_doc.get("evidence_history", {}).get("observations", {}).values():
        if obs.get("kind") != "iocs" or not obs.get("present"):
            continue
        key = identity(obs["type"], obs["value"])
        basis = "exact indicator"
        if key not in seen:
            link = aligned.get((obs["type"], obs["value"].lower()))
            if not link:
                continue
            key = identity("sha256", link["sha256"])
            basis = link["basis"]
        dates = seen.get(key)
        first = parse_dt(obs.get("first_observed"))
        feed_date = parse_dt(dates[0]) if dates else None
        if dates and feed_date and first and feed_date < first:
            delayed.append(dict(group=obs["group"], indicator=defang_min(refang(obs["value"])),
                                matched_record=key, basis=basis, first_feed_observation=dates[0],
                                first_group_observation=iso(first)))
    previous = state.get("delayed", {})
    events = {json.dumps([d["group"], d["matched_record"], d["indicator"]]): d for d in delayed}
    today = stamp[:10]
    daily = list(state.get("daily", [])) if state.get("day") == today else []
    if "delayed" in state and group_doc.get("generated_at"):
        daily.extend(e for k,e in events.items() if k not in previous and e not in daily)
    url_cache, net_cache = state.get("urls", {}), state.get("networks", {})
    retained_urls = {r["indicator"] for r in current.values() if r["type"] == "url" and
                     "urlhaus_recent_urls" in r["source"].split(",")}
    archived_urls = {r["indicator"] for r in archive.values() if r["type"] == "url" and
                     "urlhaus_recent_urls" in r["source"].split(",")}
    urls = retained_urls | archived_urls
    ips = [defang_min(str(addr)) for r in groups if r["type"] in {"ipv4", "ipv6"}
           and (addr := ipaddress.ip_address(refang(r["indicator"]))).is_global]
    # Reserve half of each batch for group-linked URLs; the remainder rotates fairly.
    priority_urls = {r["indicator"] for r in groups if r["type"] == "url"} & set(urls)
    # Revisit delivery URLs whose cached payload is separately associated with a group.
    # This prioritizes a lookup; it does not attribute the URL to that group.
    group_files = {link["sha256"] for link in audit["links"]}
    priority_urls.update(url for url in urls if any(
        payload.get("sha256") in group_files for payload in url_cache.get(url, {}).get("result", [])
    ))
    key = os.getenv("ABUSECH_AUTH_KEY")
    with requests.Session() as session:
        url_status = refresh_scoped_url_batch(url_cache, urls, priority_urls, retained_urls,
                                              lambda v: lookup_urls(session, v, key), stamp,
                                              url_budget if key else 0)
        url_status["archive_status"] = "available" if archive_available else "unavailable"
        url_status["retained_eligible"] = len(retained_urls)
        url_status["archive_eligible"] = len(archived_urls)
        if not key:
            url_status["status"] = "missing authentication"
        net_status = refresh(net_cache, ips, lambda v: lookup_network(session, v), stamp, network_budget)
    for cache in [url_cache, net_cache, samples]:
        for value in list(cache):
            if cache[value]["checked_at"] < cutoff:
                del cache[value]
    payloads = [dict(url=url, checked_at=url_cache[url]["checked_at"],
                     url_scope="retained" if url in retained_urls else "archive",
                     file_scope="retained" if identity("sha256", p["sha256"]) in current else
                                "archive" if identity("sha256", p["sha256"]) in archive else "not_found" if archive_available else "unknown",
                     in_feed=identity("sha256", p["sha256"]) in current, **p)
                for url in sorted(set(urls) & url_cache.keys()) for p in url_cache[url]["result"]]
    networks = [dict(ip=ip, **net_cache[ip]) for ip in sorted(set(ips) & net_cache.keys())]
    write_json_document(folder / "ioc-correlations.json", dict(schema_version=1, generated_at=stamp,
                        group_snapshot_at=group_doc.get("generated_at"), hash_audit=audit, delivery=payloads,
                        delayed_matches=delayed, daily_additions=daily, routing=networks,
                        url_checks={url: {"checked_at": url_cache[url]["checked_at"],
                                          "matches": len(url_cache[url]["result"])}
                                    for url in sorted(set(urls) & url_cache.keys())},
                        coverage={"malwarebazaar": sample_status, "urlhaus": url_status, "ripestat": net_status}))
    write_json_document(state_path, dict(aliases=aliases, seen=seen, delayed=events if groups else previous,
                                       day=today, daily=daily, samples=samples, urls=url_cache, networks=net_cache))
    print("Hash audit:", {k:v for k,v in audit.items() if k != "links"})
    print("Metadata lookup coverage:", sample_status, url_status, net_status)


if __name__ == "__main__":
    build(Path("public"), Path("_private/ransomware-cache/correlations"))
