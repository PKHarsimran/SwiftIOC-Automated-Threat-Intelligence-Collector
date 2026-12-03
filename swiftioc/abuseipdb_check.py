"""Check a single IP address using a privately configured AbuseIPDB API key."""
import argparse
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import requests

from .models import refang

API_URL = "https://api.abuseipdb.com/api/v2/check"


def check(address: str, key: str, max_age: int = 30) -> dict:
    ip = ipaddress.ip_address(refang(address.strip()))
    if not ip.is_global:
        raise ValueError("Enter a public IP address.")
    response = requests.get(
        API_URL,
        params={"ipAddress": str(ip), "maxAgeInDays": max_age},
        headers={"Key": key, "Accept": "application/json"},
        timeout=15,
        allow_redirects=False,
    )
    response.raise_for_status()
    data = response.json()["data"]
    if ipaddress.ip_address(data["ipAddress"]) != ip:
        raise ValueError("The provider returned a different IP address.")
    return data



def local_matches(address: str, feed: Path) -> dict:
    """Find exact IP and containing network records in an existing local feed."""
    ip = ipaddress.ip_address(refang(address.strip()))
    exact, ranges = [], []
    if not feed.exists():
        return {"available": False, "exact": exact, "ranges": ranges}
    with feed.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            kind = row.get("type")
            if kind not in {"ipv4", "ipv6", "ipv4_cidr", "ipv6_cidr"}:
                continue
            try:
                candidate = ipaddress.ip_network(refang(row["indicator"]), strict=False)
            except (ValueError, KeyError, TypeError):
                continue
            if ip.version != candidate.version or ip not in candidate:
                continue
            result = {key: row.get(key) for key in ("indicator", "type", "source", "first_seen", "last_seen", "reference")}
            (exact if kind in {"ipv4", "ipv6"} else ranges).append(result)
    return {"available": True, "exact": exact, "ranges": ranges}

def top_ip_candidates(feed: Path, group_data: dict) -> list[dict]:
    """Rank retained public IPs by the feed score; group reports are context only."""
    groups = {}
    for row in group_data.get("iocs", []):
        if row.get("type") not in {"ipv4", "ipv6"}:
            continue
        try:
            address = ipaddress.ip_address(refang(row["indicator"]))
            if address.is_global:
                groups.setdefault(str(address), set()).update(row.get("groups") or [])
        except (ValueError, KeyError, TypeError):
            continue
    candidates = {}
    with feed.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("type") not in {"ipv4", "ipv6"}:
                continue
            try:
                address = ipaddress.ip_address(refang(row["indicator"]))
                if not address.is_global:
                    continue
                score = float(row.get("score") or 0)
            except (ValueError, KeyError, TypeError):
                continue
            address_text = str(address)
            old = candidates.get(address_text)
            if old is None or score > old["score"]:
                candidates[address_text] = {"ip": address_text, "score": score,
                                            "reported_groups": sorted(groups.get(address_text, []))}
    return sorted(candidates.values(), key=lambda row: (-row["score"], row["ip"]))


def daily_candidates(candidates: list[dict], day: int, limit: int) -> list[dict]:
    """Rotate through at most the top 250 instead of checking the same IPs daily."""
    pool = candidates[:250]
    if not pool:
        return []
    start = (day * limit) % len(pool)
    return (pool[start:] + pool[:start])[:min(limit, len(pool))]


def evidence_summary(provider: dict, local: dict, groups: list, lookback: int) -> dict:
    """Keep provider claims separate from exact and network-level local matches."""
    return {
        "abuseipdb": {
            "report_lookback_days": lookback,
            "abuse_confidence_score": provider.get("abuseConfidenceScore"),
            "total_reports": provider.get("totalReports"),
            "distinct_reporters": provider.get("numDistinctUsers"),
            "last_reported_at": provider.get("lastReportedAt"),
            "usage_type": provider.get("usageType"),
            "isp": provider.get("isp"),
            "country_code": provider.get("countryCode"),
        },
        "swiftioc_feed_available": local.get("available", False),
        "exact_feed_matches": len(local.get("exact", [])),
        "containing_network_matches": len(local.get("ranges", [])),
        "reported_ransomware_groups": groups,
        "interpretation": "Reports and group associations are separate claims. A network match does not identify the IP as malicious, and none of these fields proves current abuse or attribution.",
    }


def enrich_result(provider: dict, local: dict, groups: list, lookback: int) -> dict:
    return {"abuseipdb": provider, "swiftioc": local, "reported_groups": groups,
            "evidence_summary": evidence_summary(provider, local, groups, lookback)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="Public IP address, group-ips, or top-ips")
    parser.add_argument("--limit", type=int, default=25, help="Maximum batch checks, 1–100")
    parser.add_argument("--offset", type=int, default=0, help="Skip this many eligible group IPs")
    parser.add_argument("--max-age", type=int, default=30, choices=range(1, 366), metavar="DAYS")
    parser.add_argument("--output", type=Path, required=True, help="Private output JSON path")
    parser.add_argument("--feed", type=Path, default=Path("public/iocs/latest.jsonl"), help="Existing SwiftIOC feed")
    args = parser.parse_args()
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        parser.error("Set the ABUSEIPDB_API_KEY environment variable.")
    try:
        if not 1 <= args.limit <= 100:
            raise ValueError("Limit must be between 1 and 100.")
        if args.offset < 0:
            raise ValueError("Offset must not be negative.")
        if args.ip == "top-ips":
            group_data = json.loads(Path("public/group_evidence.json").read_text(encoding="utf-8"))
            candidates = top_ip_candidates(args.feed, group_data)
            chosen = daily_candidates(candidates, datetime.now(timezone.utc).date().toordinal(), args.limit)
            results = []
            stopped = None
            for candidate in chosen:
                try:
                    address = candidate["ip"]
                    item = enrich_result(check(address, key, args.max_age), local_matches(address, args.feed),
                                         candidate["reported_groups"], args.max_age)
                    item["feed_score"] = candidate["score"]
                    results.append(item)
                except (requests.RequestException, ValueError, KeyError, TypeError) as error:
                    stopped = "Provider request failed or returned invalid data"
                    if isinstance(error, requests.HTTPError) and error.response is not None:
                        stopped += " (HTTP " + str(error.response.status_code) + ")"
                    break
            result = {"group_snapshot_at": group_data.get("generated_at"), "eligible": len(candidates),
                      "checked": len(results), "stopped": stopped, "results": results,
                      "scope": "Feed scores and reported group associations do not prove current use or attribution."}
        elif args.ip == "group-ips":
            group_data = json.loads(Path("public/group_evidence.json").read_text(encoding="utf-8"))
            addresses = {}
            for row in group_data.get("iocs", []):
                if row.get("type") in {"ipv4", "ipv6"}:
                    try:
                        address = ipaddress.ip_address(refang(row["indicator"]))
                        if address.is_global:
                            addresses.setdefault(str(address), set()).update(row.get("groups") or [])
                    except (ValueError, KeyError, TypeError):
                        continue
            results = []
            stopped = None
            for address in sorted(addresses)[args.offset:args.offset + args.limit]:
                try:
                    results.append(enrich_result(check(address, key, args.max_age),
                                                 local_matches(address, args.feed),
                                                 sorted(addresses[address]), args.max_age))
                except (requests.RequestException, ValueError, KeyError, TypeError) as error:
                    stopped = "Provider request failed or returned invalid data"
                    if isinstance(error, requests.HTTPError) and error.response is not None:
                        stopped += " (HTTP " + str(error.response.status_code) + ")"
                    break
            result = {"group_snapshot_at": group_data.get("generated_at"), "eligible": len(addresses),
                      "offset": args.offset, "scope": "Reported group associations and network matches do not prove current use or attribution.",
                      "checked": len(results), "stopped": stopped, "results": results}
        else:
            result = enrich_result(check(args.ip, key, args.max_age), local_matches(args.ip, args.feed), [], args.max_age)
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        result["report_lookback_days"] = args.max_age
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (ValueError, KeyError, OSError, TypeError, requests.RequestException):
        print("IP check failed. Check the address, API key, and account limits.")
        return 1
    if args.ip in {"top-ips", "group-ips"}:
        print(f"Checks completed: {result['checked']} of at most {args.limit}.")
        if result["stopped"]:
            print(result["stopped"] + "; partial results will be saved.")
    else:
        print("IP check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
