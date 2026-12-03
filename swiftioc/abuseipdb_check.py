"""Check a single IP address using a privately configured AbuseIPDB API key."""
import argparse
import ipaddress
import json
import os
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

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="Public IPv4 or IPv6 address")
    parser.add_argument("--max-age", type=int, default=30, choices=range(1, 366), metavar="DAYS")
    parser.add_argument("--output", type=Path, required=True, help="Private output JSON path")
    parser.add_argument("--feed", type=Path, default=Path("public/iocs/latest.jsonl"), help="Existing SwiftIOC feed")
    args = parser.parse_args()
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        parser.error("Set the ABUSEIPDB_API_KEY environment variable.")
    try:
        result = {
            "abuseipdb": check(args.ip, key, args.max_age),
            "swiftioc": local_matches(args.ip, args.feed),
            "scope": "A containing network range does not attribute every address in it.",
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (ValueError, KeyError, OSError, TypeError, requests.RequestException):
        print("IP check failed. Check the address, API key, and account limits.")
        return 1
    print("IP check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
