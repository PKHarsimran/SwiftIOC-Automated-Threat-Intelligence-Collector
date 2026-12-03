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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="Public IPv4 or IPv6 address")
    parser.add_argument("--max-age", type=int, default=30, choices=range(1, 366), metavar="DAYS")
    parser.add_argument("--output", type=Path, required=True, help="Private output JSON path")
    args = parser.parse_args()
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        parser.error("Set the ABUSEIPDB_API_KEY environment variable.")
    try:
        result = check(args.ip, key, args.max_age)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (ValueError, KeyError, requests.RequestException):
        print("IP check failed. Check the address, API key, and account limits.")
        return 1
    print("IP check completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
