"""Add bounded shared-infrastructure context from selected MISP warning lists."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from .models import refang
from .writers import write_json_document

LISTS = {
    "cloudflare": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/cloudflare/list.json",
    "google-gcp": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/google-gcp/list.json",
    "akamai": "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/akamai/list.json",
}
MAX_BYTES = 2_000_000


def build(root: Path, cache_dir: Path, *, session=None, now=None):
    now = now or datetime.now(timezone.utc)
    stamp = now.isoformat()
    cache_path = cache_dir / "warninglists.json"
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    session = session or requests.Session()
    statuses, networks = {}, []
    for name, url in LISTS.items():
        old = cache.get(name, {})
        try:
            checked = datetime.fromisoformat(old.get("checked_at", "").replace("Z", "+00:00"))
            fresh = checked.tzinfo is not None and timedelta(0) <= now - checked < timedelta(days=7)
        except (ValueError, TypeError):
            fresh = False
        if not fresh:
            try:
                response = session.get(url, timeout=15, stream=True)
                response.raise_for_status()
                chunks, size = [], 0
                for chunk in response.iter_content(65536):
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise ValueError("Warning list exceeds size limit")
                    chunks.append(chunk)
                doc = json.loads(b"".join(chunks))
                if doc.get("type") != "cidr" or doc.get("category") != "known" or not isinstance(doc.get("list"), list):
                    raise ValueError("Unexpected warning list")
                parsed = [str(ipaddress.ip_network(x, strict=False)) for x in doc["list"]]
                if not parsed or len(parsed) > 20000:
                    raise ValueError("Invalid warning list size")
                old = cache[name] = {"checked_at": stamp, "version": doc.get("version"), "networks": parsed}
                fresh = True
            except (requests.RequestException, ValueError, TypeError, KeyError):
                pass
        if not old.get("networks"):
            statuses[name] = {"status": "unavailable", "url": url}
            continue
        statuses[name] = {"status": "current" if fresh else "stale", "checked_at": old.get("checked_at"),
                          "version": old.get("version"), "url": url}
        for value in old["networks"]:
            try:
                networks.append((ipaddress.ip_network(value, strict=False), name))
            except ValueError:
                continue
    matches = {}
    path = root / "collections/observables.jsonl"
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row.get("type") not in {"ipv4", "ipv6"}:
                continue
            try:
                address = ipaddress.ip_address(refang(row["indicator"]))
            except ValueError:
                continue
            names = sorted({name for network, name in networks if network.version == address.version and address in network})
            if names:
                matches[row["type"] + ":" + row["indicator"]] = names
    cache_dir.mkdir(parents=True, exist_ok=True)
    write_json_document(cache_path, cache)
    write_json_document(root / "collections/indicator-warnings.json", {
        "schema_version": 1, "generated_at": stamp,
        "scope": "Selected shared infrastructure lists, checked against retained IP addresses only. A match is context, not a benign verdict.",
        "sources": statuses, "items": matches,
    })
    return {"matches": len(matches), "sources": statuses}


if __name__ == "__main__":
    print(build(Path("public"), Path("_private/ransomware-cache/indicator-warnings")))
