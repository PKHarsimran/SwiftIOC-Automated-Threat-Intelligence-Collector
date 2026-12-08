"""Build bounded, exact-host relationships across the current eligible collection."""
from collections import defaultdict
from urllib.parse import urlsplit

from .models import refang
from .writers import write_json_document

MAX_HOSTS = 10000
MAX_URLS_PER_HOST = 12


def build_host_relationships(rows, retained_keys, stamp):
    hosts = defaultdict(lambda: {"urls": {}, "indicators": {}})
    for row in rows:
        kind = row.type
        value = row.indicator
        try:
            if kind == "url":
                host = urlsplit(refang(value)).hostname
                if not host:
                    continue
            elif kind in {"domain", "ipv4", "ipv6"}:
                host = refang(value)
            else:
                continue
        except ValueError:
            continue
        host = host.lower().rstrip(".")
        if not host:
            continue
        item = {"indicator": value, "type": kind,
                "scope": "retained" if row.key() in retained_keys else "archive",
                "sources": row.source, "first_seen": row.first_seen, "last_seen": row.last_seen}
        bucket = "urls" if kind == "url" else "indicators"
        hosts[host][bucket][(kind, value)] = item
    # Prioritize retained records so the normal lookup remains useful if bounded.
    with_urls = [host for host in hosts if hosts[host]["urls"]]
    ordered = sorted(with_urls, key=lambda name: (not any(x["scope"] == "retained" for bucket in hosts[name].values()
                                                           for x in bucket.values()), name))
    output = {}
    for host in ordered[:MAX_HOSTS]:
        urls = sorted(hosts[host]["urls"].values(), key=lambda x: (x["scope"] != "retained", x["indicator"]))
        indicators = sorted(hosts[host]["indicators"].values(), key=lambda x: (x["scope"] != "retained", x["indicator"]))
        if not urls:
            continue
        output[host] = {"url_count": len(urls), "urls": urls[:MAX_URLS_PER_HOST], "indicators": indicators[:4]}
    return {"schema_version": 1, "generated_at": stamp,
            "scope": "Exact hostname relationships in the current eligible collection; archive entries may be carried forward. Not ownership or attribution evidence.",
            "hosts_total": len(with_urls), "host_limit": MAX_HOSTS, "hosts_truncated": len(with_urls) > MAX_HOSTS,
            "urls_per_host_limit": MAX_URLS_PER_HOST, "hosts": output}


def write_host_relationships(root, rows, retained_keys, stamp):
    result = build_host_relationships(rows, retained_keys, stamp)
    write_json_document(root / "collections/host-relationships.json", result)
    return result
