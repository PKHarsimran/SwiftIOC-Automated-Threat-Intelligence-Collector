"""Evidence for the read-only observable browser, scoped to retained indicators."""
import ipaddress
import json
from collections import defaultdict
from urllib.parse import urlsplit

from .models import refang
from .provenance import source_provenance
from .writers import write_json_document


def malware_label(row):
    sources = row.source.split(",")
    context = row.context.strip()
    if "malwarebazaar_recent" in sources and context.startswith("MalwareBazaar:"):
        name, feed = context.partition(":")[2].strip(), "MalwareBazaar"
    elif sources == ["threatfox_export_json"] and context.lower() in {t.strip().lower() for t in row.tags.split(",")}:
        name, feed = context, "ThreatFox"
    else:
        return None
    if not name or name.lower().startswith(("unknown", "threatfox")) or name.lower() in {"n/a", "none", "malware"}:
        return None
    return name, feed


def relationships(rows):
    hosts = defaultdict(list)
    networks = defaultdict(dict)
    for row in rows:
        try:
            if row.type == "url":
                host = urlsplit(refang(row.indicator)).hostname
                if host:
                    hosts[host.lower().rstrip(".")].append(row.indicator)
            elif row.type in {"ipv4_cidr", "ipv6_cidr"}:
                net = ipaddress.ip_network(refang(row.indicator), strict=False)
                networks[net.version, net.prefixlen][int(net.network_address)] = row.indicator
        except ValueError:
            continue
    links = {}
    for row in rows:
        values = []
        if row.type == "domain":
            values = hosts.get(refang(row.indicator).lower().rstrip("."), [])
        elif row.type in {"ipv4", "ipv6"}:
            try:
                ip = ipaddress.ip_address(refang(row.indicator))
            except ValueError:
                continue
            for (version, prefix), ranges in networks.items():
                if version == ip.version:
                    shift = ip.max_prefixlen - prefix
                    match = ranges.get((int(ip) >> shift) << shift)
                    if match:
                        values.append(match)
        if values:
            links[f"{row.type}:{row.indicator}"] = sorted(values)
    return links


def write_observable_evidence(root, rows, previous, fresh, stamp, baseline, *, eligible_keys=None, source_coverage=None):
    current = {r.key(): r for r in rows if r.type != "cve"}
    prior = {r.key(): r for r in previous if r.type != "cve"}
    changes = []
    if baseline:
        for event, dataset, other in [("Entered", current, prior), ("Left", prior, current)]:
            for key in sorted(dataset.keys() - other.keys()):
                row = dataset[key]
                label = malware_label(row)
                reason = ("outside_main_feed" if eligible_keys is not None and key in eligible_keys else
                          "not_in_eligible_collection" if eligible_keys is not None else "unknown") if event == "Left" else "entered_main_feed"
                changes.append(dict(event=event, type=row.type, indicator=row.indicator,
                                        label=label[0] if label else "", feed=label[1] if label else "", last_seen=row.last_seen, source=row.source,
                                        membership_reason=reason))
    history_path = root / "iocs/observable-history.json"
    old = json.loads(history_path.read_text(encoding="utf-8")) if history_path.exists() else {}
    prior_history = old.get("items", {}) if old.get("generated_at") == baseline and baseline else {}
    history = {}
    for key, row in current.items():
        identity = f"{row.type}:{row.indicator}"
        receipts = prior_history.get(identity, {}) if key in prior else {}
        for source in fresh.get(key, ()):
            first = receipts.get(source, [stamp])[0]
            receipts[source] = [first, stamp]
        if receipts:
            history[identity] = receipts
    write_json_document(history_path, {"generated_at": stamp, "items": history,
        "source_coverage": source_coverage or {},
        "current_sources": {f"{kind}:{value}": sorted(set(fresh.get((kind, value), ())))
                            for kind, value in current if fresh.get((kind, value))}})
    additions = []
    for (kind, value), row in current.items():
        receipts = history.get(f"{kind}:{value}", {})
        first = {}
        for source, (seen, _) in receipts.items():
            for publisher in source_provenance(source)["reporting_groups"]:
                if not publisher.startswith("unmapped:"):
                    first[publisher] = min(first.get(publisher, seen), seen)
        if len(first) < 2:
            continue
        for publisher, seen in first.items():
            earlier = sorted((date, name) for name, date in first.items() if date < seen)
            if earlier:
                date, name = earlier[0]
                additions.append(dict(indicator=value, earlier=name, earlier_at=date, added=publisher, added_at=seen))
    additions.sort(key=lambda entry: entry["added_at"], reverse=True)
    write_json_document(root / "collections/publisher-additions.json", {
        "generated_at": stamp, "events": additions[:10],
        "tracking_since": min((dates[0] for feeds in history.values() for dates in feeds.values()), default=None),
    })
    relations = relationships(current.values())
    targets = {value for values in relations.values() for value in values}
    write_json_document(root / "collections/observable-evidence.json", {
        "generated_at": stamp, "previous_at": baseline, "changes": changes,
        "relationships": relations,
        "score_changes": {f"{kind}:{value}": {"before": prior[(kind, value)].score, "after": current[(kind, value)].score}
                          for kind, value in current.keys() & prior.keys()
                          if baseline and current[(kind, value)].score != prior[(kind, value)].score},
        "related_sources": {r.indicator: r.source for r in current.values() if r.indicator in targets},
        "labels": {f"{r.type}:{r.indicator}": label for r in current.values() if (label := malware_label(r))},
    })
