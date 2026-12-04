"""Bounded observation history, derived locally without provider requests."""
import json
from datetime import datetime, timedelta, timezone


def update_history(data: dict, previous: dict | None, now: str | None = None, *, provider_refreshed: bool = True) -> None:
    stamp = now or datetime.now(timezone.utc).isoformat()
    provider_stamp = data.get("generated_at") or stamp
    provider_date = datetime.fromisoformat(provider_stamp)
    old = (previous or {}).get("evidence_history", {})
    observations = dict(old.get("observations", {}))
    current = {}
    for kind, field in (("iocs", "indicator"), ("cves", "cve_id")):
        for record in data.get(kind, []):
            for group in record.get("groups", []):
                item = {"group": group, "kind": kind, "value": record[field],
                        "type": record.get("type", "cve"), "matched": record.get("in_swiftioc", False)}
                current[json.dumps([group, kind, item["type"], item["value"]], ensure_ascii=False)] = item
    for group in data.get("groups", []):
        for technique in group.get("ttps", []):
            item = {"group": group["name"], "kind": "ttps", "type": "technique", "value": technique, "matched": False}
            current[json.dumps([group["name"], "ttps", "technique", technique], ensure_ascii=False)] = item
    events = list(old.get("events", []))
    for key, item in current.items():
        prior = observations.get(key)
        if provider_refreshed and old and (not prior or not prior.get("present")):
            events.append({**item, "at": provider_stamp, "action": "returned" if prior else "added"})
        if prior and item["matched"] and not prior.get("matched"):
            events.append({**item, "at": stamp, "action": "matched"})
        first = prior["first_observed"] if prior else provider_stamp
        # Repair legacy receipts advanced by cache-only membership checks.
        if datetime.fromisoformat(first) > provider_date:
            first = provider_stamp
        observations[key] = {**item, "first_observed": first,
                             "last_observed": provider_stamp, "provider_confirmed_at": provider_stamp,
                             "last_match_checked_at": stamp, "present": True}
    for key, prior in list(observations.items()):
        if provider_refreshed and key not in current and prior.get("present"):
            events.append({**prior, "at": provider_stamp, "action": "removed"})
            observations[key] = {**prior, "present": False}
    cutoff = datetime.fromisoformat(stamp) - timedelta(days=90)
    events = [event for event in events if datetime.fromisoformat(event["at"]) >= cutoff
              and (event["action"] == "matched" or datetime.fromisoformat(event["at"]) <= provider_date)]
    observations = {key: item for key, item in observations.items()
                    if item["present"] or datetime.fromisoformat(item["last_observed"]) >= cutoff}
    data["evidence_history"] = {"started_at": old.get("started_at", stamp), "checked_at": stamp,
                                "provider_confirmed_at": provider_stamp, "local_match_checked_at": stamp,
                                "retention_days": 90, "event_limit": 5000,
                                "truncated": len(events) > 5000 or old.get("truncated", False),
                                "observations": observations, "events": events[-5000:]}
