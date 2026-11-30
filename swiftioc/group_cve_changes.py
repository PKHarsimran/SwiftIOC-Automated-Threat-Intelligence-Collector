"""Compare published, group-linked CVE evidence without additional provider requests."""
import json
from pathlib import Path

from .writers import write_json_document


def read(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def affected_values(entries):
    values = set()
    for part in entries:
        product = " / ".join(filter(None, [part.get("vendor"), part.get("product"), part.get("packageURL")]))
        for version in part.get("versions") or [{}]:
            value = " ".join(filter(None, [product, version.get("status"), version.get("version"),
                                           "< " + version["lessThan"] if version.get("lessThan") else "",
                                           "≤ " + version["lessThanOrEqual"] if version.get("lessThanOrEqual") else ""]))
            if value:
                values.add(value)
    return sorted(values)


def compare(root):
    path = root / "iocs/group-cve-changes.json"
    previous = read(path).get("items", {})
    collection = read(root / "collections/vulnerabilities.json")
    groups = read(root / "group_evidence.json")
    signals = read(root / "cve_signals.json")
    if not collection.get("generated_at") or not groups.get("cves"):
        return
    retained = {r["cve_id"]: r for r in collection["items"]}
    items = {}
    for group_row in groups["cves"]:
        cve = group_row["cve_id"]
        old = previous.get(cve, {})
        facts = dict(old.get("facts", {}))
        changes = dict(old.get("changes", {}))
        signal = signals.get("items", {}).get(cve, {})
        detail = signal.get("official_cve", {})
        candidates = []
        if cve in retained:
            kev = retained[cve].get("reports", {}).get("cisa_kev")
            candidates.append(("KEV evidence in retained record", bool(kev), collection["generated_at"]))
        if "probability" in signal.get("epss", {}):
            candidates.append(("EPSS forecast", signal["epss"]["probability"], signals.get("generated_at")))
        if detail.get("affected") and detail.get("checked_at"):
            statements = affected_values(detail["affected"])
            if statements:
                candidates.append(("Official affected-product statements", statements, detail["checked_at"]))
        for name, value, date in candidates:
            if not date:
                continue
            before = facts.get(name)
            current = {"value": value, "checked": date}
            if before and before["value"] != value and date > before["checked"]:
                changes[name] = {"before": before, "after": current}
            if not before or date >= before["checked"]:
                facts[name] = current
        items[cve] = {"facts": facts, "changes": changes}
    write_json_document(path, {"generated_at": collection["generated_at"], "items": items})


if __name__ == "__main__":
    compare(Path("public"))
