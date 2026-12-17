"""Build public HTML summaries from the same snapshot used by the dashboard."""
import json
import re
import sys
from html import escape
from pathlib import Path
from urllib.parse import quote

BASE = "https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/"
KEV = "known-exploited-vulnerabilities.html"
GROUPS = "ransomware-cves.html"


def build(root: Path) -> None:
    def read(name):
        path = root / name
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    vulnerabilities = read("collections/vulnerabilities.json")
    evidence = read("group_evidence.json")
    items = {item["cve_id"]: item for item in vulnerabilities.get("items", [])
             if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", item.get("cve_id", ""))}
    catalog = {key: item["reports"]["cisa_kev"] for key, item in items.items()
               if item.get("reports", {}).get("cisa_kev")}
    groups = {entry["cve_id"]: entry["groups"] for entry in evidence.get("cves", [])
              if entry.get("groups") and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", entry.get("cve_id", ""))}

    def report(key):
        kev = catalog.get(key, {})
        title = items.get(key, {}).get("title") or kev.get("title") or "Details pending"
        link = f"./#cve={key}" if key in items else f"https://nvd.nist.gov/vuln/detail/{key}"
        date = kev.get("date_added")
        note = "Added to CISA’s list " + escape(date) if date else ""
        links = [f'<a href="groups.html#group={quote(name, safe="")}&amp;view=cves">{escape(name)}</a>'
                 for name in sorted(groups.get(key, []))]
        related = '<p>Reported groups · ' + ', '.join(links) + '</p>' if links else ''
        return (f'<article><small>{note}</small><h2><a href="{link}">{key}</a></h2>'
                f'<p>{escape(title)}</p>{related}</article>')

    urls = ["", "groups.html", "splunk/"]
    for slug, title, description, keys, stamp, source in [
        (KEV, "Known Exploited Vulnerabilities · CISA KEV",
         "Browse the 30 latest additions to CISA’s Known Exploited Vulnerabilities catalog in SwiftIOC. Open a CVE for affected products and update guidance.",
         sorted(catalog, key=lambda k: (catalog[k].get("date_added") or "", k), reverse=True)[:30],
         vulnerabilities.get("generated_at"), '<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA catalog</a>'),
        (GROUPS, "Vulnerabilities linked to ransomware groups",
         "Explore CVEs reported by ransomware.live, see which groups are linked to each flaw and check for overlap with CISA’s known exploited vulnerabilities list.",
         sorted(groups, key=lambda k: (-len(groups[k]), k)), evidence.get("generated_at"),
         '<a href="https://www.ransomware.live/">ransomware.live</a>'),
    ]:
        if keys:
            urls.append(slug)
        robots = '' if keys else '<meta name="robots" content="noindex">'
        cards = '\n'.join(map(report, keys)) or '<p>Reports are unavailable in this snapshot.</p>'
        page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} | SwiftIOC</title><meta name="description" content="{description}">
<link rel="canonical" href="{BASE}{slug}">{robots}
<meta property="og:title" content="{title} | SwiftIOC"><meta property="og:url" content="{BASE}{slug}">
<meta property="og:description" content="{description}"><meta property="og:type" content="website">
<link rel="icon" href="assets/favicon.svg"><link rel="stylesheet" href="assets/reports.css?v=1"></head>
<body><nav><a href="./">SwiftIOC · Threat intelligence</a><a href="groups.html">Group explorer</a>
<a href="{GROUPS if slug == KEV else KEV}">{'Ransomware CVEs' if slug == KEV else 'Latest CISA additions'}</a></nav>
<main><small>{source} · Snapshot {escape((stamp or 'unavailable')[:10])}</small>
<h1>{title}</h1><p>{description}</p>
<p>Listing dates are collection milestones. A group link alone cannot confirm an attack or show that your system is affected.</p>
<section aria-label="Vulnerability reports">{cards}</section></main></body></html>"""
        (root / slug).write_text(page, encoding="utf-8")
    entries = ''.join(f'<url><loc>{BASE}{slug}</loc></url>\n' for slug in urls)
    (root / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + entries + '</urlset>\n', encoding="utf-8")


if __name__ == "__main__":
    build(Path(sys.argv[1]))
