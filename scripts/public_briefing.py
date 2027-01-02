"""Strict public release boundary. Never read the local collector's output."""
import json
import re
import shutil
from datetime import date, datetime, timedelta, timezone
from html import escape
from pathlib import Path
from string import Template

import requests

SOURCE = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
BASE = "https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/"
ROOT = Path(__file__).resolve().parents[1] / "briefing"


def authorize(policy):
    rule = policy.get("cisa_kev", {})
    if (any(rule.get(k) is not True for k in ("collect", "calculate", "publish_totals"))
            or rule.get("redistribute_records") is not False
            or rule.get("license") != "https://github.com/cisagov/kev-data/blob/main/LICENSE"):
        raise PermissionError("Missing CISA KEV publication approval")


def calculate(data):
    # Nothing from a source string other than a validated date may reach HTML.
    end = date.fromisoformat(data["dateReleased"][:10])
    records = data["vulnerabilities"]
    if not records or len(records) != data["count"]:
        raise ValueError("Incomplete catalog")
    seen = set()
    weeks = [0] * 8
    linked_weeks = [0] * 8
    products = [set() for _ in weeks]
    linked_products = [set() for _ in weeks]
    recent_products = set()
    recent = previous = known = recent_known = previous_known = 0
    for row in records:
        key = row["cveID"]
        age = (end - date.fromisoformat(row["dateAdded"])).days
        if key in seen or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", key) or age < 0:
            raise ValueError("Invalid catalog record")
        seen.add(key)
        linked = row["knownRansomwareCampaignUse"] == "Known"
        known += linked
        pair = (row.get("vendorProject"), row.get("product"))
        named = all(isinstance(value, str) and value.strip() for value in pair)
        if age < 30:
            if named:
                recent_products.add(pair)
            recent += 1
            recent_known += linked
        elif age < 60:
            previous += 1
            previous_known += linked
        if age < 56:
            if named:
                products[7 - age // 7].add(pair)
                if linked:
                    linked_products[7 - age // 7].add(pair)
            weeks[7 - age // 7] += 1
            linked_weeks[7 - age // 7] += linked
    bars = []
    for i, count in enumerate(weeks):
        start = end - timedelta(days=55 - i * 7)
        label = start.strftime("%b %d")
        height = round(100 * count / max(1, max(weeks)), 2)
        share = round(100 * linked_weeks[i] / max(1, count), 2)
        finish = (start + timedelta(days=6)).strftime("%b %d")
        tip = f"{label} – {finish} · {count} added · {linked_weeks[i]} linked to ransomware"
        bars.append(f'<button type="button" aria-label="{tip}" data-count="{count}" data-linked="{linked_weeks[i]}" data-products="{len(products[i])}" data-ransom-products="{len(linked_products[i])}" data-week="{tip}" data-from="{start}" data-until="{start + timedelta(days=6)}"><b>{count}</b>'
                    f'<span style="--height:{height}%"><i style="height:{share}%"></i></span>'
                    f'<small>{label}</small></button>')
    weekly_points = " ".join(f"{i * 15 + 3},{36 - round(32 * n / max(1, max(weeks)))}"
                             for i, n in enumerate(weeks))
    return dict(weekly_points=weekly_points, weekly_label=", ".join(map(str, weeks)),
                asof=end.isoformat(), total=f"{len(records):,}", recent=recent, previous=previous,
                product_count=len(recent_products),
                change=f"{recent - previous:+,}" if recent != previous else "No change",
                known=known, recent_known=recent_known, previous_known=previous_known,
                recent_share=round(100 * recent_known / recent, 1) if recent else 0,
                percent=round(100 * known / len(records), 1),
                release=end.strftime("%b %d, %Y"), chart="".join(bars))


def browser_reports(policy):
    config = policy.get("browser_only", {})
    if config.get("host_records") is not False or config.get("send_queries") is not False:
        raise PermissionError("Browser-only policy required")
    if config.get("rolling") != {
        "domains": "phishdestroy/destroylist/main/dns/active_domains.json",
        "domainStats": "phishdestroy/destroylist/main/dns/metrics.json",
        "hashes": "emth361h/honeypot-iocs/master/feeds/hashes.txt",
        "hashStats": "emth361h/honeypot-iocs/master/metadata.json",
        "tweetfeed": "0xDanielLopez/TweetFeed/master/week.csv",
        "talos": "Cisco-Talos/IOCs",
        "huntress": "huntresslabs/threat-intel",
        "scanner": "zenmorro/Scanner-List/main/blocklist.txt",
        "phishunt": "0xDanielLopez/phishunt-feed/main/feed.json",
    }:
        raise PermissionError("Unapproved rolling source")
    files = config["reports"]
    if len(files) != 12:
        raise ValueError("Review the coverage disclosure before changing the selection")
    for title, path, digest in files:
        if not (re.fullmatch(r"(?:infobloxopen/threat-intelligence/[a-f0-9]{40}/indicators/csv/[a-z0-9_]+\.csv"
                             r"|eset/malware-ioc/[a-f0-9]{40}/(?:[a-z0-9_]+/){1,2}samples\.sha256)", path)
                and re.fullmatch("[0-9a-f]{64}", digest)):
            raise ValueError("Unapproved report source")
    return files


def build(out, stats):
    out.mkdir(exist_ok=False)
    policy = json.loads((ROOT / "policy.json").read_text(encoding="utf-8-sig"))
    files = browser_reports(policy)
    rolling = json.dumps(policy["browser_only"]["rolling"])
    (out / "reports.js").write_text("window.reportFiles = " + json.dumps(files) + ";window.rolling = " + rolling + ";", encoding="utf-8")
    links = []
    for title, path, _ in files:
        org, repo, revision = path.split("/", 2)
        url = f"https://github.com/{org}/{repo}/blob/{revision}"
        links.append(f'<li><a href="{url}">{escape(title)}</a></li>')
    stats = dict(stats, report_links="".join(links), checked=datetime.now(timezone.utc).strftime("%b %d, %Y · %H:%M UTC"))
    stats["trend"] = Template((ROOT / "trend.html").read_text(encoding="utf-8")).substitute(stats)
    stats["explorer"] = Template((ROOT / "explorer.html").read_text(encoding="utf-8")).substitute(stats)
    stats["catalog"] = Template((ROOT / "catalog.html").read_text(encoding="utf-8")).substitute(stats)
    slugs = {"ioc.html": "ioc.html", "index.html": "", "groups.html": "groups.html", "policy.html": "policy.html"}
    for page, slug in slugs.items():
        template = Template((ROOT / page).read_text(encoding="utf-8-sig"))
        (out / page).write_text(template.substitute(base=BASE, slug=slug, **stats), encoding="utf-8")
    for asset in ("style.css", "orbit.svg", "land.js", "globe.js", "advisories.js", "lookup.js", "ioc.js", "eset-license.txt", "scanner-license.txt",
                  "domains-license.txt", "honeypot-license.txt", "huntress-license.txt", "withsecure-license.txt"):
        shutil.copyfile(ROOT / asset, out / asset)
    for old, target in (("ransomware-cves.html", "groups.html"), ("known-exploited-vulnerabilities.html", "./")):
        (out / old).write_text(f'<!doctype html><html lang="en"><title>SwiftIOC</title>'
                               f'<meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;url={target}">'
                               f'<a href="{target}">View the latest summary</a></html>', encoding="utf-8")
    urls = "".join(f"<url><loc>{BASE}{slug}</loc></url>" for slug in slugs.values())
    (out / "sitemap.xml").write_text(f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>',
                                     encoding="utf-8")


def main():
    authorize(json.loads((ROOT / "policy.json").read_text(encoding="utf-8-sig")))
    response = requests.get(SOURCE, timeout=(5, 25), allow_redirects=False)
    if response.status_code != 200 or len(response.content) > 12_000_000:
        raise ValueError("Unable to verify catalog")
    build(Path("_site"), calculate(response.json()))


if __name__ == "__main__":
    main()
