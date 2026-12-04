"""Collect bounded, source-linked advisory context for existing CVEs."""
import json
import os
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import requests

from .writers import write_json_document

CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
CERT_URL = "https://cert.europa.eu/publications/security-advisories/"


class AdvisoryLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.current = None
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if re.fullmatch(r"/publications/security-advisories/\d{4}-\d+/?", href):
                self.current = [href, ""]

    def handle_data(self, data):
        if self.current is not None:
            self.current[1] += data

    def handle_endtag(self, tag):
        if tag == "a" and self.current:
            self.links.append(self.current)
            self.current = None


def build(root):
    signals = json.loads((root / "cve_signals.json").read_text(encoding="utf8"))
    wanted = set(signals["items"])
    previous_path = root / "iocs/advisory-context.json"
    try:
        previous = json.loads(previous_path.read_text(encoding="utf8"))
    except (OSError, ValueError):
        previous = {}
    stamp = datetime.now(timezone.utc).isoformat()
    output = {"generated_at": stamp, "items": {}, "providers": {}}
    with requests.Session() as session:
        session.headers["User-Agent"] = "SwiftIOC advisory collector"
        try:
            token = os.environ.get("GH_ADVISORY_TOKEN")
            headers = {"Accept": "application/vnd.github+json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            response = session.get("https://api.github.com/advisories",
                                   params={"type": "reviewed", "per_page": 100},
                                   headers=headers, timeout=20)
            response.raise_for_status()
            for advisory in response.json():
                cve = advisory.get("cve_id")
                if cve not in wanted:
                    continue
                packages = [{"ecosystem": x.get("package", {}).get("ecosystem"),
                             "name": x.get("package", {}).get("name"),
                             "affected": x.get("vulnerable_version_range"),
                             "fixed": x.get("first_patched_version", {}).get("identifier") if isinstance(x.get("first_patched_version"), dict) else x.get("first_patched_version")}
                            for x in advisory.get("vulnerabilities", [])[:10]]
                output["items"].setdefault(cve, {})["github"] = {
                    "url": advisory["html_url"], "updated_at": advisory.get("updated_at"),
                    "packages": packages, "checked_at": stamp}
            output["providers"]["github"] = {"status": "ok", "scope": "latest 100 reviewed advisories"}
        except (requests.RequestException, ValueError, KeyError):
            output["providers"]["github"] = {"status": "unavailable"}
        try:
            response = session.get(CERT_URL, timeout=20)
            response.raise_for_status()
            parser = AdvisoryLinks()
            parser.feed(response.text)
            for href, title in parser.links:
                for cve in set(CVE.findall(title)) & wanted:
                    output["items"].setdefault(cve, {}).setdefault("cert_eu", []).append({
                        "url": "https://cert.europa.eu" + href,
                        "title": title.strip()[:300], "checked_at": stamp})
            output["providers"]["cert_eu"] = {"status": "ok", "scope": "current advisory index"}
        except (requests.RequestException, ValueError):
            output["providers"]["cert_eu"] = {"status": "unavailable"}
    # Preserve previously observed advisory links outside the latest page.
    # The checked_at timestamp remains the date of the original observation.
    for cve, fields in previous.get("items", {}).items():
        if cve not in wanted:
            continue
        for name in ("github", "cert_eu"):
            if name in fields and name not in output["items"].get(cve, {}):
                output["items"].setdefault(cve, {})[name] = fields[name]
    write_json_document(previous_path, output)
    print("Advisory matches:", len(output["items"]), output["providers"])


if __name__ == "__main__":
    build(Path("public"))
