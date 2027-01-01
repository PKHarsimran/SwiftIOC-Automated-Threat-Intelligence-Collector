"""Match direct statements in public agency RSS. Never publish document text."""
import io
import json
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup, Tag
from defusedxml import ElementTree

FEEDS = {
    "CISA": "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
    "FBI": "https://www.ic3.gov/CSA/RSS",
}
PATHS = {
    "CISA": re.compile(r"https://www\.cisa\.gov/news-events/cybersecurity-advisories/aa\d{2}-\d{3}[a-z]"),
    "FBI": re.compile(r"https://www\.ic3\.gov/CSA/20\d\d/\d{6}[a-z]?\.pdf"),
}
STATE = "https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/federal-links.json"
AGENT = "SwiftIOC/1.0 (+https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/)"
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,19}\b")
NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{1,31}(?: [A-Za-z0-9][A-Za-z0-9._-]{0,19}){0,2}"
RESTRICTED = re.compile(r"TLP\s*:\s*(?!CLEAR\b|WHITE\b)\w+|not for (?:public )?(?:release|distribution)|do not distribute", re.I)
DOUBT = re.compile(r"\b(?:not|never|no|possibly|potential\w*|may|might|could|suspect\w*|attempt\w*|unconfirmed|unverified|alleg\w*|likely|except|unrelated|recommend\w*|patch(?:ing)?|mitigat\w*)\b", re.I)


def subject(title):
    title = " ".join(title.split())
    for pattern, kind in [
        (rf"^#StopRansomware:\s*({NAME}) Ransomware\b", "Ransomware group"),
        (rf"^({NAME}) Ransomware(?: Group)?$", "Ransomware group"),
        (rf"^(?:.*?associated with |.*?delivery of |.*?use of |.*?deploying )?({NAME}) Malware\b", "Malware"),
    ]:
        match = re.match(pattern, title, re.I)
        if match:
            return match[1], kind
    return None


def evidence(text, name, kind, following=()):
    text = " ".join(text.split())
    if len(text) > 1200 or DOUBT.search(text):
        return set()
    actor = re.escape(name) + r"(?: ransomware)?(?: threat)? (?:actors|affiliates|group|operators)"
    if kind == "Malware":
        actor = re.escape(name) + r"(?: malware)?(?: actors)?"
    actor = r"\b" + actor + r"\b"
    direct = actor + r" (?:has |have )?(?:exploited|exploits|exploiting|leveraged) (?:the vulnerability )?(CVE-\d{4}-\d{4,19})\b"
    delivery = r"\b(?:exploited|exploiting) (CVE-\d{4}-\d{4,19}) to (?:deploy|deliver|install) " + re.escape(name) + r"\b"
    hits = set(re.findall(direct, text, re.I))
    if kind == "Malware":
        hits.update(re.findall(delivery, text, re.I))
    # Only an observed action immediately introducing a CVE list qualifies.
    observed = re.search(r"\bobserved " + actor + r" (?:exploiting|obtaining initial access)\b", text, re.I)
    introduced = re.search(r"\bexploit(?:ing|s based on)? the following (?:known )?(?:common vulnerabilities and exposures|vulnerabilities)\b[^:]{0,160}:$", text, re.I)
    # Require the same named actor in the list introduction. A short FBI
    # follow-up is allowed only after an explicit observation of exploitation.
    sentences = re.split(r"(?<=[.!?])\s+", text)
    lead = sentences[-1]
    named = re.search(actor + r" (?:exploiting|use\b[^.!?]{0,450} to exploit) the following", lead, re.I)
    follow_up = (len(sentences) >= 2 and lead.startswith("The FBI observed exploits based on the following ")
                 and re.search(r"observed " + actor + r" obtaining initial access .*exploitation of", sentences[-2], re.I))
    if observed and introduced and observed.start() < introduced.start() and (named or follow_up):
        for line in following:
            if not DOUBT.search(line) and (match := CVE.match(line.strip())):
                hits.add(match[0])
    return {key.upper() for key in hits}


def cisa_matches(html, name, kind):
    doc = BeautifulSoup(html, "html.parser")
    if RESTRICTED.search(doc.get_text(" ", strip=True)):
        return {}
    result = {}
    for p in doc.find_all("p"):
        following = p.find_next_sibling()
        lines = []
        if isinstance(following, Tag) and following.name in ("ol", "ul"):
            lines = [li.get_text(" ", strip=True) for li in following.find_all("li", recursive=False)]
        for key in evidence(p.get_text(" ", strip=True), name, kind, lines):
            result[key] = 0
    return result


def pdf_matches(pages, name, kind):
    if not pages or not re.search(r"TLP\s*:\s*(?:CLEAR|WHITE)\b", pages[0], re.I) or any(RESTRICTED.search(p) for p in pages):
        return {}
    hits = {}
    for page, text in enumerate(pages, 1):
        for sentence in re.split(r"(?<=[.!?])\s+", " ".join(text.split())):
            for key in evidence(sentence, name, kind):
                hits.setdefault(key, page)
    return hits


def read_pdf():
    if sys.platform == "linux":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024**2, 768 * 1024**2))
    from pypdf import PdfReader
    doc = PdfReader(io.BytesIO(sys.stdin.buffer.read(12000001)))
    if doc.is_encrypted or len(doc.pages) > 80:
        raise ValueError("Unsupported document")
    pages = [page.extract_text() for page in doc.pages]
    print(json.dumps(pdf_matches(pages, sys.argv[2], sys.argv[3])))


def read(url, limit, missing=False):
    with requests.get(url, timeout=(5, 15), headers={"User-Agent": AGENT},
                      stream=True, allow_redirects=False) as r:
        if missing and r.status_code == 404:
            return b'{"reports":{}}'
        if r.status_code != 200:
            raise ValueError("Unavailable source")
        data = bytearray()
        for chunk in r.iter_content(65536):
            if len(data) + len(chunk) > limit:
                raise ValueError("Large response")
            data.extend(chunk)
        return bytes(data)


def validate(reports):
    if not isinstance(reports, dict) or len(reports) > 3000:
        raise ValueError("Invalid advisory history")
    for url, item in reports.items():
        source = item["agency"]
        if (source not in PATHS or not PATHS[source].fullmatch(url) or not re.fullmatch(NAME, item["name"])
                or item["kind"] not in ("Malware", "Ransomware group")
                or set(item) != {"agency", "kind", "name", "checked", "matches"}
                or date.fromisoformat(item["checked"]).isoformat() != item["checked"]
                or not isinstance(item["matches"], dict) or len(item["matches"]) > 100
                or any(not CVE.fullmatch(key) or type(page) is not int or
                       not (1 <= page <= 80 if source == "FBI" else page == 0)
                       for key, page in item["matches"].items())):
            raise ValueError("Invalid advisory reference")


def scan(agency, reports, today):
    feed = FEEDS[agency]
    rules = RobotFileParser()
    rules.parse(read("https://" + urlsplit(feed).netloc + "/robots.txt", 100000).decode().splitlines())
    if not rules.can_fetch(AGENT, feed):
        raise ValueError("Feed access denied")
    items = ElementTree.fromstring(read(feed, 6000000), forbid_dtd=True).findall("./channel/item")
    if not items:
        raise ValueError("Empty RSS")
    fetched = 0
    for item in items[:30]:
        url = (item.findtext("link") or "").strip()
        if not PATHS[agency].fullmatch(url):
            continue
        title = item.findtext("title") or ""
        found = subject(title)
        if not found or RESTRICTED.search(title):
            reports.pop(url, None)
            continue
        name, kind = found
        if agency == "CISA":
            hits = cisa_matches(item.findtext("description") or "", name, kind)
        else:
            old = reports.get(url)
            if old and old["name"] == name and (today - date.fromisoformat(old["checked"])).days < 7:
                continue
            if fetched >= 3 or not rules.can_fetch(AGENT, url):
                continue
            fetched += 1
            try:
                data = read(url, 12000000)
                if not data.startswith(b"%PDF-"):
                    raise ValueError("Expected PDF")
                result = subprocess.run([sys.executable, __file__, "--pdf", name, kind], input=data,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=18, check=True)
                hits = json.loads(result.stdout)
            except (ValueError, requests.RequestException, subprocess.SubprocessError):
                print("::warning::Skipped unavailable FBI document")
                continue
        reports[url] = dict(agency=agency, name=name, kind=kind, checked=today.isoformat(), matches=hits)
    print(f"{agency}: checked {len(items)} RSS entries, requested {fetched} PDFs")


def main():
    policy = json.loads(Path("briefing/policy.json").read_text(encoding="utf-8-sig"))
    if policy.get("federal_rss") != FEEDS:
        raise PermissionError("Advisory feeds not approved")
    previous = json.loads(read(STATE, 2000000, missing=True))["reports"]
    validate(previous)
    today = datetime.now(timezone.utc).date()
    for agency in FEEDS:
        updated = previous.copy()
        try:
            scan(agency, updated, today)
            validate(updated)
        except (requests.RequestException, ValueError, TypeError, KeyError, ElementTree.ParseError) as exc:
            print(f"::warning::{agency} check unavailable ({type(exc).__name__}). Keeping previous matches.")
        else:
            previous = updated
    rows = [[item["agency"], item["name"], item["kind"], url, key, page]
            for url, item in sorted(previous.items()) for key, page in sorted(item["matches"].items())]
    out = Path("_site")
    (out / "federal-links.json").write_text(json.dumps({"reports": previous}), encoding="utf-8")
    with (out / "advisories.js").open("a", encoding="utf-8") as asset:
        asset.write("\nconst federalIndex=" + json.dumps(rows, separators=(",", ":")) + ";\n")
    print(f"Indexed {len(rows)} federal advisory references")


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "--pdf":
        read_pdf()
    else:
        main()
