"""Match direct statements in public agency RSS. Never publish document text."""
import io
import json
import re
import subprocess
import sys
import time
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup, Tag
from defusedxml import ElementTree

PDF_VERSION = 2
FEEDS = {
    "CISA": "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml",
    "FBI": "https://www.ic3.gov/CSA/RSS",
}
ARCHIVES = {
    "CISA": "https://www.cisa.gov/news-events/cybersecurity-advisories",
    "FBI": "https://www.ic3.gov/CSA",
}
PATHS = {
    "CISA": re.compile(r"https://www\.cisa\.gov/news-events/cybersecurity-advisories/aa\d{2}-\d{3}[a-z]"),
    "FBI": re.compile(r"https://www\.ic3\.gov/CSA/20\d\d/\d{6}(?:[a-z]|-\d)?\.pdf"),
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
        (rf"^#StopRansomware:\s*({NAME})$", "Ransomware group"),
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


def pdf_lists(text, name, kind):
    """Only adjacent, same-page bullet lists with a named exploitation claim."""
    blocks = re.split(r"(?m)^[ \t]*[\uf0a7▪•][ \t]+", text)
    hits = set()
    for i, block in enumerate(blocks[:-1]):
        lead = " ".join(block.split())
        if not lead.endswith(":"):
            continue
        lead = " ".join(re.split(r"(?<=[.!?])\s+", lead)[-2:])
        lines = []
        for bullet in blocks[i+1:i+21]:
            line = " ".join(bullet.split())
            if not CVE.match(line):
                break
            lines.append(line)
        if lines:
            hits.update(evidence(lead, name, kind, lines))
        # Nested lists in joint advisories put the named actor above a
        # techniques list. Accept only the explicit exploitation subsection.
        if kind != "Ransomware group" or DOUBT.search(lead) or not re.search(
                r"\b" + re.escape(name) + r" (?:threat )?actors are known to make use of common techniques, such as:$",
                lead, re.I):
            continue
        for bullet in blocks[i+1:i+5]:
            parts = re.split(r"(?m)^[ \t]*o[ \t]+", bullet)
            heading = " ".join(parts[0].split())
            if re.fullmatch(r"Phishing campaigns [^.!?]{1,120}\.", heading, re.I):
                continue
            if re.fullmatch(r"Exploitation of unpatched software vulnerabilities (?:\[T1190\] )?"
                            r"through Common Vulnerabilities and Exposures \(CVEs\) such as:", heading, re.I):
                for part in parts[1:21]:
                    line = " ".join(part.split())
                    match = re.match(r"(?:\(Updated[^)]{1,32}\) )?[\w .-]{1,65} vulnerability (CVE-\d{4}-\d{4,19})\b", line)
                    if not match or DOUBT.search(line.split(" [CWE")[0]):
                        break
                    hits.add(match[1])
            break
    return hits


def pdf_matches(pages, name, kind):
    if not pages or not re.search(r"TLP\s*:\s*(?:CLEAR|WHITE)\b", pages[0], re.I) or any(RESTRICTED.search(p) for p in pages):
        return {}
    hits = {}
    for page, text in enumerate(pages, 1):
        text = re.sub(r"\bCVE[-‐‑]\s*(\d{4})[-‐‑]\s*(\d{4,19})\b", r"CVE-\1-\2", text)
        for key in pdf_lists(text, name, kind):
            hits.setdefault(key, page)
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
        if r.status_code in (403, 429, 503):
            raise PermissionError("Pause this source until the next run")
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
                or ("archive" in item and item["archive"] is not True)
                or ("reader" in item and (source != "FBI" or type(item["reader"]) is not int
                                          or not 1 <= item["reader"] <= PDF_VERSION))
                or set(item) - {"archive", "reader"} != {"agency", "kind", "name", "checked", "matches"}
                or date.fromisoformat(item["checked"]).isoformat() != item["checked"]
                or not isinstance(item["matches"], dict) or len(item["matches"]) > 100
                or any(not CVE.fullmatch(key) or type(page) is not int or
                       not (1 <= page <= 80 if source == "FBI" else page == 0)
                       for key, page in item["matches"].items())):
            raise ValueError("Invalid advisory reference")


def import_replay(reports):
    """Carry forward the three v2 checks already performed, only on their exact legacy records."""
    replay = json.loads(Path(__file__).with_name("pdf_replay_v2.json").read_text(encoding="utf8"))
    for path, (name, checked, matches) in replay["results"].items():
        item = reports.get(ARCHIVES["FBI"] + "/" + path)
        if (item and item["name"] == name and item["checked"] == checked
                and not item["matches"] and "reader" not in item):
            item.update(reader=replay["version"], checked=replay["checked"], matches=matches)
            print(f"Reused PDF check for {name}: {len(matches)} references")
    validate(reports)


def reviewed_pdfs():
    # Read the local reviewed list, never a downloaded JavaScript asset.
    code = """const {advisoryTopics}=require('./briefing/advisories.js');
    console.log(JSON.stringify(advisoryTopics().map(t=>[t.url,t.name,t.kind])));"""
    result = subprocess.run(["node", "-e", code], capture_output=True, check=True, timeout=5)
    return {url: (name.split(" (")[0].removesuffix(" Group"),
                  "Malware" if kind == "Malware" else "Ransomware group")
            for url, name, kind in json.loads(result.stdout) if PATHS["FBI"].fullmatch(url)}


class AgencyReader:
    def __init__(self, agency):
        self.rules = RobotFileParser()
        self.rules.parse(read("https://" + urlsplit(FEEDS[agency]).netloc + "/robots.txt", 100000).decode().splitlines())
        self.delay = max(1, int(self.rules.crawl_delay(AGENT) or 0))
        if self.delay > 60 or self.rules.request_rate(AGENT):
            raise ValueError("Unsupported access interval")
        self.ready = 0.0
        self.pdfs = 0
        self.seen = set()
        self.attempted = set()

    def get(self, url, limit):
        if not self.rules.can_fetch(AGENT, url):
            raise ValueError("Access denied")
        if self.ready > time.monotonic():
            time.sleep(max(0, self.ready - time.monotonic()))
        try:
            return read(url, limit)
        finally:
            self.ready = time.monotonic() + self.delay

    def pdf(self, url, name, kind):
        self.attempted.add(url)
        self.pdfs += 1
        data = self.get(url, 12000000)
        if not data.startswith(b"%PDF-"):
            raise ValueError("Expected PDF")
        result = subprocess.run([sys.executable, __file__, "--pdf", name, kind], input=data,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=18, check=True)
        return json.loads(result.stdout)


def scan(agency, reports, today, reader=None):
    reader = reader or AgencyReader(agency)
    items = ElementTree.fromstring(reader.get(FEEDS[agency], 6000000), forbid_dtd=True).findall("./channel/item")
    if not items:
        raise ValueError("Empty RSS")
    for item in items[:30]:
        url = (item.findtext("link") or "").strip()
        if not PATHS[agency].fullmatch(url):
            continue
        reader.seen.add(url)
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
            if reader.pdfs >= 3 or not reader.rules.can_fetch(AGENT, url):
                continue
            try:
                hits = reader.pdf(url, name, kind)
            except (ValueError, requests.RequestException, subprocess.SubprocessError):
                print("::warning::Skipped unavailable FBI document")
                continue
        reports[url] = dict(agency=agency, name=name, kind=kind, checked=today.isoformat(), matches=hits)
        if agency == "FBI":
            reports[url]["reader"] = PDF_VERSION
    print(f"{agency}: checked {len(items)} RSS entries, requested {reader.pdfs} PDFs")


def validate_progress(progress):
    if not isinstance(progress, dict) or set(progress) - set(ARCHIVES):
        raise ValueError("Bad archive state")
    for agency, state in progress.items():
        if not isinstance(state, dict) or set(state) - {"day", "year", "pages", "pending", "failures", "queue"}:
            raise ValueError("Bad archive cursor")
        if date.fromisoformat(state["day"]).isoformat() != state["day"]:
            raise ValueError("Bad archive day")
        year = state.get("year", 2020)
        if type(year) is not int or not 2020 <= year <= 2099:
            raise ValueError("Bad year")
        pages = state.get("pages", {"ransomware": 0, "malware": 0})
        if (not isinstance(pages, dict) or set(pages) != {"ransomware", "malware"}
                or any(type(p) is not int or not -1 <= p <= 1000 for p in pages.values())):
            raise ValueError("Bad archive pages")
        queue = state.get("queue", {})
        if not isinstance(queue, dict) or len(queue) > 200 or (queue and agency != "FBI"):
            raise ValueError("Invalid PDF queue")
        for url, pair in queue.items():
            if (not PATHS["FBI"].fullmatch(url) or f"/CSA/{year}/" not in url or not isinstance(pair, list)
                    or len(pair) != 2 or not re.fullmatch(NAME, pair[0]) or pair[1] not in ("Malware", "Ransomware group")):
                raise ValueError("Invalid PDF candidate")
        pending = state.get("pending", [])
        failures = state.get("failures", {})
        if (not isinstance(pending, list) or len(pending) > 100 or not isinstance(failures, dict)
                or any(not PATHS[agency].fullmatch(url) for url in [*pending, *failures])
                or any(type(n) is not int or not 1 <= n <= 3 for n in failures.values())):
            raise ValueError("Bad archive links")


def backfill(agency, reader, reports, progress, today, manual=None):
    """Spend at most two CISA archive requests and three spare FBI PDF slots per UTC day."""
    state = progress.setdefault(agency, {})
    if state.get("day", "") >= today.isoformat():
        return
    state["day"] = today.isoformat()
    base = ARCHIVES[agency]
    reviewed = Path("briefing/advisories.js").read_text(encoding="utf8")
    reviewed_ids = set(re.findall(r"AA\d{2}-\d{3}[A-Z]", reviewed))
    done = set(reports) | reader.seen
    failures = state.setdefault("failures", {})

    def fetch_document(url, *args):
        try:
            data = reader.pdf(url, *args) if agency == "FBI" else reader.get(url, 6000000)
        except (ValueError, requests.RequestException, subprocess.SubprocessError):
            failures[url] = failures.get(url, 0) + 1
            raise
        failures.pop(url, None)
        return data

    def eligible(url):
        return (PATHS[agency].fullmatch(url) and url not in done and url not in reviewed and failures.get(url, 0) < 3
                and url.rsplit("/", 1)[1].upper() not in reviewed_ids and reader.rules.can_fetch(AGENT, url))

    def record(url, name, kind, hits):
        reports[url] = dict(agency=agency, name=name, kind=kind, checked=state["day"], matches=hits, archive=True)
        if agency == "FBI":
            reports[url]["reader"] = PDF_VERSION
        done.add(url)
        print(f"{agency} archive: checked {url.rsplit('/', 1)[1]}, {len(hits)} direct matches")

    if agency == "FBI":
        # Current RSS gets first use of the shared budget. Revisit at most
        # two older documents, leaving room for the ordinary archive walk.
        candidates = {url: (item["name"], item["kind"]) for url, item in reports.items()
                      if item["agency"] == "FBI" and item.get("reader", 1) < PDF_VERSION}
        candidates.update({url: pair for url, pair in (manual or {}).items() if url not in reports})
        remaining = 2
        for url, (name, kind) in candidates.items():
            if reader.pdfs >= 3 or not remaining:
                break
            if (not PATHS["FBI"].fullmatch(url) or url in reader.attempted
                    or failures.get(url, 0) >= 3 or not reader.rules.can_fetch(AGENT, url)):
                continue
            old = reports.get(url)
            hits = fetch_document(url, name, kind)
            record(url, name, kind, hits)
            if old and not old.get("archive"):
                reports[url].pop("archive")
            remaining -= 1
        year = state.setdefault("year", today.year - 1)
        if year < 2021 or reader.pdfs == 3:
            return
        queue = state.setdefault("queue", {})
        if not queue:
            index = f"{base}/{year}"
            doc = BeautifulSoup(reader.get(index, 3000000), "html.parser")
            links = doc.select(f'a[href^="/CSA/{year}/"]')
            if not links:
                raise ValueError("Unexpected FBI archive")
            for a in links:
                url = urljoin(index, str(a["href"]))
                title = a.get_text(" ", strip=True)
                found = subject(title)
                if found and not RESTRICTED.search(title) and eligible(url):
                    queue[url] = list(found)
        for url in list(queue):
            if eligible(url):
                if reader.pdfs >= 3:
                    return
                name, kind = queue[url]
                record(url, name, kind, fetch_document(url, name, kind))
            del queue[url]
        state["year"] = year - 1
        print(f"FBI archive: finished eligible entries for {year}")
        return

    pending = state.setdefault("pending", [])
    for _ in range(2):
        if not cisa_step(reader, state, pending, eligible, fetch_document, record):
            break


def cisa_step(reader, state, pending, eligible, fetch_document, record):
    base = ARCHIVES["CISA"]
    while pending:
        url = pending[0]
        if not eligible(url):
            pending.pop(0)
            continue
        doc = BeautifulSoup(fetch_document(url), "html.parser")
        if not doc.title or not doc.main:
            pending.pop(0)
            raise ValueError("Unexpected CISA advisory")
        found = subject(doc.title.get_text(strip=True).split("|")[0].strip())
        if found and not RESTRICTED.search(doc.get_text(" ", strip=True)):
            name, kind = found
            record(url, name, kind, cisa_matches(str(doc.main), name, kind))
        pending.pop(0)
        return True
    pages = state.setdefault("pages", {"ransomware": 0, "malware": 0})
    remaining = [key for key in ("ransomware", "malware") if pages[key] >= 0]
    if not remaining:
        return
    query = min(remaining, key=lambda key: pages[key])
    page = pages[query]
    index = f"{base}?search_api_fulltext={query}&page={page}"
    doc = BeautifulSoup(reader.get(index, 3000000), "html.parser")
    links = doc.select("main a[href]")
    if not any("/news-events/" in str(a["href"]) for a in links):
        raise ValueError("Unexpected CISA archive")
    for a in links:
        url = urljoin(index, str(a["href"]))
        title = a.get_text(" ", strip=True)
        if subject(title) and not RESTRICTED.search(title) and eligible(url) and url not in pending:
            pending.append(url)
    more = any(re.search(r"[?&]page=" + str(page + 1) + r"(&|$)", str(a["href"])) for a in links)
    pages[query] = page + 1 if more else -1
    print(f"CISA archive: {query} index {page}, {len(pending)} eligible advisories queued")
    return True


def main():
    policy = json.loads(Path("briefing/policy.json").read_text(encoding="utf-8-sig"))
    if policy.get("federal_rss") != FEEDS or policy.get("federal_archive") != ARCHIVES:
        raise PermissionError("Advisory feeds not approved")
    saved = json.loads(read(STATE, 2000000, missing=True))
    previous = saved["reports"]
    progress = saved.get("archive", {})
    validate_progress(progress)
    validate(previous)
    import_replay(previous)
    today = datetime.now(timezone.utc).date()
    for agency in FEEDS:
        updated = previous.copy()
        try:
            reader = AgencyReader(agency)
            scan(agency, updated, today, reader)
            validate(updated)
        except (requests.RequestException, ValueError, TypeError, KeyError, PermissionError, ElementTree.ParseError) as exc:
            print(f"::warning::{agency} check unavailable ({type(exc).__name__}). Keeping previous matches.")
        else:
            previous = updated
            try:
                backfill(agency, reader, previous, progress, today, reviewed_pdfs() if agency == "FBI" else None)
            except (PermissionError, ValueError, requests.RequestException, subprocess.SubprocessError) as exc:
                print(f"::warning::{agency} archive paused ({type(exc).__name__}).")
    validate(previous)
    validate_progress(progress)
    rows = [[item["agency"], item["name"], item["kind"], url, key, page, item.get("archive", False)]
            for url, item in sorted(previous.items()) for key, page in sorted(item["matches"].items())]
    out = Path("_site")
    (out / "federal-links.json").write_text(json.dumps({"reports": previous, "archive": progress}), encoding="utf-8")
    with (out / "advisories.js").open("a", encoding="utf-8") as asset:
        asset.write("\nconst federalIndex=" + json.dumps(rows, separators=(",", ":")) + ";\n")
    print(f"Indexed {len(rows)} federal advisory references")


if __name__ == "__main__":
    if sys.argv[1:] and sys.argv[1] == "--pdf":
        read_pdf()
    else:
        main()
