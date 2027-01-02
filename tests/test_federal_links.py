from datetime import date
from types import SimpleNamespace

import pytest

from scripts import federal_links as f


def test_direct_claims_and_boundaries():
    assert f.subject("#StopRansomware: Example Ransomware") == ("Example", "Ransomware group")
    assert f.subject("Example Malware Using Social Engineering") == ("Example", "Malware")
    assert not f.subject("Generic security update")
    def check(text):
        return f.evidence(text, "Example", "Malware")
    assert check("Example malware exploited CVE-2021-4567.") == {"CVE-2021-4567"}
    assert check("Actors exploited CVE-2021-4567 to deliver Example.") == {"CVE-2021-4567"}
    for text in ("Example uses software. Review CVE-2021-4567.",
                 "Other actors exploited CVE-2021-4567. Example was also observed.",
                 "Example may have exploited CVE-2021-4567.",
                 "Example exploited CVE-2021-4567 is an unconfirmed claim.",
                 "No evidence that Example exploited CVE-2021-4567."):
        assert not check(text)


def test_scoped_lists_and_sharing_markings():
    intro = "<p>The FBI observed Example actors exploiting the following vulnerabilities:</p>"
    block = "<ul><li>CVE-2024-1111</li><li>CVE-2024-2222</li></ul>"
    html = intro + block + "<h3>Other references</h3><p>CVE-2020-1111</p>"
    assert f.cisa_matches(html, "Example", "Ransomware group") == {"CVE-2024-1111": 0, "CVE-2024-2222": 0}
    assert not f.cisa_matches(html, "Different", "Ransomware group")
    unrelated = "<p>We observed Example actors obtaining initial access. Other actors exploit the following vulnerabilities:</p>"
    assert not f.cisa_matches(unrelated + block, "Example", "Ransomware group")
    assert not f.cisa_matches(intro + "<p>Recommendations</p>" + block, "Example", "Malware")
    assert not f.cisa_matches("TLP:AMBER+STRICT" + html, "Example", "Ransomware group")
    line = "Example actors exploited CVE-2020-1234."
    assert f.pdf_matches(["TLP:CLEAR", line], "Example", "Ransomware group") == {"CVE-2020-1234": 2}
    assert not f.pdf_matches([line], "Example", "Ransomware group")
    assert not f.pdf_matches(["TLP:CLEAR", "TLP:RED", line], "Example", "Ransomware group")


def test_fbi_budget_recheck_and_exact_host(monkeypatch):
    base = "https://www.ic3.gov/CSA/2026/"
    links = [base.replace("gov", "gov.invalid") + "111111.pdf"] + [base + f"11111{i}.pdf" for i in range(4)]
    items = "".join(f"<item><title>Example Malware</title><link>{url}</link></item>" for url in links)
    calls = []

    def fetch(url, limit):
        if url.endswith("robots.txt"):
            return b"User-agent: *\nAllow: /\n"
        if url.endswith("RSS"):
            return f"<rss><channel>{items}</channel></rss>".encode()
        calls.append(url)
        return b"%PDF-"

    monkeypatch.setattr(f, "read", fetch)
    monkeypatch.setattr(f.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(stdout=b'{"CVE-2025-1234":2}'))
    reports = {}
    f.scan("FBI", reports, date(2026, 1, 1))
    assert calls == links[1:4]
    f.scan("FBI", reports, date(2026, 1, 2))
    assert calls == links[1:]
    f.validate(reports)
    with pytest.raises(ValueError):
        f.validate({links[0]: reports[links[1]]})


def test_archive_budget_and_resume(monkeypatch):
    calls = []
    indexes = []
    monkeypatch.setattr(f.time, "sleep", lambda _: None)

    def fetch(url, limit):
        if url.endswith("robots.txt"):
            return b"User-agent: *\nAllow: /"
        if url.endswith("/2025"):
            indexes.append(url)
            return "".join(f'<a href="/CSA/2025/25100{i}.pdf">Example Malware</a>' for i in range(1, 5)).encode()
        calls.append(url)
        return b"%PDF-"

    monkeypatch.setattr(f, "read", fetch)
    monkeypatch.setattr(f.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout=b'{"CVE-2025-1234":2}'))
    reports, state = {}, {}
    for day, count in [(1, 1), (1, 1), (2, 4)]:
        reader = f.AgencyReader("FBI")
        reader.pdfs = 2 if day == 1 else 0
        f.backfill("FBI", reader, reports, state, date(2026, 1, day))
        assert len(calls) == len(reports) == count
        f.validate(reports)
        f.validate_progress(state)
    assert len(indexes) == 1
    assert state["FBI"]["year"] == 2024


def test_archive_cisa_queue_delay_and_retry(monkeypatch):
    url = f.ARCHIVES["CISA"] + "/aa22-123a"
    sleeps = []
    monkeypatch.setattr(f.time, "sleep", sleeps.append)
    calls = []

    def fetch(link, limit):
        if link.endswith("robots.txt"):
            return b"User-agent: *\nCrawl-delay: 60"
        if "search_api_fulltext=" in link:
            return (f'<main><a href="{url}">Example Malware</a><a href="https://invalid.example/news-events/">Fake Malware</a>'
                    '<a href="?page=1">Next</a></main>').encode()
        assert link == url
        calls.append(link)
        if len(calls) == 1:
            raise ValueError("Temporary failure")
        return b"<title>Example Malware | CISA</title><main><p>Example exploited CVE-2021-1234.</p></main>"

    monkeypatch.setattr(f, "read", fetch)
    reader = f.AgencyReader("CISA")
    reports, state = {}, {}
    with pytest.raises(ValueError):
        f.backfill("CISA", reader, reports, state, date(2026, 1, 1))
    assert state["CISA"]["pending"] == [url]
    assert state["CISA"]["pages"]["ransomware"] == 1
    f.backfill("CISA", reader, reports, state, date(2026, 1, 2))
    assert reports[url]["matches"] == {"CVE-2021-1234": 0}
    assert reports[url]["archive"] and sleeps[0] > 59
    f.validate_progress(state)
    state["CISA"]["pending"].append("https://invalid.example/")
    with pytest.raises(ValueError):
        f.validate_progress(state)


def test_pdf_lists_require_named_evidence_and_keep_page_boundaries():
    intro = "The FBI observed Example actors exploiting the following vulnerabilities:"
    bullets = "\n\uf0a7 CVE-2022-1234\n\uf0a7 CVE-2023-\n4567\n\uf0a7 Recommendations\n\uf0a7 CVE-2024-3333"
    pages = ["TLP:CLEAR\nAffected products:" + bullets, intro + bullets]
    assert f.pdf_matches(pages, "Example", "Ransomware group") == {"CVE-2022-1234": 2, "CVE-2023-4567": 2}
    assert not f.pdf_matches(pages, "Another", "Ransomware group")
    assert not f.pdf_matches(["TLP:CLEAR\n" + intro, bullets], "Example", "Ransomware group")
    assert not f.pdf_matches(["TLP:CLEAR\n" + intro.replace("observed", "never observed") + bullets],
                             "Example", "Ransomware group")


def test_named_nested_technique_examples_only():
    section = ("TLP:CLEAR\nExample actors are known to make use of common techniques, such as:"
               "\n\uf0a7 Phishing campaigns for credentials."
               "\n\uf0a7 Exploitation of unpatched software vulnerabilities [T1190] through Common "
               "Vulnerabilities and Exposures (CVEs) such as:"
               "\no (Updated, Jan. 1, 2025) Example software vulnerability CVE-2024-1234 [CWE-123]"
               "\n\uf0a7 Other actors\no Another vulnerability CVE-2024-5678")
    assert f.pdf_matches([section], "Example", "Ransomware group") == {"CVE-2024-1234": 1}
    assert not f.pdf_matches([section.replace("are known", "are suspected")], "Example", "Ransomware group")
    assert not f.pdf_matches([section, "TLP:RED"], "Example", "Ransomware group")
    assert not f.pdf_matches([section], "Another", "Ransomware group")


def test_recheck_budget_version_and_failed_read(monkeypatch):
    monkeypatch.setattr(f, "read", lambda *_: b"User-agent: *\nAllow: /")
    monkeypatch.setattr(f.time, "sleep", lambda _: None)
    urls = [f.ARCHIVES["FBI"] + f"/2024/24010{i}.pdf" for i in range(1, 5)]
    manual = {url: ("Example", "Malware") for url in urls}
    reports = {urls[0]: dict(agency="FBI", name="Example", kind="Malware",
                             checked="2026-01-01", matches={"CVE-2022-1234": 2})}
    progress = {"FBI": {"year": 2020, "day": "2026-01-01"}}
    calls = []

    def pdf(self, url, name, kind):
        calls.append(url)
        self.pdfs += 1
        if len(calls) == 1:
            raise ValueError("Unavailable")
        return {}

    monkeypatch.setattr(f.AgencyReader, "pdf", pdf)
    with pytest.raises(ValueError):
        f.backfill("FBI", f.AgencyReader("FBI"), reports, progress, date(2026, 1, 2), manual)
    assert reports[urls[0]]["matches"] and "reader" not in reports[urls[0]]
    reader = f.AgencyReader("FBI")
    reader.pdfs = 2
    f.backfill("FBI", reader, reports, progress, date(2026, 1, 3), manual)
    assert calls == [urls[0], urls[0]]
    assert reports[urls[0]]["reader"] == f.PDF_VERSION and not reports[urls[0]].get("archive")
    for day in [3, 4, 4]:
        f.backfill("FBI", f.AgencyReader("FBI"), reports, progress, date(2026, 1, day), manual)
    assert calls[2:] == urls[1:3]
    f.validate(reports)


def test_replay_does_not_recreate_missing_or_replace_newer_results():
    url = f.ARCHIVES["FBI"] + "/2026/261020.pdf"
    reports: dict[str, dict] = {url: dict(agency="FBI", name="SafePay", kind="Ransomware group",
                         checked="2027-01-02", archive=True, matches={})}
    f.import_replay(reports)
    assert list(reports) == [url] and len(reports[url]["matches"]) == 5
    reports[url]["matches"] = {}
    f.import_replay(reports)
    assert not reports[url]["matches"]
