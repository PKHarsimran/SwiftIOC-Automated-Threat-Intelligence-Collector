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
    monkeypatch.setattr(f.time, "sleep", lambda _: None)

    def fetch(url, limit):
        if url.endswith("robots.txt"):
            return b"User-agent: *\nAllow: /"
        if url.endswith("/2025"):
            return "".join(f'<a href="/CSA/2025/25100{i}.pdf">Example Malware</a>' for i in range(1, 5)).encode()
        calls.append(url)
        return b"%PDF-"

    monkeypatch.setattr(f, "read", fetch)
    monkeypatch.setattr(f.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout=b'{"CVE-2025-1234":2}'))
    reports, state = {}, {}
    for day, count in [(1, 1), (1, 1), (2, 3), (3, 4)]:
        reader = f.AgencyReader("FBI")
        reader.pdfs = 2 if day == 1 else 0
        f.backfill("FBI", reader, reports, state, date(2026, 1, day))
        assert len(calls) == len(reports) == count
        f.validate(reports)
        f.validate_progress(state)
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
    f.backfill("CISA", reader, reports, state, date(2026, 1, 1))
    assert state["CISA"]["pending"] == [url]
    assert state["CISA"]["pages"]["ransomware"] == 1
    with pytest.raises(ValueError):
        f.backfill("CISA", reader, reports, state, date(2026, 1, 2))
    f.backfill("CISA", reader, reports, state, date(2026, 1, 3))
    assert reports[url]["matches"] == {"CVE-2021-1234": 0}
    assert reports[url]["archive"] and sleeps[0] > 59
    f.validate_progress(state)
    state["CISA"]["pending"].append("https://invalid.example/")
    with pytest.raises(ValueError):
        f.validate_progress(state)
