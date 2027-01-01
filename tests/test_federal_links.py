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
