from swiftioc.host_relationships import build_host_relationships
from swiftioc.models import Indicator


def row(value, kind):
    return Indicator(value, kind, "feed", "2026-01-01", "2026-01-02", "high", "CLEAR", "", "", "")


def test_host_links_exact_match_preserves_scope_and_url_path_case():
    domain = row("EXAMPLE[.]org", "domain")
    u1 = row("hxxps://example[.]org/A", "url")
    u2 = row("hxxps://example[.]org/a", "url")
    sub = row("hxxps://sub.example[.]org/a", "url")
    result = build_host_relationships([domain, u1, u2, sub], {domain.key(), u1.key()}, "stamp")
    host = result["hosts"]["example.org"]
    assert host["url_count"] == 2
    assert [url["scope"] for url in host["urls"]] == ["retained", "archive"]
    assert host["indicators"][0]["indicator"] == "EXAMPLE[.]org"
    assert result["hosts"]["sub.example.org"]["url_count"] == 1


def test_host_results_are_bounded_without_losing_total():
    urls = [row(f"hxxps://example[.]org/{n}", "url") for n in range(20)]
    host = build_host_relationships(urls, set(), "stamp")["hosts"]["example.org"]
    assert host["url_count"] == 20
    assert len(host["urls"]) == 12
