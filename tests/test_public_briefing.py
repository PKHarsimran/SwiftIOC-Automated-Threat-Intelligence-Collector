import json

import pytest

from scripts.public_briefing import ROOT, authorize, browser_reports, build, calculate


def test_publication_denied_without_permission():
    policy = json.loads((ROOT / "policy.json").read_text(encoding="utf-8-sig"))
    authorize(policy)
    with pytest.raises(PermissionError):
        authorize({"other": policy["cisa_kev"]})
    for key in policy["cisa_kev"]:
        altered = policy["cisa_kev"].copy()
        del altered[key]
        with pytest.raises(PermissionError):
            authorize({"cisa_kev": altered})


def test_totals_only(tmp_path):
    records = [{"cveID": f"CVE-2026-{1000+i}", "dateAdded": day, "vendorProject": "DO_NOT_EXPORT",
                "knownRansomwareCampaignUse": "Known" if i == 0 else "Unknown"}
               for i, day in enumerate(["2026-03-01", "2026-01-31", "2026-01-30", "2025-12-31"])]
    data = {"dateReleased": "2026-03-01T01:00:00Z", "vulnerabilities": records, "count": 4}
    stats = calculate(data)
    chart = stats["chart"]
    assert isinstance(chart, str)
    assert chart.count("data-week=") == 8
    assert chart.count("data-linked=") == 8
    assert 'data-count="1" data-linked="1"' in chart
    assert 'data-from="2026-02-23" data-until="2026-03-01"' in chart
    assert stats["change"] == "+1"
    assert stats["recent_share"] == 50
    assert stats["previous_known"] == 0
    assert "Feb 23 – Mar 01 · 1 added · 1 linked to ransomware" in chart
    assert (stats["recent"], stats["previous"], stats["recent_known"], stats["percent"]) == (2, 1, 1, 25)
    out = tmp_path / "site"
    build(out, stats)
    assert {p.name for p in out.iterdir()} == {
        "ioc.html", "ioc.js", "reports.js", "eset-license.txt", "scanner-license.txt",
        "domains-license.txt", "honeypot-license.txt", "huntress-license.txt", "withsecure-license.txt",
        "index.html", "orbit.svg", "land.js", "globe.js", "advisories.js", "groups.html", "policy.html", "sitemap.xml", "lookup.js", "style.css",
        "ransomware-cves.html", "known-exploited-vulnerabilities.html"}
    for page in ("index.html", "groups.html", "ioc.html"):
        html = (out / page).read_text(encoding="utf-8")
        assert html.count('id="catalog"') == 1
        if page in ('index.html', 'ioc.html'):
            assert html.index('src="land.js?') < html.index('src="globe.js?')
        assert html.count('src="advisories.js?') == 1
        assert html.index('src="advisories.js?') < html.index('src="lookup.js?')
        if page == "groups.html":
            assert html.count('class="shareRing"') == 2
            assert 'id="sharedFlaws"' in html
            assert 'class="metricDial"' not in html
        if page in ("index.html", "ioc.html"):
            assert html.count('class="tracePreview"') == 1
        if page == "index.html":
            assert html.count('id="featuredPair"') == 1
            assert len(html.split('<polyline points="', 1)[1].split('"', 1)[0].split()) == 8
            assert 'style="--share:' in html
        if page != "ioc.html":
            assert html.count('data-week=') == 8
            assert html.count('id="linkedWeeks"') == 1
        assert 'data-release="2026-03-01"' in html
    for page in ("index.html", "ioc.html"):
        html = (out / page).read_text(encoding="utf-8")
        for element in ("reportGlobe", "fetch", "network", "backGlobe"):
            assert html.count(f'id="{element}"') == 1
    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        assert not any(v in text for v in ("CVE-2026-1000", "DO_NOT_EXPORT", "googletagmanager", "group_evidence.json"))
    with pytest.raises(FileExistsError):
        build(out, stats)
    records[1] = records[0]
    with pytest.raises(ValueError):
        calculate(data)


def test_browser_only_report_sources():
    policy = json.loads((ROOT / "policy.json").read_text(encoding="utf-8"))
    assert len(browser_reports(policy)) == 12
    config = policy["browser_only"]
    scanner = config["rolling"]["scanner"]
    config["rolling"]["scanner"] = "other"
    with pytest.raises(PermissionError):
        browser_reports(policy)
    config["rolling"]["scanner"] = scanner
    config["send_queries"] = True
    with pytest.raises(PermissionError):
        browser_reports(policy)
    config["send_queries"] = False
    config["reports"][0][1] = "unapproved/url"
    with pytest.raises(ValueError):
        browser_reports(policy)


def test_distinct_products_by_week_and_ransomware_filter():
    records = [
        {"cveID": f"CVE-2026-{1000+i}", "dateAdded": "2026-03-01",
         "vendorProject": vendor, "product": "sample", "knownRansomwareCampaignUse": flag}
        for i, (vendor, flag) in enumerate([("A", "Known"), ("A", "Known"), ("B", "Unknown"), ("", "Unknown")])
    ]
    stats = calculate({"dateReleased": "2026-03-01", "vulnerabilities": records, "count": 4})
    assert stats["product_count"] == 2
    chart = stats["chart"]
    assert isinstance(chart, str)
    assert 'data-products="2" data-ransom-products="1"' in chart
