import json
from xml.etree import ElementTree

from scripts.build_search_pages import BASE, GROUPS, KEV, build


def test_search_pages(tmp_path):
    (tmp_path / "collections").mkdir()
    items = [{"cve_id": f"CVE-2025-{1000+i}", "title": "<bad>",
              "reports": {"cisa_kev": {"date_added": "2025-10-01"}}} for i in range(31)]
    (tmp_path / "collections/vulnerabilities.json").write_text(json.dumps({"items": items}))
    (tmp_path / "group_evidence.json").write_text(json.dumps(
        {"cves": [{"cve_id": "CVE-2025-1001", "groups": ["a&b"]}]}))
    build(tmp_path)
    recent = (tmp_path / KEV).read_text(encoding="utf-8")
    assert recent.count("<article>") == 30 and "<bad>" not in recent
    linked = (tmp_path / GROUPS).read_text(encoding="utf-8")
    assert "a%26b" in linked and "a&amp;b" in linked
    sitemap = ElementTree.parse(tmp_path / "sitemap.xml")
    assert {node.text for node in sitemap.findall(".//{*}loc")} == {
        BASE + slug for slug in ("", "groups.html", "splunk/", KEV, GROUPS)}
    (tmp_path / "group_evidence.json").unlink()
    build(tmp_path)
    assert 'content="noindex"' in (tmp_path / GROUPS).read_text(encoding="utf-8")
    assert GROUPS not in (tmp_path / "sitemap.xml").read_text()
