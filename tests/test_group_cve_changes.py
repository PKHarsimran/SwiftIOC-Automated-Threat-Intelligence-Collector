from swiftioc.group_cve_changes import compare, read
from swiftioc.writers import write_json_document


def test_comparisons_require_changed_values_and_preserve_last_transition(tmp_path):
    cve = "CVE-2026-1234"
    write_json_document(tmp_path / "group_evidence.json", {"cves": [{"cve_id": cve}]})
    output = tmp_path / "iocs/group-cve-changes.json"
    for day, score, kev, versions in [(1, 0.1, {}, ["2", "1"]), (2, 0.1, {}, ["1", "2"]),
                                      (3, 0.2, {"date_added": "2026-01-03"}, ["3"]),
                                      (4, 0.2, {"date_added": "2026-01-03"}, ["3"])]:
        date = f"2026-01-0{day}T12:00:00Z"
        write_json_document(tmp_path / "collections/vulnerabilities.json", {"generated_at": date,
                            "items": [{"cve_id": cve, "reports": {"cisa_kev": kev}}]})
        write_json_document(tmp_path / "cve_signals.json", {"generated_at": date, "items": {cve: {
            "epss": {"probability": score}, "official_cve": {"checked_at": date, "affected": [{
                "product": "sample", "versions": [{"version": ver} for ver in versions]}]}}}})
        compare(tmp_path)
        changes = read(output)["items"][cve]["changes"]
        if day <= 2:
            assert not changes
        else:
            assert len(changes) == 3
            assert changes["EPSS forecast"]["before"]["value"] == 0.1
            assert changes["EPSS forecast"]["after"]["checked"].startswith("2026-01-03")
