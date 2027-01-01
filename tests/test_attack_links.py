import pytest
from scripts import attack_links as links

SUBJECT = "[Example](https://attack.mitre.org/groups/G1234) "


def test_direct_statement_required():
    text = SUBJECT + "has exploited CVE-2020-1111 and CVE-2020-2222. Another sentence CVE-2020-3333."
    assert links.direct_ids(text, "Example", "G1234") == {"CVE-2020-1111", "CVE-2020-2222"}
    for clause in ("has exploited software (Citation: CVE-2020-1111)", "has not exploited CVE-2020-1111",
                   "has exploited software but not CVE-2020-1111", "has attempted to exploit CVE-2020-1111",
                   "has exploited software [references](https://example.org/CVE-2020-1111)"):
        assert not links.direct_ids(SUBJECT + clause, "Example", "G1234")
    assert not links.direct_ids(text, "Other", "G1234")


def test_only_active_cited_exploitation_pairs_and_no_prose():
    actor = dict(revoked=False, type="intrusion-set", id="actor", name="Example",
                 external_references=[dict(source_name="mitre-attack", external_id="G1234")])
    technique = dict(type="attack-pattern", id="tech",
                     external_references=[dict(source_name="mitre-attack", external_id="T1190")])
    rel = dict(type="relationship", relationship_type="uses", source_ref="actor", target_ref="tech",
               description=SUBJECT + "has exploited CVE-2020-1234.", id="link",
               external_references=[dict(url="https://example.org/report")])
    bundle = dict(type="bundle", objects=[actor, technique, rel, dict(rel, id="second")])
    assert links.extract(bundle) == [["G1234", "Example", "CVE-2020-1234", "T1190", False]]
    bundle = dict(type="bundle", objects=[actor, technique, rel])
    rel["external_references"] = []
    assert not links.extract(bundle)
    rel["external_references"] = [dict(url="https://example.org")]
    actor["revoked"] = True
    assert not links.extract(bundle)


def test_license_change_blocks_data_download(monkeypatch):
    calls = []

    def get(url, limit):
        calls.append(url)
        return b'{"sha":"' + b'a' * 40 + b'"}' if len(calls) == 1 else b'changed'

    monkeypatch.setattr(links, "get_bytes", get)
    with pytest.raises(ValueError, match="license changed"):
        links.fetch()
    assert len(calls) == 2 and calls[-1].endswith("a" * 40 + "/LICENSE.txt")


def test_delivery_requires_software_subject_and_observed_statement():
    name = "[Example](https://attack.mitre.org/software/S1234) "
    text = "was installed via exploitation of CVE-2020-1234."
    assert links.direct_ids(name + text, "Example", "S1234") == {"CVE-2020-1234"}
    assert not links.direct_ids(SUBJECT + text, "Example", "G1234")
    assert not links.direct_ids(name + "can exploit CVE-2020-1234.", "Example", "S1234")
    assert not links.direct_ids(name + "was possibly installed via exploitation of CVE-2020-1234.", "Example", "S1234")
