"""Interrupted publication must preserve the prior coherent generation."""
import json

import pytest

from swiftioc.snapshot import publish, verify


def setup(root, date="2026-11-29T12:00:00Z"):
    (root / "diagnostics").mkdir(exist_ok=True)
    (root / "iocs").mkdir(exist_ok=True)
    (root / "diagnostics/run.json").write_text(json.dumps({"ts": date}))
    (root / "iocs/latest.jsonl").write_text('{"type":"domain","indicator":"example.org"}\n')
    (root / "group_evidence.json").write_text('{"generated_at":"2026-10-18T00:00:00Z"}')


def test_snapshot_contains_separate_component_dates_and_verifies(tmp_path):
    setup(tmp_path)
    pointer = publish(tmp_path)
    assert verify(tmp_path) == pointer
    assert pointer["components"]["ioc_feed"].startswith("2026-11-29")
    assert pointer["components"]["ransomware_groups"].startswith("2026-10-18")
    manifest = json.loads((tmp_path / pointer["manifest"]).read_text())
    assert "iocs/latest.jsonl" in manifest["files"]


def test_pointer_dates_cannot_disagree_with_immutable_manifest(tmp_path):
    setup(tmp_path)
    pointer = publish(tmp_path)
    pointer['components']['ransomware_groups'] = '2099-01-01T00:00:00Z'
    (tmp_path / 'snapshot.json').write_text(json.dumps(pointer))
    with pytest.raises(ValueError, match='metadata mismatch'):
        verify(tmp_path)


def test_corrupt_generation_is_rejected(tmp_path):
    setup(tmp_path)
    pointer = publish(tmp_path)
    (tmp_path / "snapshots" / pointer["generation"] / "iocs/latest.jsonl").write_text("tampered")
    with pytest.raises(ValueError, match="integrity mismatch"):
        verify(tmp_path)


def test_interruption_does_not_advance_current_pointer(tmp_path, monkeypatch):
    setup(tmp_path)
    first = publish(tmp_path)
    setup(tmp_path, "2026-11-29T16:00:00Z")
    monkeypatch.setattr("swiftioc.snapshot.shutil.copyfile", lambda *a, **kw: (_ for _ in ()).throw(OSError("interrupted")))
    with pytest.raises(OSError):
        publish(tmp_path)
    assert verify(tmp_path) == first
    assert not list((tmp_path / "snapshots").glob(".building-*"))


def test_new_generation_keeps_prior_readers_working(tmp_path):
    setup(tmp_path)
    first = publish(tmp_path)
    setup(tmp_path, "2026-11-29T16:00:00Z")
    second = publish(tmp_path)
    assert first["generation"] != second["generation"]
    assert (tmp_path / first["manifest"]).is_file()
