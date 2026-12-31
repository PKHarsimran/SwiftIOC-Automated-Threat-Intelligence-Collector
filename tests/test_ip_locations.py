import gzip
import json

import pytest

from scripts import ip_locations


def test_split_and_merge_ranges(tmp_path):
    def record(a, b):
        return [a, b, "GB", "England", "", "Example", "", "51.487", "-0.121"]

    split = 2**25
    ip_locations.tiles([record(split - 1, split), record(split + 1, split + 2),
                        record(split + 4, split + 6)], tmp_path)
    assert json.loads(gzip.decompress((tmp_path / "1.bin").read_bytes()))[0] == [split - 1, split - 1, 0]
    ranges, places = json.loads(gzip.decompress((tmp_path / "2.bin").read_bytes()))
    assert ranges == [split, split + 2, 0, split + 4, split + 6, 0]
    assert places == [[51.5, -0.1, "Example", "GB"]]
    with pytest.raises(ValueError):
        ip_locations.tiles([record(1, 4), record(3, 5)], tmp_path)


def test_cached_map_needs_approval_and_only_publishes_tiles(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cache = tmp_path / "geo-cache"
    cache.mkdir()
    for name in ["version.json", "1.bin", "unrelated.json"]:
        (cache / name).write_text("test")
    (tmp_path / "_site").mkdir()
    assert ip_locations.approved()
    monkeypatch.setattr(ip_locations, "approved", lambda: False)
    ip_locations.publish()
    assert not (tmp_path / "_site/geo").exists()
    monkeypatch.setattr(ip_locations, "approved", lambda: True)
    monkeypatch.setattr(ip_locations, "build", lambda folder: None)
    ip_locations.publish()
    assert {p.name for p in (tmp_path / "_site/geo").iterdir()} == {"1.bin", "version.json"}
