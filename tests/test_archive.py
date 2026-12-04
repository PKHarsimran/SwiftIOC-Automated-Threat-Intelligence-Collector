"""Cold archive stays compact and clearly distinct from action exports."""
import gzip
import json

from swiftioc.archive import write_archive
from swiftioc.models import Indicator


def test_archive_index_is_compressed_and_reports_counts(tmp_path):
    row = Indicator("example.org", "domain", "test", "2026-10-06T00:00:00Z",
                    "2026-10-06T00:00:00Z", "medium", "CLEAR", "", "", "", score=60)
    manifest = write_archive(tmp_path, [row], generated_at="2026-10-06T01:00:00Z")
    assert manifest["count"] == 1 and manifest["types"] == {"domain": 1}
    assert "not block-ready" in manifest["scope"]
    with gzip.open(tmp_path / "archive.jsonl.gz", "rt", encoding="utf-8") as stream:
        record = json.loads(stream.readline())
    assert record["indicator"] == "example.org"
    assert "context" not in record and "vulnerability" not in record
