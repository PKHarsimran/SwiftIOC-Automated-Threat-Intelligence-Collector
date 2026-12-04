"""Compact, on-demand index of eligible observations outside the hot feed."""
from __future__ import annotations

import gzip
import json
from collections import Counter
from pathlib import Path
from typing import Iterable

from .models import Indicator
from .writers import write_json_document


def write_archive(out_dir: Path, rows: Iterable[Indicator], *, generated_at: str) -> dict:
    """Publish only safe, post-filter/pre-cap rows in a compressed cold index.

    This is a discovery index, not an action feed: details, detection rules and
    confidence claims remain confined to the curated hot feed.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "archive.jsonl.gz"
    types: Counter[str] = Counter()
    count = 0
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=9) as stream:
        for row in rows:
            stream.write(json.dumps({
                "type": row.type, "indicator": row.indicator, "source": row.source,
                "score": row.score, "first_seen": row.first_seen,
                "last_seen": row.last_seen,
            }, ensure_ascii=False, separators=(",", ":")) + "\n")
            types[row.type] += 1
            count += 1
    manifest = {"schema_version": 1, "generated_at": generated_at, "count": count,
                "scope": "Eligible this run but not selected for the 10,000-item hot feed; not block-ready.",
                "types": dict(sorted(types.items()))}
    write_json_document(out_dir / "archive-manifest.json", manifest)
    return manifest
