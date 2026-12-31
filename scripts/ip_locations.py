"""Build optional DB-IP City Lite IPv4 tiles. No threat reports are read."""
import csv
import gzip
import hashlib
import io
import json
import re
import shutil
from pathlib import Path

import requests

API = "https://api.github.com/repos/sapics/ip-location-db/releases/latest"
FILE = "dbip-city-ipv4-num.csv.gz"


def tiles(rows, folder):
    """Partition inclusive ranges by first octet. Keep gaps and coalesce rounded locations."""
    ranges, places, index = [], [], {}
    prefix, last = None, -1

    def save():
        if ranges:
            data = json.dumps([ranges, places], ensure_ascii=False, separators=(",", ":"))
            (folder / f"{prefix}.bin").write_bytes(gzip.compress(data.encode(), compresslevel=5, mtime=0))

    for row in rows:
        a, b = int(row[0]), int(row[1])
        if not last < a <= b < 2**32:
            raise ValueError("Invalid IPv4 range order")
        last = b
        if not row[7] or not row[8] or row[2] in ("ZZ", "XX"):
            continue
        lat, lon = float(row[7]), float(row[8])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180 and (lat or lon)):
            continue
        place = (round(lat, 1), round(lon, 1), row[5][:80], row[2])
        for part in range(a >> 24, (b >> 24) + 1):
            if part != prefix:
                save()
                prefix, ranges, places, index = part, [], [], {}
            if place not in index:
                index[place] = len(places)
                places.append(place)
            low, high = max(a, part << 24), min(b, ((part + 1) << 24) - 1)
            if ranges and ranges[-1] == index[place] and ranges[-2] + 1 == low:
                ranges[-2] = high
            else:
                ranges.extend((low, high, index[place]))
    save()


def approved():
    policy = Path(__file__).resolve().parents[1] / "briefing" / "policy.json"
    rule = json.loads(policy.read_text(encoding="utf8")).get("ip_map", {})
    return (rule.get("publish_rounded_ipv4_tiles") is True
            and rule.get("license") == "https://creativecommons.org/licenses/by/4.0/"
            and rule.get("source") == "https://db-ip.com/db/download/ip-to-city-lite"
            and rule.get("mirror") == "https://github.com/sapics/ip-location-db")


def build(folder):
    meta = requests.get(API, timeout=20)
    meta.raise_for_status()
    asset = next(a for a in meta.json()["assets"] if a["name"] == FILE)
    month = asset["updated_at"][:7]
    if not re.fullmatch(r"\d{4}-\d{2}", month):
        raise ValueError("Bad release month")
    version = folder / "version.json"
    if version.exists() and json.loads(version.read_text()) == month:
        return
    response = requests.get("https://github.com/sapics/ip-location-db/releases/download/latest/" + FILE, timeout=60)
    response.raise_for_status()
    if "sha256:" + hashlib.sha256(response.content).hexdigest() != asset["digest"]:
        raise ValueError("Location download differs from GitHub release")
    staging = Path("geo-next")
    staging.mkdir()
    with gzip.open(io.BytesIO(response.content), "rt", encoding="utf8", newline="") as data:
        tiles(csv.reader(data), staging)
    if len(list(staging.glob("*.bin"))) < 200:
        raise ValueError("Incomplete IP location data")
    (staging / "version.json").write_text(json.dumps(month), encoding="utf8")
    if folder.exists():
        folder.rename("geo-previous")
    staging.rename(folder)


def publish():
    if not approved():
        return
    folder = Path("geo-cache")
    try:
        build(folder)
    except (requests.RequestException, ValueError, OSError, csv.Error, StopIteration, KeyError, IndexError):
        print("::warning::Location refresh failed. Using previous tiles if available.")
    if not (folder / "version.json").is_file():
        return
    out = Path("_site/geo")
    out.mkdir()
    for name in ["version.json", *(f"{i}.bin" for i in range(1, 224))]:
        source = folder / name
        if source.is_file() and not source.is_symlink():
            shutil.copyfile(source, out / name)


if __name__ == "__main__":
    publish()
