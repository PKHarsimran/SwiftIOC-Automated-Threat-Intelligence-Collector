"""Freeze a coherent publication and atomically switch its manifest pointer."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path

from .writers import write_json_document

ROOT_FILES = ("group_evidence.json", "ransomware_context.json", "cve_signals.json",
              "attack_guidance.json", "feed.xml", "badge.json")
DIAGNOSTICS = ("run.json", "collection-attempt.json", "ransomware-provider.json", "history.json", "summary.md", "REPORT.md")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _child(root: Path, name: str) -> Path:
    path = root / name
    if Path(name).is_absolute() or ".." in Path(name).parts or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Invalid snapshot path")
    return path


def publish(root: Path, *, keep: int = 3) -> dict:
    run = _json(root / "diagnostics/run.json")
    if not run.get("ts"):
        raise ValueError("A validated collection is required before publishing")
    files = []
    for directory in ("iocs", "collections", "detections", "misp", "signatures"):
        files.extend(path for path in (root / directory).rglob("*") if path.is_file()
                     and path.name != "sid-registry.json" and not path.name.startswith("."))
    files.extend(root / name for name in ROOT_FILES if (root / name).is_file())
    files.extend(root / "diagnostics" / name for name in DIAGNOSTICS if (root / "diagnostics" / name).is_file())
    entries = {}
    for path in sorted(files):
        raw = path.read_bytes()
        name = path.relative_to(root).as_posix()
        entries[name] = {"sha256": digest(raw), "bytes": len(raw)}
        if name.endswith(".gz"):
            entries[name]["uncompressed_sha256"] = digest(gzip.decompress(raw))
    groups = _json(root / "group_evidence.json")
    context = _json(root / "ransomware_context.json")
    signals = _json(root / "cve_signals.json")
    manifest = {
        "schema_version": 1, "generated_at": run["ts"], "files": entries,
        "components": {
            "ioc_feed": run["ts"], "ransomware_groups": groups.get("generated_at"),
            "ransomware_context": context.get("generated_at"), "cve_signals": signals.get("generated_at"),
            "attack_guidance": _json(root / "attack_guidance.json").get("generated_at"),
        },
    }
    raw_manifest = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    generation = digest(raw_manifest)
    snapshots = root / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True)
    destination = snapshots / generation
    if not destination.exists():
        temporary = Path(tempfile.mkdtemp(prefix=".building-", dir=snapshots))
        try:
            for name, entry in entries.items():
                target = _child(temporary, name)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / name, target)
                if digest(target.read_bytes()) != entry["sha256"]:
                    raise ValueError("Publication changed while copying")
            (temporary / "manifest.json").write_bytes(raw_manifest)
            temporary.rename(destination)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
    pointer = {"schema_version": 1, "generation": generation, "generated_at": run["ts"],
               "manifest": f"snapshots/{generation}/manifest.json",
               "manifest_sha256": generation, "components": manifest["components"]}
    write_json_document(root / "snapshot.json", pointer)
    # Retain complete earlier generations for tabs pinned before a deployment.
    generations = sorted((p for p in snapshots.iterdir() if p.is_dir() and re.fullmatch(r"[a-f0-9]{64}", p.name)),
                         key=lambda p: p.stat().st_mtime, reverse=True)
    retained = {destination, *generations[:max(1, keep)]}
    for path in generations:
        if path not in retained and path.parent.resolve() == snapshots.resolve():
            shutil.rmtree(path)
    return pointer


def verify(root: Path) -> dict:
    pointer = _json(root / "snapshot.json")
    generation = pointer.get("generation", "")
    if not re.fullmatch(r"[a-f0-9]{64}", generation):
        raise ValueError("Invalid publication generation")
    if pointer.get("manifest") != f"snapshots/{generation}/manifest.json":
        raise ValueError("Invalid publication pointer")
    manifest_path = _child(root, pointer["manifest"])
    raw = manifest_path.read_bytes()
    if digest(raw) != generation or pointer.get("manifest_sha256") != generation:
        raise ValueError("Snapshot manifest integrity mismatch")
    manifest = json.loads(raw)
    if pointer.get("generated_at") != manifest.get("generated_at") or pointer.get("components") != manifest.get("components"):
        raise ValueError("Snapshot metadata mismatch")
    for name, entry in manifest["files"].items():
        path = _child(manifest_path.parent, name)
        content = path.read_bytes()
        if len(content) != entry["bytes"] or digest(content) != entry["sha256"]:
            raise ValueError(f"Snapshot file integrity mismatch: {name}")
    return pointer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("public"))
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    pointer = verify(args.root) if args.verify else publish(args.root)
    print(f"Snapshot {'verified' if args.verify else 'published'}: {pointer['generation']}")


if __name__ == "__main__":
    main()
