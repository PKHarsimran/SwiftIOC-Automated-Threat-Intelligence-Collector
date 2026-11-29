"""Commit generated public outputs while preserving main updates during a run."""
from __future__ import annotations

import argparse
import subprocess
from pathlib import Path


IDENTITY = ["-c", "user.name=SwiftIOC Bot", "-c", "user.email=actions@github.com"]


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *IDENTITY, *args], cwd=root, text=True, capture_output=True, check=check)


def commit(root: Path) -> bool:
    git(root, "add", "--", "public")
    if git(root, "diff", "--cached", "--quiet", check=False).returncode == 0:
        return False
    git(root, "commit", "-m", "chore(ioc): update feeds [skip ci]")
    for _ in range(3):
        git(root, "fetch", "--depth=100", "origin", "main")
        # Only this job's generated-output commit is replayed. A conflict
        # fails publication rather than overwriting remote evidence or code.
        git(root, "rebase", "FETCH_HEAD")
        if git(root, "push", "origin", "HEAD:main", check=False).returncode == 0:
            print("Committed coherent publication: " + git(root, "rev-parse", "--short", "HEAD").stdout.strip())
            return True
    raise RuntimeError("Main changed repeatedly; publication was not deployed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args()
    commit(args.root)
