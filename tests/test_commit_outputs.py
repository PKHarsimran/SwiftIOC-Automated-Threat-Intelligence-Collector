"""A code push during collection must not lose the generated publication."""
import subprocess

from swiftioc.commit_outputs import commit, git


def test_publication_rebases_onto_code_pushed_during_collection(tmp_path):
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    maintainer = tmp_path / "maintainer"
    maintainer.mkdir()
    git(maintainer, "init", "-b", "main")
    (maintainer / "public").mkdir()
    (maintainer / "public/data.json").write_text("old")
    (maintainer / "README.md").write_text("old docs")
    git(maintainer, "add", ".")
    git(maintainer, "commit", "-m", "baseline")
    git(maintainer, "remote", "add", "origin", str(remote))
    git(maintainer, "push", "-u", "origin", "main")
    worker = tmp_path / "worker"
    subprocess.run(["git", "clone", "-b", "main", str(remote), str(worker)], check=True, capture_output=True)
    (maintainer / "README.md").write_text("new docs pushed while collector runs")
    git(maintainer, "add", "README.md")
    git(maintainer, "commit", "-m", "update code")
    git(maintainer, "push")
    (worker / "public/data.json").write_text("new complete publication")
    assert commit(worker)
    git(maintainer, "pull", "--ff-only")
    assert (maintainer / "public/data.json").read_text() == "new complete publication"
    assert (worker / "README.md").read_text() == "new docs pushed while collector runs"
