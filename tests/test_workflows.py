from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_publish_builds_only_approved_aggregates():
    job = workflow("publish-site.yml")["jobs"]["publish"]
    assert "refs/heads/main" in job["if"]
    steps = job["steps"]
    upload = next(step for step in steps if step.get("id") == "pages_archive")
    assert steps[-1]["name"] == "Verify published homepage"
    assert "response.content == expected" in steps[-1]["run"]
    assert upload["with"]["path"] == "_site"
    assert upload["with"]["retention-days"] == "1"
    assert any("python scripts/public_briefing.py" in step.get("run", "") for step in steps)
    caches = [step for step in steps if "actions/cache" in step.get("uses", "")]
    assert len(caches) == 2
    for step in caches:
        assert step["with"]["path"] == "geo-cache"
        assert step["with"]["key"].startswith("dbip-v1-")
        assert step["with"].get("restore-keys", "dbip-v1-") == "dbip-v1-"
    assert "actions/cache" not in str([step for step in steps if step not in caches])
    for forbidden in ("download-artifact", "secrets.", "git push", "public/"):
        assert forbidden not in str(job)


def test_no_legacy_feed_uploads():
    for path in WORKFLOWS.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        assert "actions/upload-artifact@" not in text
        assert "swiftioc.commit_outputs" not in text
        assert "_private/ransomware-cache" not in text


def test_ci_includes_future_javascript_tests_and_workflow_changes():
    ci = workflow("ci.yml")
    assert ".github/workflows/**" in ci["on"]["pull_request"]["paths"]
    steps = ci["jobs"]["test"]["steps"]
    js = next(step for step in steps if step.get("name") == "Test dashboard JavaScript")
    assert "node --test public/assets/*.test.js" in js["run"]
