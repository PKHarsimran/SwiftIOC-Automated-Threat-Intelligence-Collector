from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_queued_history_reads_current_main():
    steps = workflow("history.yml")["jobs"]["build-history"]["steps"]
    checkout = next(step for step in steps if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["ref"] == "main"
    assert checkout["with"]["fetch-depth"] == "0"


def test_manual_signature_verification_selects_successful_main_run():
    steps = workflow("sign-feeds.yml")["jobs"]["sign"]["steps"]
    select = next(step for step in steps if step.get("id") == "publication")
    assert "branch=main&status=success" in select["run"]
    assert "[[ \"$run_id\" =~ ^[0-9]+$ ]]" in select["run"]


def test_ci_includes_future_javascript_tests_and_workflow_changes():
    ci = workflow("ci.yml")
    assert ".github/workflows/**" in ci["on"]["pull_request"]["paths"]
    steps = ci["jobs"]["test"]["steps"]
    js = next(step for step in steps if step.get("name") == "Test dashboard JavaScript")
    assert "node --test public/assets/*.test.js" in js["run"]
