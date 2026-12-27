"""Security rules for the action and workflows, checked on every test run."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FILES = [ROOT / "action.yml", *sorted((ROOT / ".github/workflows").glob("*.yml"))]
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def steps(doc: dict) -> list[dict]:
    if "runs" in doc:
        return doc["runs"].get("steps", [])
    return [s for job in doc.get("jobs", {}).values() for s in job.get("steps", [])]


def triggers(doc: dict):
    return doc.get("on", doc.get(True, {}))  # PyYAML reads a bare `on:` key as True


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_sha(path):
    for step in steps(load(path)):
        uses = step.get("uses")
        if uses and not uses.startswith("./"):
            assert PINNED.match(uses), f"{path.name}: {uses} is not pinned to a full commit SHA"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_expressions_inside_shell_scripts(path):
    for step in steps(load(path)):
        assert "${{" not in step.get("run", ""), f"{path.name}: pass values through env, not into run scripts"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_checkout_does_not_keep_credentials(path):
    for step in steps(load(path)):
        if step.get("uses", "").startswith("actions/checkout@"):
            assert step.get("with", {}).get("persist-credentials") is False


@pytest.mark.parametrize("path", [p for p in FILES if p.name != "action.yml"], ids=lambda p: p.name)
def test_workflows_use_minimal_permissions_and_no_pull_request_target(path):
    doc = load(path)
    assert "pull_request_target" not in (triggers(doc) or {})
    assert "workflow_run" not in (triggers(doc) or {})
    assert "permissions" in doc, "set top-level permissions explicitly"
    allowed_writes = {"security-events"}  # only for uploading SARIF
    for scope in [doc["permissions"], *(j.get("permissions", {}) for j in doc["jobs"].values())]:
        assert scope != "write-all"
        writes = {k for k, v in (scope or {}).items() if v == "write"}
        assert writes <= allowed_writes, f"{path.name}: unexpected write permissions {writes}"


def test_action_installs_only_hash_pinned_wheels():
    run = next(s["run"] for s in steps(load(ROOT / "action.yml")) if "pip install" in s.get("run", ""))
    assert "--require-hashes" in run and "--only-binary=:all:" in run and "--no-deps" in run
    reqs = (ROOT / "requirements-action.txt").read_text()
    assert re.search(r"==[\d.]+ \\\n\s+--hash=sha256:[0-9a-f]{64}", reqs)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_pip_install_is_hash_pinned(path):
    for step in steps(load(path)):
        for line in step.get("run", "").replace("\\\n", " ").splitlines():  # join "\" continuations
            if "pip install" in line:
                assert "--require-hashes" in line and "--only-binary=:all:" in line, (
                    f"{path.name}: {line.strip()}"
                )


def test_dev_requirements_are_fully_hash_pinned():
    text = (ROOT / "requirements-dev.txt").read_text()
    pins = re.findall(r"^([a-z0-9-]+)==\S+", text, re.M)
    assert {"pytest", "ruff", "zizmor", "packaging"} <= set(pins)
    entries = re.split(r"\n(?=[a-z0-9-]+==)", text.split("\n", 3)[-1])
    assert all("--hash=sha256:" in e for e in entries if re.match(r"[a-z0-9-]+==", e))


def test_dependabot_updates_every_pin_after_a_cooldown():
    config = load(ROOT / ".github" / "dependabot.yml")
    updates = {u["package-ecosystem"]: u for u in config["updates"]}
    assert {"github-actions", "pip"} <= set(updates)  # action SHAs, and the hash-pinned requirements files
    for u in updates.values():
        assert u["cooldown"]["default-days"] >= 7, f"{u['package-ecosystem']}: new releases need a cooldown"
