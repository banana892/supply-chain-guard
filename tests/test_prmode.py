import subprocess
from pathlib import Path

import pytest

from supply_chain_guard.cli import EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main
from supply_chain_guard.models import Dependency, Finding, Reachability, ScanResult, SecretFinding
from supply_chain_guard.policy import Policy
from supply_chain_guard.prmode import BaseRefError, base_tree, only_new
from supply_chain_guard.scoring import score

GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]


def git(repo: Path, *args: str) -> None:
    subprocess.run([*GIT, "-C", str(repo), *args], check=True, capture_output=True)


def commit_all(repo: Path, msg: str) -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    return r


def dep(name, version):
    return Dependency(name, version, "PyPI", True, "requirements.txt")


def finding(d, vid, reach="not_found", level=None):
    f = Finding(d, {"id": vid, "database_specific": {"severity": "HIGH"}}, Reachability(reach, "x", level))
    f.score = score(f)
    return f


def res(findings=(), secrets=(), complete=True):
    return ScanResult([], list(findings), [], [] if complete else ["x"], [], [], list(secrets))


def test_only_new_drops_what_base_already_had():
    old = finding(dep("requests", "2.19.0"), "GHSA-old")
    upgraded_still_affected = finding(dep("requests", "2.20.0"), "GHSA-old")  # same advisory after a bump
    added = finding(dep("pyyaml", "5.3"), "GHSA-new")
    out = only_new(res([upgraded_still_affected, added]), res([old]), Policy())
    assert [f.vuln["id"] for f in out.findings] == ["GHSA-new"]
    assert any("1 issue(s) already present" in n for n in out.notes)


def test_pr_that_makes_an_old_vuln_reachable_reports_it():
    before = finding(dep("pyyaml", "5.3"), "GHSA-y", "not_found")  # HIGH + not_found = 43 -> P3, passes
    after = finding(dep("pyyaml", "5.3"), "GHSA-y", "reachable", "function")  # 78 -> P1, fails
    out = only_new(res([after]), res([before]), Policy())
    assert [f.vuln["id"] for f in out.findings] == ["GHSA-y"]


def test_incomplete_base_keeps_everything():
    f = finding(dep("requests", "2.19.0"), "GHSA-old")
    out = only_new(res([f]), res([f], complete=False), Policy())
    assert out.findings == [f] and any("treated as new" in n for n in out.notes)


def test_new_secret_kept_old_secret_dropped():
    a = SecretFinding("github-token", "a.py", 1, "ghp_********", "fp-a")
    b = SecretFinding("github-token", "b.py", 1, "ghp_********", "fp-b")
    assert only_new(res(secrets=[a, b]), res(secrets=[a]), Policy()).secrets == [b]


def test_base_tree_extracts_the_old_version_of_a_subfolder(repo):
    (repo / "svc").mkdir()
    (repo / "svc" / "requirements.txt").write_text("requests==2.19.0\n")
    commit_all(repo, "base")
    (repo / "svc" / "requirements.txt").write_text("requests==2.31.0\n")
    with base_tree(repo / "svc", "HEAD") as base:
        assert (base / "requirements.txt").read_text() == "requests==2.19.0\n"
        assert not (base / "svc").exists()  # paths are relative to the scanned folder


def test_bad_ref_is_a_clear_error(repo):
    (repo / "x.txt").write_text("x")
    commit_all(repo, "base")
    with pytest.raises(BaseRefError):
        with base_tree(repo, "no-such-branch"):
            pass


VULNS = {"requests": "GHSA-req-0001", "pyyaml": "GHSA-yaml-0001"}


def fake_osv(method, url, body):
    if url.endswith("/querybatch"):
        return {
            "results": [
                {"vulns": [{"id": VULNS[q["package"]["name"]], "modified": "x"}]}
                if q["package"]["name"] in VULNS
                else {}
                for q in body["queries"]
            ]
        }
    vid = url.rsplit("/", 1)[1]
    return {"id": vid, "modified": "x", "summary": "fake", "database_specific": {"severity": "CRITICAL"}}


@pytest.fixture
def pr_repo(repo, monkeypatch):
    """main has requests (vulnerable); the PR adds pyyaml (vulnerable)."""
    monkeypatch.setattr("supply_chain_guard.net.http_transport", fake_osv)
    (repo / "requirements.txt").write_text("requests==2.19.0\n")
    commit_all(repo, "base")
    (repo / "requirements.txt").write_text("requests==2.19.0\npyyaml==5.3\n")
    return repo


def scan_pr(repo, capsys, *extra):
    code = main(["scan", str(repo), "--no-cache", "--no-registry", "--base-ref", "HEAD", *extra])
    return code, capsys.readouterr().out


def test_cli_pr_mode_reports_only_the_added_vulnerability(pr_repo, capsys):
    code, out = scan_pr(pr_repo, capsys)
    assert code == EXIT_FINDINGS
    assert "GHSA-yaml-0001" in out and "GHSA-req-0001" not in out
    assert "POLICY: FAIL (1 violation(s))" in out


def test_cli_pr_mode_with_ignore_passes(pr_repo, capsys):
    (pr_repo / "scg-policy.toml").write_text(
        '[[ignore]]\nid = "GHSA-yaml-0001"\nreason = "Only loads our own trusted config files"\nexpires = '
        + _in_days(30)
        + "\n"
    )
    code, out = scan_pr(pr_repo, capsys)
    assert code == EXIT_OK
    assert "IGNORED" in out and "POLICY: PASS" in out


def test_cli_invalid_policy_is_a_usage_error(pr_repo, capsys):
    (pr_repo / "scg-policy.toml").write_text('[[ignore]]\nid = "GHSA-yaml-0001"\n')
    assert main(["scan", str(pr_repo), "--no-cache", "--no-registry"]) == EXIT_USAGE
    assert "needs a reason" in capsys.readouterr().err


def test_cli_bad_base_ref_is_a_usage_error(pr_repo, capsys):
    assert main(["scan", str(pr_repo), "--no-cache", "--no-registry", "--base-ref", "nope"]) == EXIT_USAGE


def _in_days(n: int) -> str:
    from datetime import date, timedelta

    return (date.today() + timedelta(days=n)).isoformat()


def test_unchecked_packages_are_never_hidden():
    # "Not checked" describes scan coverage, not an issue the PR adds: hiding it would overstate coverage.
    loose = Dependency("ruff", None, "PyPI", True, "pyproject.toml")
    base = ScanResult([loose], [], [(loose, "version not pinned")], [], [])
    head = ScanResult([loose], [], [(loose, "version not pinned")], [], [])
    assert only_new(head, base, Policy()).unchecked == [(loose, "version not pinned")]
