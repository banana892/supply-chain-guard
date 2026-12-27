import textwrap
from datetime import date

import pytest

from supply_chain_guard.models import Dependency, Finding, Reachability, ScanResult, SecretFinding, Suspicion
from supply_chain_guard.policy import Policy, PolicyError, evaluate, load_policy
from supply_chain_guard.scoring import score

TODAY = date(2026, 12, 27)
REQ = Dependency("requests", "2.19.0", "PyPI", True, "requirements.txt")
LIB = Dependency("tiny-lib-xyz", "1.0.0", "npm", True, "package-lock.json")


def policy_file(tmp_path, text):
    p = tmp_path / "scg-policy.toml"
    p.write_text(textwrap.dedent(text))
    return load_policy(p, TODAY)


def finding(severity="HIGH", reach="reachable", level="import", vid="GHSA-aaaa", aliases=()):
    vuln = {"id": vid, "aliases": list(aliases), "database_specific": {"severity": severity}}
    f = Finding(REQ, vuln, Reachability(reach, "x", level if reach == "reachable" else None))
    f.score = score(f)
    return f


def result(findings=(), suspicious=(), secrets=(), unchecked=(), complete=True):
    return ScanResult(
        [REQ, LIB],
        list(findings),
        list(unchecked),
        [] if complete else ["broken lockfile"],
        [],
        list(suspicious),
        list(secrets),
    )


SECRET = SecretFinding("aws-access-key-id", ".env", 1, "AKIA********", "abc123abc123abc1")
SUS = Suspicion(LIB, "install_script", "medium", "runs code at install time")


def test_defaults_without_a_file():
    p = load_policy(None)
    assert (p.min_priority, p.secrets, p.suspicious, p.incomplete, p.unpinned) == (
        "P2",
        True,
        "medium",
        True,
        False,
    )


def test_full_file_parses(tmp_path):
    p = policy_file(
        tmp_path,
        """
        [fail_on]
        min_priority = "P1"
        min_severity = "HIGH"
        reachability = ["reachable"]
        secrets = false
        suspicious = "none"
        incomplete = false
        unpinned = true

        [[ignore]]
        id = "CVE-2018-18074"
        package = "Requests"
        reason = "Only talks to our own HTTPS API"
        expires = 2027-03-31

        [[ignore]]
        secret = "abc123abc123abc1"
        reason = "Documented example key from the AWS docs"
        expires = "2027-01-15"
        """,
    )
    assert (p.min_priority, p.min_severity, p.reachability, p.secrets, p.suspicious) == (
        "P1",
        "HIGH",
        ("reachable",),
        False,
        "none",
    )
    assert [i.describe() for i in p.ignores] == ["CVE-2018-18074 (Requests)", "secret abc123abc123abc1"]
    assert p.ignores[1].expires == date(2027, 1, 15)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[fail_on]\nmin_priorty = 'P1'\n", "unknown fail_on key"),
        ("[failon]\n", "unknown section"),
        ("[fail_on]\nmin_priority = 'P9'\n", "must be one of"),
        ("[fail_on]\nsecrets = 'yes'\n", "true or false"),
        ("[fail_on]\nreachability = ['maybe']\n", "reachability"),
        ("[[ignore]]\nid = 'X'\nexpires = 2027-01-01\n", "needs a reason"),
        ("[[ignore]]\nid = 'X'\nreason = 'because'\nexpires = 2027-01-01\n", "at least 10"),
        ("[[ignore]]\nid = 'X'\nreason = 'a good long reason'\n", "needs an expiry"),
        ("[[ignore]]\nid = 'X'\nreason = 'a good long reason'\nexpires = 'soon'\n", "needs an expiry"),
        ("[[ignore]]\nid = 'X'\nreason = 'a good long reason'\nexpires = 2030-01-01\n", "more than 365 days"),
        (
            "[[ignore]]\nid = 'X'\nsecret = 'Y'\nreason = 'a good long reason'\nexpires = 2027-01-01\n",
            "exactly one",
        ),
        (
            "[[ignore]]\nsuspicious = 'typosquat'\nreason = 'a good long reason'\nexpires = 2027-01-01\n",
            "needs a package",
        ),
        (
            "[[ignore]]\nid = 'X'\nreson = 'typo'\nreason = 'a good long reason'\nexpires = 2027-01-01\n",
            "unknown key",
        ),
        ("not = [valid toml", "cannot read"),
    ],
)
def test_invalid_policies_are_rejected(tmp_path, text, message):
    with pytest.raises(PolicyError, match=message):
        policy_file(tmp_path, text)


def test_priority_severity_and_reachability_thresholds():
    high_import = finding("HIGH", "reachable")  # 38 + 30 = 68 -> P2
    low_notfound = finding("LOW", "not_found")  # 12 + 5 = 17 -> P4
    assert evaluate(result([high_import]), Policy()).violations
    assert not evaluate(result([low_notfound]), Policy()).violations
    assert not evaluate(result([high_import]), Policy(min_priority="P1")).violations
    assert not evaluate(result([high_import]), Policy(min_severity="CRITICAL")).violations
    assert not evaluate(result([high_import]), Policy(reachability=("unknown",))).violations
    assert not evaluate(result([high_import]), Policy(min_priority="none")).violations


def test_ignore_by_alias_and_package(tmp_path):
    p = policy_file(
        tmp_path,
        """
        [[ignore]]
        id = "CVE-1"
        package = "requests"
        reason = "Only talks to our own HTTPS API"
        expires = 2027-03-31
        """,
    )
    v = evaluate(result([finding(aliases=["CVE-1"])]), p, TODAY)
    assert v.passed and list(v.ignored) == ["vuln:PyPI:requests:GHSA-aaaa"]


def test_ignore_for_other_package_does_not_apply(tmp_path):
    p = policy_file(
        tmp_path,
        """
        [[ignore]]
        id = "GHSA-aaaa"
        package = "flask"
        reason = "Only talks to our own HTTPS API"
        expires = 2027-03-31
        """,
    )
    v = evaluate(result([finding()]), p, TODAY)
    assert not v.passed and [i.describe() for i in v.unused] == ["GHSA-aaaa (flask)"]


def test_expired_ignore_fails_and_stops_suppressing(tmp_path):
    p = policy_file(
        tmp_path,
        """
        [[ignore]]
        id = "GHSA-aaaa"
        reason = "Only talks to our own HTTPS API"
        expires = 2027-01-01
        """,
    )
    v = evaluate(result([finding()]), p, date(2027, 1, 2))
    assert len(v.violations) == 2  # the expired ignore itself, and the finding it no longer hides
    assert "expired on 2027-01-01" in v.violations[0]


def test_secrets_suspicious_and_their_ignores(tmp_path):
    assert len(evaluate(result(secrets=[SECRET], suspicious=[SUS]), Policy()).violations) == 2
    assert evaluate(result(suspicious=[SUS]), Policy(suspicious="high")).passed
    p = policy_file(
        tmp_path,
        """
        [[ignore]]
        secret = "abc123abc123abc1"
        reason = "Documented example key from the AWS docs"
        expires = 2027-01-15
        [[ignore]]
        suspicious = "install_script"
        package = "tiny-lib-xyz"
        reason = "Reviewed the postinstall script, it only copies files"
        expires = 2027-01-15
        """,
    )
    v = evaluate(result(secrets=[SECRET], suspicious=[SUS]), p, TODAY)
    assert v.passed and len(v.ignored) == 2 and v.unused == []


def test_unpinned_and_incomplete():
    flask = Dependency("flask", None, "PyPI", True, "requirements.txt")
    r = result(unchecked=[(flask, "version not pinned")])
    assert evaluate(r, Policy()).passed
    assert not evaluate(r, Policy(unpinned=True)).passed
    v = evaluate(result(complete=False), Policy())
    assert v.incomplete and not v.passed and v.violations == []
    assert evaluate(result(complete=False), Policy(incomplete=False)).passed


def test_scan_exclude_parses_and_validates(tmp_path):
    p = policy_file(tmp_path, '[scan]\nexclude = ["eval/projects", "tests/fixtures/"]\n')
    assert p.exclude == ("eval/projects", "tests/fixtures/")
    with pytest.raises(PolicyError, match="scan.exclude"):
        policy_file(tmp_path, "[scan]\nexclude = 'eval'\n")
    with pytest.raises(PolicyError, match="unknown scan key"):
        policy_file(tmp_path, "[scan]\ninclude = []\n")


def test_excluded_paths_are_skipped_by_every_check(tmp_path, monkeypatch, capsys):
    from supply_chain_guard.cli import main

    (tmp_path / "requirements.txt").write_text("idna==3.7\n")
    fixture = tmp_path / "eval" / "projects" / "demo"
    fixture.mkdir(parents=True)
    (fixture / "requirements.txt").write_text("requests==2.19.0\n")
    (fixture / "app.py").write_text("import requests\nTOKEN = '" + "ghp_" + "A" * 36 + "'\n")
    (tmp_path / "scg-policy.toml").write_text('[scan]\nexclude = ["eval/projects"]\n')
    monkeypatch.setattr("supply_chain_guard.net.http_transport", lambda *a: {"results": [{}]})
    assert main(["scan", str(tmp_path), "--no-cache", "--no-registry", "--json"]) == 0
    import json

    out = json.loads(capsys.readouterr().out)
    assert [d["name"] for d in out["unchecked"] + out["findings"]] == [] and out["secrets"] == []
    assert out["summary"]["dependencies"] == 1
    assert "excluded from the scan: eval/projects" in out["notes"]


def test_excluded_matching():
    from supply_chain_guard.discover import excluded

    assert excluded("eval/projects/a/b.py", ["eval/projects"])
    assert excluded("eval/projects", ["eval/projects/"])
    assert not excluded("eval/projects2/x", ["eval/projects"])
    assert excluded("docs/x.min.js", ["*.min.js"])  # fnmatch: * also crosses folders
    assert excluded("docs/x.min.js", ["docs/*.min.js"])
