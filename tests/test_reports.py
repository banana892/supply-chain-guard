import json
from pathlib import Path

import pytest
from jsonschema import Draft4Validator, Draft7Validator
from referencing import Registry, Resource

from supply_chain_guard.cli import main
from supply_chain_guard.models import Dependency, Finding, Reachability, ScanResult, SecretFinding, Suspicion
from supply_chain_guard.reports import purl, to_cyclonedx, to_html, to_json, to_sarif
from supply_chain_guard.scoring import score

SCHEMAS = Path(__file__).parent / "schemas"

REQ = Dependency("requests", "2.19.0", "PyPI", True, "requirements.txt")
URLLIB = Dependency("urllib3", "1.24.1", "PyPI", False, "poetry.lock")
UI = Dependency("@scope/ui", "1.0.0", "npm", True, "web/package-lock.json")
FLASK = Dependency("flask", None, "PyPI", True, "requirements.txt")

XSS = "<script>alert('x')</script>"
VULN = {
    "id": "GHSA-fake-0001",
    "summary": f"Credentials leak {XSS}",
    "database_specific": {"severity": "HIGH"},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}],
        }
    ],
}


def make_result(tmp_path: Path, complete=True) -> ScanResult:
    (tmp_path / "requirements.txt").write_text("flask>=2\nrequests==2.19.0\n")
    f1 = Finding(REQ, VULN, Reachability("reachable", "uses get", "function", ["app/main.py:7"]))
    f2 = Finding(
        URLLIB, {"id": "PYSEC-fake-2", "details": "no severity here"}, Reachability("unknown", "indirect")
    )
    for f in (f1, f2):
        f.score = score(f)
    return ScanResult(
        dependencies=[FLASK, REQ, URLLIB, UI],
        findings=[f1, f2],
        unchecked=[(FLASK, "version not pinned")],
        warnings=[] if complete else ["web/package.json: no package-lock.json"],
        errors=[],
        suspicious=[Suspicion(UI, "install_script", "medium", "runs code at install time")],
        secrets=[SecretFinding("aws-access-key-id", "config/.env", 3, "AKIA********", "f" * 16)],
    )


def test_purl():
    assert purl(REQ) == "pkg:pypi/requests@2.19.0"
    assert purl(UI) == "pkg:npm/%40scope/ui@1.0.0"
    assert purl(FLASK) == "pkg:pypi/flask"


def test_cyclonedx_validates_against_official_schema(tmp_path):
    bom = to_cyclonedx(make_result(tmp_path), tmp_path)
    resources = [
        (
            f"http://cyclonedx.org/schema/{name}",
            Resource.from_contents(json.loads((SCHEMAS / name).read_text())),
        )
        for name in ("spdx.schema.json", "jsf-0.82.schema.json")
    ]
    schema = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text())
    errors = list(Draft7Validator(schema, registry=Registry().with_resources(resources)).iter_errors(bom))
    assert errors == [], [e.message for e in errors[:5]]


def test_cyclonedx_content(tmp_path):
    bom = to_cyclonedx(make_result(tmp_path), tmp_path)
    assert {c["purl"] for c in bom["components"]} == {
        "pkg:pypi/flask",
        "pkg:pypi/requests@2.19.0",
        "pkg:pypi/urllib3@1.24.1",
        "pkg:npm/%40scope/ui@1.0.0",
    }
    assert bom["dependencies"] == [
        {
            "ref": "root",
            "dependsOn": ["pkg:npm/%40scope/ui@1.0.0", "pkg:pypi/flask", "pkg:pypi/requests@2.19.0"],
        }
    ]  # direct only
    v = bom["vulnerabilities"][0]
    assert v["ratings"][0] == {
        "source": {"name": "OSV"},
        "severity": "high",
        "score": 7.5,
        "method": "CVSSv31",
    }
    assert v["recommendation"] == "Upgrade to 2.20.0"
    assert {x["analysis"]["state"] for x in bom["vulnerabilities"]} == {"in_triage"}  # never "not_affected"


def test_sarif_validates_against_official_schema(tmp_path):
    sarif = to_sarif(make_result(tmp_path), tmp_path)
    schema = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text())
    errors = list(Draft4Validator(schema).iter_errors(sarif))
    assert errors == [], [e.message for e in errors[:5]]


def test_sarif_content(tmp_path):
    run = to_sarif(make_result(tmp_path), tmp_path)["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    vuln = by_rule["GHSA-fake-0001"]
    assert (
        vuln["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    )  # line of requests in the file
    assert vuln["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/main.py"
    assert vuln["level"] == "error"  # P1
    secret = by_rule["scg/secret/aws-access-key-id"]
    assert (secret["level"], secret["locations"][0]["physicalLocation"]["region"]["startLine"]) == (
        "error",
        3,
    )
    assert by_rule["scg/suspicious/install_script"]["level"] == "warning"
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["GHSA-fake-0001"]["properties"]["security-severity"] == "7.5"
    assert (
        rules["PYSEC-fake-2"]["properties"]["security-severity"] == "5.5"
    )  # unknown severity -> medium band
    assert all(r["ruleIndex"] == list(rules).index(r["ruleId"]) for r in run["results"])
    assert run["invocations"][0]["executionSuccessful"] is True


def test_incomplete_scan_is_marked_everywhere(tmp_path):
    r = make_result(tmp_path, complete=False)
    assert to_sarif(r, tmp_path)["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert to_json(r)["status"] == "incomplete"
    assert "INCOMPLETE" in to_html(r, tmp_path)


def test_html_escapes_advisory_text_and_shows_masked_secrets_only(tmp_path):
    page = to_html(make_result(tmp_path), tmp_path)
    assert XSS not in page and "&lt;script&gt;" in page
    assert "AKIA********" in page
    assert "not proof" in page


def test_json_report_shape(tmp_path):
    j = to_json(make_result(tmp_path))
    assert j["summary"] == {
        "dependencies": 4,
        "not_checked": 1,
        "vulnerabilities": 2,
        "suspicious": 1,
        "secrets": 1,
    }
    assert j["findings"][0]["url"] == "https://osv.dev/vulnerability/GHSA-fake-0001"
    assert j["findings"][0]["score"]["priority"] == "P1"


@pytest.mark.parametrize("fmt", ["json", "sarif", "sbom", "html"])
def test_cli_writes_every_format_without_raw_secrets(tmp_path, monkeypatch, fmt):
    secret = "ghp" + "_" + "Fake0Token0For0Tests0Only0bbbbbbbbbb"
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "requirements.txt").write_text("requests==2.19.0\n")
    (proj / "settings.py").write_text(f'TOKEN = "{secret}"\n')
    monkeypatch.setattr("supply_chain_guard.net.http_transport", lambda *a: {"results": [{}]})
    out = tmp_path / f"report.{fmt}"
    main(["scan", str(proj), "--no-cache", "--no-registry", f"--{fmt}", str(out)])
    text = out.read_text()
    assert secret not in text and secret[4:] not in text
    if fmt != "sbom":  # an SBOM lists components only; it has no secrets section
        assert "ghp_" in text  # the masked preview is there
    if fmt != "html":
        json.loads(text)


def test_cli_writes_several_formats_in_one_run(tmp_path, monkeypatch, capsys):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    monkeypatch.setattr("supply_chain_guard.net.http_transport", lambda *a: {"results": [{}]})
    files = {f: tmp_path / f"out.{f}" for f in ("json", "sarif", "sbom", "html")}
    args = [x for f, p in files.items() for x in (f"--{f}", str(p))]
    main(["scan", str(tmp_path), "--no-cache", "--no-registry", *args])
    assert all(p.stat().st_size > 100 for p in files.values())
    assert "dependencies" in capsys.readouterr().out  # text summary still printed when nothing goes to stdout


def test_html_marks_ignored_items(tmp_path):
    from datetime import date

    from supply_chain_guard.policy import Ignore, Verdict

    r = make_result(tmp_path)
    ig = Ignore("Only talks to our own HTTPS API", date(2027, 3, 31), id="GHSA-fake-0001")
    page = to_html(r, tmp_path, Verdict(ignored={"vuln:PyPI:requests:GHSA-fake-0001": ig}))
    assert "class='ignored'" in page and "Only talks to our own HTTPS API" in page
    assert page.count("class='ignored'") == 1


def test_markdown_summary_escapes_untrusted_text(tmp_path):
    from supply_chain_guard.reports import to_markdown

    r = make_result(tmp_path)
    r.findings[0].dependency = Dependency(
        "evil](http://x.invalid)![img", "1.0", "PyPI", True, "requirements.txt"
    )
    md = to_markdown(r)
    import re

    assert not re.search(r"(?<!\\)\]\(", md) and not re.search(
        r"(?<!\\)!(?<!\\)\[", md
    )  # no unescaped link/image
    assert "evil\\](http" in md
    assert "| P1 88 |" in md and "AKIA\\*\\*\\*\\*" in md
