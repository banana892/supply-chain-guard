import io
import json
import os
import urllib.error

import pytest

from supply_chain_guard.cache import JsonCache
from supply_chain_guard.cli import EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_OK, main
from supply_chain_guard.models import Dependency
from supply_chain_guard.osv import API, OSVClient
from supply_chain_guard.scan import scan

REQUESTS = Dependency("requests", "2.19.0", "PyPI", True, "requirements.txt")
SAFE = Dependency("idna", "3.7", "PyPI", False, "requirements.txt")
UNPINNED = Dependency("flask", None, "PyPI", True, "requirements.txt")

VULN = {
    "id": "GHSA-fake-0001",
    "modified": "2024-01-01T00:00:00Z",
    "aliases": ["CVE-0000-0001"],
    "summary": "Fake advisory used in tests",
    "database_specific": {"severity": "CRITICAL"},  # high enough to fail the default policy
}


class FakeOSV:
    """Stands in for api.osv.dev. `vulns` maps (name, version) -> list of OSV records."""

    def __init__(self, vulns, fail=None):
        self.vulns = vulns
        self.fail = fail  # exception to raise on every call, or None
        self.calls = []

    def __call__(self, method, url, body):
        self.calls.append((method, url))
        if self.fail:
            raise self.fail
        if url == f"{API}/querybatch":
            return {
                "results": [
                    {
                        "vulns": [
                            {"id": v["id"], "modified": v["modified"]}
                            for v in self.vulns.get((q["package"]["name"], q["version"]), [])
                        ]
                    }
                    for q in body["queries"]
                ]
            }
        vid = url.rsplit("/", 1)[1]
        v = next(v for vs in self.vulns.values() for v in vs if v["id"] == vid)
        return {**v, "modified": v["modified"].replace("Z", "123Z")}  # like OSV: more digits than querybatch


def client(transport, tmp_path, **kw):
    return OSVClient(JsonCache(tmp_path / "cache"), transport, backoff=0, **kw)


def test_finds_vulns_and_lists_unpinned_as_unchecked(tmp_path):
    fake = FakeOSV({("requests", "2.19.0"): [VULN]})
    findings, unchecked, errors = client(fake, tmp_path).check([REQUESTS, SAFE, UNPINNED])
    assert [(f.dependency.name, f.vuln["summary"]) for f in findings] == [("requests", VULN["summary"])]
    assert unchecked == [(UNPINNED, "version not pinned")]
    assert errors == []


def test_second_run_is_served_from_cache(tmp_path):
    fake = FakeOSV({("requests", "2.19.0"): [VULN]})
    client(fake, tmp_path).check([REQUESTS, SAFE])
    calls = len(fake.calls)
    findings, _, errors = client(fake, tmp_path).check([REQUESTS, SAFE])
    assert len(fake.calls) == calls  # no network at all
    assert len(findings) == 1 and errors == []


def test_changed_advisory_is_refetched(tmp_path):
    fake = FakeOSV({("requests", "2.19.0"): [VULN]})
    client(fake, tmp_path).check([REQUESTS])
    updated = {**VULN, "modified": "2025-01-01T00:00:00Z", "summary": "Updated text"}
    fake.vulns = {("requests", "2.19.0"): [updated]}
    for f in (tmp_path / "cache").iterdir():  # expire the query cache only
        if "summary" not in f.read_text():  # query entries hold only ids
            f.unlink()
    findings, _, _ = client(fake, tmp_path).check([REQUESTS])
    assert findings[0].vuln["summary"] == "Updated text"


def test_osv_unreachable_means_incomplete_never_clean(tmp_path):
    fake = FakeOSV({}, fail=urllib.error.URLError("no network"))
    findings, unchecked, errors = client(fake, tmp_path).check([REQUESTS, SAFE])
    assert findings == []
    assert {d for d, _ in unchecked} == {REQUESTS, SAFE}
    assert errors and "no network" in errors[0]
    assert len(fake.calls) == 3  # retried


def test_client_errors_are_not_retried(tmp_path):
    err = urllib.error.HTTPError(f"{API}/querybatch", 400, "Bad Request", {}, io.BytesIO())
    fake = FakeOSV({}, fail=err)
    _, _, errors = client(fake, tmp_path).check([REQUESTS])
    assert len(fake.calls) == 1 and "HTTP 400" in errors[0]


def test_detail_fetch_failure_still_reports_the_finding(tmp_path):
    fake = FakeOSV({("requests", "2.19.0"): [VULN]})

    def flaky(method, url, body):
        if "/vulns/" in url:
            raise TimeoutError("slow")
        return fake(method, url, body)

    findings, _, errors = client(flaky, tmp_path).check([REQUESTS])
    assert findings[0].vuln["id"] == "GHSA-fake-0001"
    assert "details unavailable" in findings[0].vuln["summary"]
    assert errors == ["could not fetch details for GHSA-fake-0001"]


def test_alias_duplicates_and_withdrawn_are_dropped(tmp_path):
    pysec = {"id": "PYSEC-fake-1", "modified": "x", "aliases": ["GHSA-fake-0001"]}
    withdrawn = {"id": "GHSA-fake-0002", "modified": "x", "withdrawn": "2024-02-01T00:00:00Z"}
    fake = FakeOSV({("requests", "2.19.0"): [VULN, pysec, withdrawn]})
    findings, _, _ = client(fake, tmp_path).check([REQUESTS])
    assert [f.vuln["id"] for f in findings] == ["GHSA-fake-0001"]


def test_pagination_is_followed(tmp_path):
    pages = iter(
        [
            {
                "results": [
                    {
                        "vulns": [{"id": "GHSA-fake-0001", "modified": VULN["modified"]}],
                        "next_page_token": "t",
                    }
                ]
            },
            {"results": [{"vulns": [{"id": "GHSA-fake-0003", "modified": "x"}]}]},
        ]
    )
    second = {"id": "GHSA-fake-0003", "modified": "x", "summary": "second page"}

    def transport(method, url, body):
        if url.endswith("querybatch"):
            if "page_token" in body["queries"][0]:
                assert body["queries"][0]["page_token"] == "t"
            return next(pages)
        return VULN if url.endswith("0001") else second

    findings, _, _ = client(transport, tmp_path).check([REQUESTS])
    assert [f.vuln["id"] for f in findings] == ["GHSA-fake-0001", "GHSA-fake-0003"]


def test_malformed_response_is_an_error_not_clean(tmp_path):
    findings, unchecked, errors = client(lambda *a: {"oops": True}, tmp_path).check([REQUESTS])
    assert findings == [] and unchecked and errors


@pytest.mark.parametrize(
    ("vulns", "fail", "code", "text"),
    [
        ({("requests", "2.19.0"): [VULN]}, None, EXIT_FINDINGS, "GHSA-fake-0001"),
        ({}, None, EXIT_OK, "no known vulnerabilities"),
        ({}, urllib.error.URLError("down"), EXIT_INCOMPLETE, "INCOMPLETE"),
    ],
)
def test_cli_exit_codes(tmp_path, capsys, monkeypatch, vulns, fail, code, text):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    fake = FakeOSV(vulns, fail)
    monkeypatch.setattr("supply_chain_guard.net.http_transport", fake)
    monkeypatch.setattr("time.sleep", lambda s: None)
    assert main(["scan", str(tmp_path), "--cache-dir", str(tmp_path / "c"), "--no-registry"]) == code
    out = capsys.readouterr().out
    assert text in out
    if fail:
        assert "no known vulnerabilities" not in out


@pytest.mark.skipif(not os.environ.get("SCG_LIVE"), reason="set SCG_LIVE=1 to call the real OSV API")
def test_live_osv(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    result = scan(tmp_path, OSVClient(JsonCache(None, enabled=False)))
    print(json.dumps([f.vuln["id"] for f in result.findings]))
    assert result.complete and result.findings


class FakeRegistry:
    """Registry stand-in: reverse dependencies, no suspicious signals, and a list of failed lookups."""

    def __init__(self, required_by, failed):
        self.required_by, self.failed = required_by, failed

    def requirements(self, deps):
        return self.required_by, self.failed

    def check(self, deps):
        return [], []

    def soften(self, suspicious):
        return suspicious


def test_scan_uses_reverse_dependencies_and_reports_missing_lists(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\nrequests==2.19.0\n")
    (tmp_path / "app.py").write_text("import flask\n")
    osv = client(FakeOSV({("requests", "2.19.0"): [VULN]}), tmp_path)
    result = scan(tmp_path, osv, FakeRegistry({"requests": ["flask"]}, ["flask"]))
    assert result.findings[0].reachability.status == "unknown"
    assert "flask depends on it" in result.findings[0].reachability.reason
    assert any("no dependency list from PyPI for flask" in n for n in result.notes)
    assert result.complete  # a missing dependency list is a note, never a lookup failure


def test_http_transport_returns_json_or_text(monkeypatch):
    from supply_chain_guard import net

    class Response(io.BytesIO):
        def __init__(self, body, content_type):
            super().__init__(body)
            self.headers = {"Content-Type": content_type}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    replies = iter(
        [Response(b'{"ok": 1}', "application/json"), Response(b"Requires-Dist: x\n", "text/plain")]
    )
    sent = []
    monkeypatch.setattr(net.urllib.request, "urlopen", lambda req, timeout: sent.append(req) or next(replies))
    assert net.http_transport("POST", "https://x/q", {"a": 1}) == {"ok": 1}
    assert net.http_transport("GET", "https://x/m.metadata", None) == {"text": "Requires-Dist: x\n"}
    assert sent[0].data == b'{"a": 1}' and sent[1].data is None
    assert sent[0].get_header("User-agent") == "supply-chain-guard"  # generic: no user or project details
