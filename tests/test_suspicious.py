import io
import urllib.error
from datetime import UTC, datetime

import pytest

from supply_chain_guard.cache import JsonCache
from supply_chain_guard.models import Dependency
from supply_chain_guard.suspicious import RegistryClient, check_names, one_edit_apart, typosquat_target

NOW = datetime(2026, 12, 27, tzinfo=UTC)


def dep(name, eco="PyPI", version="1.0.0", **kw):
    return Dependency(name, version, eco, True, "x", **kw)


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("requests", "reqests", True),  # deletion
        ("requests", "requestss", True),  # insertion
        ("requests", "requezts", True),  # substitution
        ("requests", "reqeusts", True),  # neighbour swap
        ("requests", "requests", False),
        ("requests", "reqeustz", False),  # two edits
        ("abcd", "badc", False),  # two separate swaps
    ],
)
def test_one_edit_apart(a, b, expected):
    assert one_edit_apart(a, b) is expected


def test_typosquat_targets_popular_names_only():
    assert typosquat_target(dep("reqeusts")) == "requests"
    assert typosquat_target(dep("lodahs", "npm")) == "lodash"
    assert typosquat_target(dep("requests")) is None  # the real one
    assert typosquat_target(dep("boto")) is None  # too short to judge
    assert typosquat_target(dep("my-internal-billing-lib")) is None


def test_popular_near_neighbours_are_not_flagged():
    # urllib3 and boto3 are both popular and one edit from other popular names: never flag popular packages.
    assert typosquat_target(dep("urllib3")) is None
    assert typosquat_target(dep("boto3")) is None


def test_lockfile_install_script_is_low_for_popular_medium_otherwise():
    found = check_names(
        [dep("esbuild", "npm", install_script=True), dep("tiny-helper-xyz", "npm", install_script=True)]
    )
    assert [(s.dependency.name, s.kind, s.severity) for s in found] == [
        ("esbuild", "install_script", "low"),
        ("tiny-helper-xyz", "install_script", "medium"),
    ]


class FakeRegistry:
    def __init__(self, docs):
        self.docs = docs  # url suffix -> doc, or an exception
        self.calls = []

    def __call__(self, method, url, body):
        self.calls.append(url)
        for suffix, doc in self.docs.items():
            if url.endswith(suffix):
                if isinstance(doc, Exception):
                    raise doc
                return doc
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())


def registry(tmp_path, docs):
    fake = FakeRegistry(docs)
    return RegistryClient(JsonCache(tmp_path), fake, backoff=0), fake


def pypi_doc(first_upload, files_for_version):
    return {
        "releases": {
            "0.1.0": [{"packagetype": "sdist", "upload_time_iso_8601": first_upload}],
            "1.0.0": files_for_version,
        }
    }


WHEEL = [{"packagetype": "bdist_wheel", "upload_time_iso_8601": "2026-12-20T00:00:00Z"}]
SDIST = [{"packagetype": "sdist", "upload_time_iso_8601": "2020-01-01T00:00:00Z"}]


def test_new_pypi_package_is_flagged(tmp_path):
    client, _ = registry(tmp_path, {"/pypi/fresh-pkg-xyz/json": pypi_doc("2026-12-20T00:00:00Z", WHEEL)})
    found, errors = client.check([dep("fresh-pkg-xyz")], NOW)
    assert [(s.kind, s.reason) for s in found] == [
        ("new_package", "first published on PyPI 7 days ago (2026-12-20)")
    ]
    assert errors == []


def test_old_sdist_only_pypi_package_runs_setup_py(tmp_path):
    client, _ = registry(tmp_path, {"/pypi/old-pkg-xyz/json": pypi_doc("2019-01-01T00:00:00Z", SDIST)})
    found, _ = client.check([dep("old-pkg-xyz")], NOW)
    assert [(s.kind, s.severity) for s in found] == [("install_script", "medium")]
    assert "setup.py" in found[0].reason


def test_npm_hooks_and_age(tmp_path):
    doc = {
        "time": {"created": "2026-12-25T10:00:00.000Z"},
        "versions": {"1.0.0": {"scripts": {"postinstall": "node x.js", "test": "jest"}}},
    }
    client, fake = registry(tmp_path, {"/@scope%2Fnew-thing": doc, "/@scope/new-thing": doc})
    found, _ = client.check([dep("@scope/new-thing", "npm")], NOW)
    assert {s.kind for s in found} == {"new_package", "install_script"}
    assert "postinstall" in next(s.reason for s in found if s.kind == "install_script")


def test_missing_from_registry_is_dependency_confusion_risk(tmp_path):
    client, _ = registry(tmp_path, {})
    found, errors = client.check([dep("acme-internal-utils")], NOW)
    assert [s.kind for s in found] == ["not_on_registry"] and errors == []


def test_popular_packages_skip_the_network(tmp_path):
    client, fake = registry(tmp_path, {})
    found, _ = client.check([dep("requests", version="2.31.0"), dep("react", "npm")], NOW)
    assert found == [] and fake.calls == []


def test_registry_down_is_an_error_not_silence(tmp_path):
    client, _ = registry(tmp_path, {"/json": urllib.error.URLError("down")})
    found, errors = client.check([dep("some-pkg-xyz")], NOW)
    assert found == [] and len(errors) == 1


def test_results_are_cached(tmp_path):
    client, fake = registry(tmp_path, {"/pypi/old-pkg-xyz/json": pypi_doc("2019-01-01T00:00:00Z", WHEEL)})
    client.check([dep("old-pkg-xyz")], NOW)
    client.check([dep("old-pkg-xyz")], NOW)
    assert len(fake.calls) == 1


def test_typosquat_severity_lower_for_version_digit_suffix():
    found = check_names([dep("reqeusts"), dep("elasticsearch9")])
    assert [(s.dependency.name, s.severity) for s in found] == [
        ("reqeusts", "high"),
        ("elasticsearch9", "medium"),
    ]


@pytest.mark.parametrize(
    ("name", "eco", "expected"),
    [
        ("requests-py", "PyPI", ("requests", "-py")),
        ("python-requests", "PyPI", ("requests", "python-")),
        ("pyrequests", "PyPI", ("requests", "py")),
        ("lodash-js", "npm", ("lodash", "-js")),
        ("node-express", "npm", ("express", "node-")),
        ("pytest-django", "PyPI", None),  # plugin naming, meaningful suffix: not a filler affix
        ("requests-oauthlib", "PyPI", None),
        ("pyjwt", "PyPI", None),  # popular itself
        ("python-six", "PyPI", None),  # target too short to judge
    ],
)
def test_affix_target(name, eco, expected):
    from supply_chain_guard.suspicious import affix_target

    assert affix_target(dep(name, eco)) == expected


def test_affix_squat_reported_as_medium_typosquat():
    found = check_names([dep("requests-py")])
    assert [(s.kind, s.severity, s.reason) for s in found] == [
        ("typosquat", "medium", "name is the popular package 'requests' with '-py' added")
    ]


def test_requirements_build_reverse_dependency_map(tmp_path):
    flask = Dependency("Flask", "0.12.2", "PyPI", True, "requirements.txt")
    lone = Dependency("lonely", "1.0", "PyPI", True, "requirements.txt")
    loose = Dependency("ruff", None, "PyPI", True, "pyproject.toml")
    meta = {
        "info": {
            "requires_dist": [
                "Werkzeug>=0.7",
                "Jinja2 (>=2.4)",
                "itsdangerous>=0.21",
                'pytest; extra == "dev"',
                'importlib-metadata; python_version < "3.8"',
                "not a valid requirement !!",
            ]
        }
    }
    old = Dependency("ancient", "0.1", "PyPI", True, "requirements.txt")
    reg, fake = registry(
        tmp_path,
        {
            "/Flask/0.12.2/json": meta,
            "/lonely/1.0/json": OSError("down"),
            "/ancient/0.1/json": {"info": {"requires_dist": None}},  # no metadata is not "no dependencies"
        },
    )
    required_by, failed = reg.requirements([flask, lone, loose, old])
    assert required_by == {
        "werkzeug": ["Flask"],
        "jinja2": ["Flask"],
        "itsdangerous": ["Flask"],
        "importlib-metadata": ["Flask"],
        "pytest": ["Flask (optional extra 'dev')"],
    }
    assert failed == ["lonely", "ancient"]
    assert not any("ruff" in u for u in fake.calls)  # unpinned: no version to look up
    calls = len(fake.calls)
    assert reg.requirements([flask, old])[1] == ["ancient"]
    assert len(fake.calls) == calls  # both answers cached


def test_requirements_fall_back_to_wheel_metadata(tmp_path):
    import hashlib

    old = Dependency("flask", "0.12.2", "PyPI", True, "requirements.txt")
    meta = (
        "Metadata-Version: 2.0\nName: Flask\nRequires-Dist: Werkzeug (>=0.7)\nRequires-Dist: Jinja2 (>=2.4)\n"
        "\nRequires-Dist: not-a-header-this-is-the-description\n"
    )
    good = hashlib.sha256(meta.encode()).hexdigest()

    def index(sha):
        files = [
            ("Flask-0.12.2.tar.gz", False),
            ("Flask-0.12.1-py2.py3-none-any.whl", {"sha256": "x"}),
            ("Flask-0.12.2-py2.py3-none-any.whl", {"sha256": sha}),
        ]
        return {"files": [{"filename": f, "url": f"https://f/{f}", "core-metadata": m} for f, m in files]}

    docs = {
        "/flask/0.12.2/json": {"info": {"requires_dist": None}},
        "Flask-0.12.2-py2.py3-none-any.whl.metadata": {"text": meta},
    }
    reg, fake = registry(tmp_path / "ok", docs | {"vnd.pypi.simple.v1+json": index(good)})
    assert reg.requirements([old]) == ({"werkzeug": ["flask"], "jinja2": ["flask"]}, [])
    assert not any("0.12.1" in u for u in fake.calls)  # other versions' wheels are not read

    # a metadata file that does not match the index's hash is not trusted
    reg, _ = registry(tmp_path / "bad", docs | {"vnd.pypi.simple.v1+json": index("0" * 64)})
    assert reg.requirements([old]) == ({}, ["flask"])


def test_soften_lowers_only_established_digit_suffix_names(tmp_path):
    now = datetime(2026, 12, 27, tzinfo=UTC)
    old = Dependency("elasticsearch8", "1.0.0", "PyPI", True, "requirements.txt")
    young = Dependency("elasticsearch9", "1.0.0", "PyPI", True, "requirements.txt")
    squat = Dependency("reqeusts", "1.0.0", "PyPI", True, "requirements.txt")
    reg, _ = registry(
        tmp_path,
        {
            "/elasticsearch8/json": pypi_doc("2021-11-29T00:00:00Z", WHEEL),
            "/elasticsearch9/json": pypi_doc("2026-11-01T00:00:00Z", WHEEL),
            "/reqeusts/json": pypi_doc("2015-01-01T00:00:00Z", WHEEL),
        },
    )
    signals = {s.dependency.name: s for s in reg.soften(check_names([old, young, squat]), now)}
    assert (
        signals["elasticsearch8"].severity == "low"
        and "public since 2021-11-29" in signals["elasticsearch8"].reason
    )
    assert signals["elasticsearch9"].severity == "medium"  # under a year old
    assert signals["reqeusts"].severity == "high"  # not a digit-suffix name: age never excuses a typo
