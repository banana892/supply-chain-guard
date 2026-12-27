import textwrap

import pytest

from supply_chain_guard.models import Dependency, Finding
from supply_chain_guard.reachability import (
    NOT_FOUND,
    REACHABLE,
    UNKNOWN,
    CodeIndex,
    advisory_symbols,
    assess,
    import_names,
)

YAML = Dependency("pyyaml", "5.3", "PyPI", True, "requirements.txt")
YAML_INDIRECT = Dependency("pyyaml", "5.3", "PyPI", False, "poetry.lock")
LOAD_VULN = {"id": "GHSA-fake-1", "details": "Calling `yaml.load()` on untrusted input runs code."}
NO_FUNC_VULN = {"id": "GHSA-fake-2", "details": "PyYAML has a problem in versions before 5.4."}


def project(tmp_path, files: dict[str, str]):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
    return CodeIndex(tmp_path)


def check(tmp_path, files, dep=YAML, vuln=LOAD_VULN):
    return assess(Finding(dep, vuln), project(tmp_path, files))


def test_named_function_called_is_reachable_with_location(tmp_path):
    r = check(tmp_path, {"app/main.py": "import yaml\n\ndef f(s):\n    return yaml.load(s)\n"})
    assert (r.status, r.level) == (REACHABLE, "function")
    assert r.evidence == ["app/main.py:4"]


def test_from_import_with_alias_is_resolved(tmp_path):
    r = check(tmp_path, {"main.py": "from yaml import load as parse\nparse('x')\n"})
    assert (r.status, r.level) == (REACHABLE, "function")


def test_import_only_when_advisory_names_no_function(tmp_path):
    r = check(tmp_path, {"main.py": "import yaml\nyaml.safe_load('x')\n"}, vuln=NO_FUNC_VULN)
    assert (r.status, r.level) == (REACHABLE, "import")
    assert r.evidence == ["main.py:1"]


def test_imported_but_named_function_unused_is_not_found_with_caveat(tmp_path):
    r = check(tmp_path, {"main.py": "import yaml\nyaml.safe_load('x')\n"})
    assert r.status == NOT_FOUND
    assert "may still call it" in r.reason


def test_direct_dependency_never_imported(tmp_path):
    r = check(tmp_path, {"main.py": "import json\n"})
    assert r.status == NOT_FOUND
    assert "not proof" in r.reason


def test_indirect_dependency_not_imported_is_unknown(tmp_path):
    r = check(tmp_path, {"main.py": "import json\n"}, dep=YAML_INDIRECT)
    assert r.status == UNKNOWN


def test_indirect_dependency_imported_directly_is_analyzed(tmp_path):
    r = check(tmp_path, {"main.py": "import yaml\nyaml.load('x')\n"}, dep=YAML_INDIRECT)
    assert r.status == REACHABLE


def test_dynamic_import_makes_absence_unknown(tmp_path):
    r = check(tmp_path, {"main.py": "import importlib, sys\nimportlib.import_module(sys.argv[1])\n"})
    assert r.status == UNKNOWN


def test_literal_import_module_counts_as_import(tmp_path):
    r = check(tmp_path, {"main.py": "import importlib\nm = importlib.import_module('yaml')\nm.load('x')\n"})
    assert r.status == REACHABLE


def test_unparseable_file_makes_absence_unknown(tmp_path):
    r = check(tmp_path, {"main.py": "import json\n", "old.py": "print 'python 2'\n"})
    assert r.status == UNKNOWN and "could not be parsed" in r.reason


def test_test_code_and_venv_are_ignored(tmp_path):
    files = {
        "main.py": "import json\n",
        "tests/test_x.py": "import yaml\nyaml.load('x')\n",
        "test_y.py": "import yaml\n",
        ".venv/lib/yaml_user.py": "import yaml\n",
    }
    assert check(tmp_path, files).status == NOT_FOUND


def test_no_python_files_is_unknown(tmp_path):
    assert check(tmp_path, {"README.md": "hi"}).status == UNKNOWN


def test_npm_is_unknown(tmp_path):
    dep = Dependency("lodash", "4.17.15", "npm", True, "package-lock.json")
    assert check(tmp_path, {"main.py": "import json\n"}, dep=dep).status == UNKNOWN


@pytest.mark.parametrize(
    ("text", "names", "expected"),
    [
        (
            "The `requests.utils.extract_zipped_paths()` function is unsafe",
            ["requests"],
            ["extract_zipped_paths"],
        ),
        ("When using a `requests.Session` with verify=False", ["requests"], ["Session"]),
        ("`PIL.TarIO.__init__` does not check sizes", ["PIL"], ["TarIO"]),
        ("`PdfParser`'s `get_value()` can recurse", ["PIL"], ["get_value"]),
        ("`str.format_map` allows a sandbox escape", ["jinja2"], []),  # builtin, not the package
        ("See https://urllib3.readthedocs.io/en/2.5.0/x.html", ["urllib3"], []),  # URL, not code
        ("uses eval() on input", ["PIL"], []),  # builtin
        ("Before 5.4 PyYAML is unsafe", ["yaml"], []),
    ],
)
def test_advisory_symbols(text, names, expected):
    assert advisory_symbols({"details": text}, names) == expected


def test_import_names():
    assert import_names("pyyaml") == ["yaml"]
    assert import_names("pillow") == ["PIL"]
    assert import_names("requests") == ["requests"]
    assert "zope.interface" in import_names("zope-interface")


def test_no_reason_ever_claims_safe(tmp_path):
    cases = [
        {"main.py": "import json\n"},
        {"main.py": "import yaml\n"},
        {"main.py": "import yaml\nyaml.load(1)\n"},
    ]
    for i, files in enumerate(cases):
        r = check(tmp_path / str(i), files)
        assert "safe" not in r.reason.lower()
