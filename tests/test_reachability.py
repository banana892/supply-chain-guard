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
    guess_import_names,
    installed_import_names,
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
def test_advisory_symbols_strong(text, names, expected):
    assert advisory_symbols({"details": text}, names)[0] == expected


def test_guess_import_names():
    assert guess_import_names("pyyaml") == ["yaml"]
    assert guess_import_names("pillow") == ["PIL"]
    assert guess_import_names("requests") == ["requests"]
    assert "zope.interface" in guess_import_names("zope-interface")


def test_no_reason_ever_claims_safe(tmp_path):
    cases = [
        {"main.py": "import json\n"},
        {"main.py": "import yaml\n"},
        {"main.py": "import yaml\nyaml.load(1)\n"},
    ]
    for i, files in enumerate(cases):
        r = check(tmp_path / str(i), files)
        assert "safe" not in r.reason.lower()


def test_weak_symbols_from_prose_and_backticks():
    strong, weak = advisory_symbols(
        {"details": "untrusted YAML via the full_load method or `FullLoader`; see `xmlattr`"}, ["yaml"]
    )
    assert strong == []
    assert weak == ["FullLoader", "full_load", "xmlattr"]


PROSE_VULN = {"id": "GHSA-fake-3", "details": "Code execution through the full_load method."}


def test_weak_symbol_used_raises_to_function_level(tmp_path):
    r = check(tmp_path, {"main.py": "import yaml\nyaml.full_load('x')\n"}, vuln=PROSE_VULN)
    assert (r.status, r.level, r.evidence) == (REACHABLE, "function", ["main.py:2"])


def test_weak_symbol_unused_never_lowers_to_not_found(tmp_path):
    r = check(tmp_path, {"main.py": "import yaml\nyaml.safe_load('x')\n"}, vuln=PROSE_VULN)
    assert (r.status, r.level) == (REACHABLE, "import")


def _fake_venv_package(root, dist_info, files: dict):
    info = root / ".venv/lib/python3.12/site-packages" / dist_info
    info.mkdir(parents=True)
    for name, text in files.items():
        (info / name).write_text(text)


def test_installed_metadata_top_level_and_record(tmp_path):
    _fake_venv_package(tmp_path, "Weird_Dist-1.0.dist-info", {"top_level.txt": "oddname\n"})
    _fake_venv_package(
        tmp_path,
        "other_pkg-2.0.dist-info",
        {
            "RECORD": (
                "realmod/__init__.py,sha256=x,10\n"
                "_realmod_c.cpython-312-x86_64-linux-gnu.so,sha256=y,20\n"
                "other_pkg-2.0.dist-info/METADATA,,\n"
                "../../bin/tool,,\n"
            )
        },
    )
    assert installed_import_names(tmp_path) == {
        "weird-dist": ["oddname"],
        "other-pkg": ["_realmod_c", "realmod"],
    }


def test_installed_metadata_beats_guess(tmp_path):
    _fake_venv_package(tmp_path, "weird_dist-1.0.dist-info", {"top_level.txt": "oddname\n"})
    dep = Dependency("weird-dist", "1.0", "PyPI", True, "requirements.txt")
    r = check(tmp_path, {"main.py": "import oddname\n"}, dep=dep, vuln=NO_FUNC_VULN)
    assert r.status == REACHABLE


def test_guessed_name_with_unmatched_imports_is_unknown(tmp_path):
    # A package whose import name we can't know: the code imports "oddname", nothing claims it.
    dep = Dependency("weird-dist", "1.0", "PyPI", True, "requirements.txt")
    files = {"main.py": "import os\nimport oddname\nfrom app import helpers\n", "app/helpers.py": ""}
    r = assess(Finding(dep, NO_FUNC_VULN), project(tmp_path, files), [dep])
    assert r.status == UNKNOWN and "oddname" in r.reason
    assert "app" not in r.reason and "os" not in r.reason.split("imports")[1]


def test_guessed_name_with_all_imports_explained_is_not_found(tmp_path):
    dep = Dependency("weird-dist", "1.0", "PyPI", True, "requirements.txt")
    other = Dependency("pyyaml", "5.3", "PyPI", True, "requirements.txt")
    files = {"main.py": "import os\nimport yaml\n"}
    r = assess(Finding(dep, NO_FUNC_VULN), project(tmp_path, files), [dep, other])
    assert r.status == NOT_FOUND


def test_direct_dependency_required_by_another_package_is_unknown(tmp_path):
    # A pinned requirements.txt lists everything as direct; Flask still uses Werkzeug on every request.
    werkzeug = Dependency("werkzeug", "0.14.1", "PyPI", True, "requirements.txt")
    flask = Dependency("flask", "0.12.2", "PyPI", True, "requirements.txt")
    deps = [werkzeug, flask]
    index = project(tmp_path, {"app.py": "import flask\n"})
    r = assess(Finding(werkzeug, NO_FUNC_VULN), index, deps, {"werkzeug": ["flask"]})
    assert r.status == UNKNOWN and "flask depends on it" in r.reason
    # without that knowledge it stays not_found
    assert assess(Finding(werkzeug, NO_FUNC_VULN), index, deps, {}).status == NOT_FOUND


def test_dispatching_call_turns_function_level_not_found_into_unknown(tmp_path):
    pillow = Dependency("pillow", "8.0.0", "PyPI", True, "requirements.txt")  # parsers canonicalize names
    decoder_bug = {"id": "GHSA-fake-3", "details": "Overflow in `TiffDecode()` on crafted files."}
    opens = {"app.py": "from PIL import Image as Img\n\ndef thumb(p):\n    return Img.open(p)\n"}
    r = assess(Finding(pillow, decoder_bug), project(tmp_path / "a", opens), [pillow])
    assert r.status == UNKNOWN and "Image.open" in r.reason and r.evidence == ["app.py:4"]
    # importing PIL without calling Image.open keeps the normal function-level answer
    only_new = {"app.py": "from PIL import Image\n\nIMG = Image.new('RGB', (1, 1))\n"}
    assert (
        assess(Finding(pillow, decoder_bug), project(tmp_path / "b", only_new), [pillow]).status == NOT_FOUND
    )


@pytest.mark.parametrize(
    "dist,code,advisory,expected",
    [
        # Fernet calls Cipher.update internally
        (
            "cryptography",
            "from cryptography.fernet import Fernet\nFernet(k).encrypt(b)\n",
            "Overflow in `update()` when encrypting large values.",
            REACHABLE,
        ),
        # ... but not update_into, which only direct users call
        (
            "cryptography",
            "from cryptography.fernet import Fernet\nFernet(k).encrypt(b)\n",
            "Memory corruption in `update_into()`.",
            NOT_FOUND,
        ),
        (
            "requests",
            "import requests\nrequests.get(u)\n",
            "Temp file reuse in `extract_zipped_paths()`.",
            REACHABLE,
        ),
        (
            "requests",
            "import requests\nrequests.get(u)\n",
            "Problem with `requests.Session()` and verify=False.",
            NOT_FOUND,
        ),
        # importing django.http means requests are being handled
        (
            "django",
            "from django.http import JsonResponse\n",
            "Quadratic time in `parse_header_parameters()`.",
            REACHABLE,
        ),
        ("django", "from django.http import JsonResponse\n", "SQL injection via `Trunc()`.", NOT_FOUND),
    ],
)
def test_known_internal_calls(tmp_path, dist, code, advisory, expected):
    dep = Dependency(dist, "1.0", "PyPI", True, "requirements.txt")
    r = assess(
        Finding(dep, {"id": "GHSA-fake-9", "details": advisory}), project(tmp_path, {"app.py": code}), [dep]
    )
    assert r.status == expected
    if expected == REACHABLE:
        assert "through the library" in r.reason and r.level == "function" and r.evidence
