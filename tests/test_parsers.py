import json
import textwrap
from pathlib import Path

from supply_chain_guard.cli import main
from supply_chain_guard.discover import collect


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))
    return path


def by_name(deps):
    return {(d.name, d.version): d for d in deps}


def test_requirements_pins_ranges_comments_hashes_and_includes(tmp_path):
    write(
        tmp_path,
        "requirements.txt",
        """\
        # comment
        Requests==2.19.0  # inline comment
        Flask>=2.0
        urllib3==1.24.1 \\
            --hash=sha256:abc
        pyyaml==5.3; python_version >= "3.6"
        -e ./local-pkg
        --index-url https://example.invalid/simple
        -r requirements-dev.txt
        """,
    )
    write(tmp_path, "requirements-dev.txt", "pytest==7.0.0\n-r requirements.txt\n")  # include cycle

    deps, warnings = collect(tmp_path)
    got = by_name(deps)
    assert ("requests", "2.19.0") in got  # name normalized
    assert ("flask", None) in got  # range -> unpinned, not guessed
    assert ("urllib3", "1.24.1") in got
    assert ("pyyaml", "5.3") in got
    assert ("pytest", "7.0.0") in got
    assert all(d.direct and d.ecosystem == "PyPI" for d in deps)
    assert warnings == []


def test_requirements_bad_line_and_missing_include_warn(tmp_path):
    write(tmp_path, "requirements.txt", "good==1.0\nthis is not valid!!\n-r missing.txt\n")
    deps, warnings = collect(tmp_path)
    assert [d.name for d in deps] == ["good"]
    assert len(warnings) == 2


def test_pyproject_pep621_and_poetry_with_lock(tmp_path):
    write(
        tmp_path,
        "pyproject.toml",
        """\
        [project]
        name = "demo"
        dependencies = ["jinja2==2.10", "click>=8"]
        [project.optional-dependencies]
        docs = ["Sphinx==7.0.0"]

        [tool.poetry.dependencies]
        python = "^3.11"
        requests = "^2.20"
        Django = "3.2.0"
        mylib = { git = "https://example.invalid/mylib.git" }
        [tool.poetry.group.dev.dependencies]
        black = { version = "==23.1.0" }
        """,
    )
    write(
        tmp_path,
        "poetry.lock",
        """\
        [[package]]
        name = "requests"
        version = "2.20.0"

        [[package]]
        name = "certifi"
        version = "2018.4.16"

        [[package]]
        name = "django"
        version = "3.2.0"

        [[package]]
        name = "mylib"
        version = "0.1.0"
        [package.source]
        type = "git"
        url = "https://example.invalid/mylib.git"
        """,
    )
    deps, warnings = collect(tmp_path)
    got = by_name(deps)
    assert got[("jinja2", "2.10")].direct
    assert got[("sphinx", "7.0.0")].direct
    assert got[("black", "23.1.0")].direct
    assert got[("click", None)].direct
    # pyproject says "requests ^2.20" (unpinned), lock says 2.20.0: merged into one direct entry
    assert got[("requests", "2.20.0")].direct
    assert ("requests", None) not in got
    assert got[("django", "3.2.0")].direct
    assert not got[("certifi", "2018.4.16")].direct  # only in the lock -> indirect
    assert ("mylib", None) in got  # git dep: no registry version to match
    assert "python" not in {d.name for d in deps}
    assert warnings == []


def test_package_lock_v3_direct_indirect_nested_scoped_alias(tmp_path):
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "app",
                "dependencies": {"lodash": "^4", "@scope/ui": "1.0.0", "alias": "npm:minimist@1"},
            },
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@scope/ui": {"version": "1.0.0"},
            "node_modules/alias": {"name": "minimist", "version": "1.2.0"},
            "node_modules/debug": {"version": "4.1.0"},
            "node_modules/debug/node_modules/ms": {"version": "2.1.1"},
            "node_modules/local-thing": {"link": True, "resolved": "packages/local-thing"},
            "packages/local-thing": {"version": "0.0.1"},
        },
    }
    write(tmp_path, "package-lock.json", json.dumps(lock))
    deps, warnings = collect(tmp_path)
    got = by_name(deps)
    assert got[("lodash", "4.17.15")].direct
    assert got[("@scope/ui", "1.0.0")].direct
    assert got[("minimist", "1.2.0")].direct  # real name, not the alias
    assert not got[("debug", "4.1.0")].direct
    assert not got[("ms", "2.1.1")].direct
    assert len(deps) == 5  # link and workspace folder skipped
    assert all(d.ecosystem == "npm" for d in deps)
    assert warnings == []


def test_package_lock_v1_uses_package_json_for_directness(tmp_path):
    write(tmp_path, "package.json", json.dumps({"dependencies": {"express": "^4"}}))
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.16.0", "dependencies": {"qs": {"version": "6.5.1"}}},
            "debug": {"version": "2.6.9"},  # hoisted indirect
        },
    }
    write(tmp_path, "package-lock.json", json.dumps(lock))
    got = by_name(collect(tmp_path)[0])
    assert got[("express", "4.16.0")].direct
    assert not got[("debug", "2.6.9")].direct
    assert not got[("qs", "6.5.1")].direct


def test_same_npm_package_two_versions_kept_separately(tmp_path):
    lock = {
        "packages": {
            "": {"dependencies": {"ms": "^2"}},
            "node_modules/ms": {"version": "2.1.3"},
            "node_modules/debug/node_modules/ms": {"version": "2.0.0"},
        }
    }
    write(tmp_path, "package-lock.json", json.dumps(lock))
    got = by_name(collect(tmp_path)[0])
    assert got[("ms", "2.1.3")].direct
    assert not got[("ms", "2.0.0")].direct


def test_broken_files_and_missing_lock_warn_instead_of_crash(tmp_path):
    write(tmp_path, "package-lock.json", "{not json")
    write(tmp_path, "sub/pyproject.toml", "[project\n")
    write(tmp_path, "web/package.json", "{}")
    write(tmp_path, "node_modules/x/requirements.txt", "ignored==1.0\n")  # skipped folder
    deps, warnings = collect(tmp_path)
    assert deps == []
    assert len(warnings) == 3
    assert any("no lockfile" in w for w in warnings)


def test_cli_json_output(tmp_path, capsys):
    write(tmp_path, "requirements.txt", "requests==2.19.0\n")
    assert main(["deps", str(tmp_path), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dependencies"] == [
        {
            "name": "requests",
            "version": "2.19.0",
            "ecosystem": "PyPI",
            "direct": True,
            "source": "requirements.txt",
            "install_script": False,
        }
    ]


def test_uv_lock_marks_project_dependencies_direct_and_skips_the_project(tmp_path):
    # Shaped like a real `uv lock` output: the project is a virtual entry, a workspace member is editable.
    write(
        tmp_path,
        "uv.lock",
        """\
        version = 1

        [manifest]
        members = ["demo", "demo-lib"]

        [[package]]
        name = "requests"
        version = "2.19.1"
        source = { registry = "https://pypi.org/simple" }
        dependencies = [{ name = "urllib3" }]

        [[package]]
        name = "urllib3"
        version = "1.23"
        source = { registry = "https://pypi.org/simple" }

        [[package]]
        name = "PyYAML"
        version = "6.0.1"
        source = { registry = "https://pypi.org/simple" }

        [[package]]
        name = "jinja2"
        version = "2.10"
        source = { registry = "https://pypi.org/simple" }

        [[package]]
        name = "mylib"
        version = "0.1.0"
        source = { git = "https://example.invalid/mylib.git#abc123" }

        [[package]]
        name = "demo"
        version = "0.1.0"
        source = { virtual = "." }
        dependencies = [{ name = "requests" }, { name = "demo-lib" }]

        [package.optional-dependencies]
        yaml = [{ name = "pyyaml" }]

        [package.dev-dependencies]
        dev = [{ name = "jinja2" }]

        [[package]]
        name = "demo-lib"
        version = "0.2.0"
        source = { editable = "packages/lib" }
        dependencies = [{ name = "mylib" }]
        """,
    )
    deps, warnings = collect(tmp_path)
    got = {(d.name, d.version): d.direct for d in deps}
    assert got == {
        ("requests", "2.19.1"): True,
        ("pyyaml", "6.0.1"): True,  # optional extra
        ("jinja2", "2.10"): True,  # dev group
        ("mylib", None): True,  # a workspace member's dependency; git version is not a PyPI release
        ("urllib3", "1.23"): False,
    }
    assert not warnings


def test_workspace_folders_are_covered_by_the_root_lockfile_only_when_listed(tmp_path):
    write(tmp_path, "package.json", '{"workspaces": ["packages/a"]}')
    lock = {"lockfileVersion": 3, "packages": {"": {}, "packages/a": {"name": "a"}}}
    write(tmp_path, "package-lock.json", json.dumps(lock))
    write(tmp_path, "packages/a/package.json", "{}")  # listed in the lock: scanned through it
    write(tmp_path, "tools/b/package.json", "{}")  # not listed: its packages are not scanned
    _, warnings = collect(tmp_path)
    assert len(warnings) == 1 and warnings[0].startswith("tools/b/package.json: no lockfile")
