import textwrap

from supply_chain_guard.jsindex import index_js, package_of
from supply_chain_guard.models import Dependency, Finding
from supply_chain_guard.reachability import NOT_FOUND, REACHABLE, UNKNOWN, CodeIndex, advisory_symbols, assess

LODASH = Dependency("lodash", "4.17.20", "npm", True, "package-lock.json")
TEMPLATE_VULN = {
    "id": "GHSA-fake-3",
    "summary": "Code injection via `_.template`",
    "details": "Fixed in 4.17.21.",
}


def check(tmp_path, files, dep=LODASH, vuln=TEMPLATE_VULN):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
    return assess(Finding(dep, vuln), CodeIndex(tmp_path))


def test_package_names_from_module_specifiers():
    assert package_of("lodash/merge") == "lodash"
    assert package_of("@scope/pkg/deep/x.js") == "@scope/pkg"
    assert package_of("node:fs") == "fs"
    assert [package_of(s) for s in ("./local", "/abs", "https://cdn.example/x.js", "")] == [None] * 4


def test_index_finds_every_import_form_and_ignores_comments_and_strings():
    src = """\
    // require("in-a-comment")
    import express, { Router as R } from "express";
    import * as qs from 'qs';
    import "side-effect";
    import type { Foo } from "@types/foo";
    export { merge } from "lodash/fp";
    const { template: tpl } = require("lodash");
    const s = "require('in-a-string')";
    /* import x from "in-a-block-comment" */
    const m = await import("minimist");
    R().get("/", (q) => tpl(q.body));
    """
    imports, refs, dynamic = index_js(textwrap.dedent(src))
    assert imports == {"express": 2, "qs": 3, "side-effect": 4, "@types/foo": 5, "lodash": 6, "minimist": 10}
    names = {n for n, _ in refs}
    assert {"Router", "template", "fp", "merge", "get", "body"} <= names
    assert ("template", 11) in refs  # tpl(...) resolves to the imported name, with its line
    assert not dynamic
    assert index_js("const p = require(name);\nimport(`./${x}`);\n")[2]


def test_named_function_used_through_a_subpath_import_is_reachable(tmp_path):
    r = check(
        tmp_path, {"src/render.mjs": 'import template from "lodash/template";\nexport default template;\n'}
    )
    assert (r.status, r.level, r.evidence) == (REACHABLE, "function", ["src/render.mjs:1"])


def test_typescript_import_without_the_named_function_is_not_found(tmp_path):
    r = check(
        tmp_path,
        {"src/a.ts": 'import { pick } from "lodash";\nexport const f = (o: object) => pick(o, ["a"]);\n'},
    )
    assert r.status == NOT_FOUND and "template" in r.reason


def test_unused_direct_dependency_tests_and_dynamic_requires(tmp_path):
    files = {
        "src/a.js": "console.log(1);\n",
        "src/a.test.js": 'require("lodash");\n',
        "__tests__/b.js": 'require("lodash");\n',
    }
    assert check(tmp_path / "one", files).status == NOT_FOUND  # test files don't ship
    files["src/plugins.js"] = "module.exports = (n) => require(n);\n"
    assert check(tmp_path / "two", files).status == UNKNOWN
    indirect = Dependency("lodash", "4.17.20", "npm", False, "package-lock.json")
    assert check(tmp_path / "three", {"src/a.js": "1;\n"}, dep=indirect).status == UNKNOWN
    assert check(tmp_path / "four", {"app.py": "import os\n"}).reason.startswith("no JavaScript/TypeScript")


def test_js_advisory_names_skip_language_builtins():
    vuln = {"id": "x", "details": "`trim` is slow: var t = Date.now(); lo.trim(s); JSON.parse() is fine"}
    strong, weak = advisory_symbols(vuln, ["lodash", "_"], js=True)
    assert "now" not in strong and "parse" not in strong and "trim" in weak


def test_malware_is_reachable_at_install_whatever_the_code_does(tmp_path):
    bad = Dependency("lodahs", "1.0.0", "npm", True, "package-lock.json")
    for vuln in (
        {"id": "MAL-2025-1", "summary": "Malicious code in lodahs"},
        {"id": "GHSA-x", "summary": "lodahs is malware"},
    ):
        r = check(tmp_path, {"src/a.js": "1;\n"}, dep=bad, vuln=vuln)
        assert (r.status, r.level) == (REACHABLE, "install")


def test_minimist_reaches_set_key_through_its_parser(tmp_path):
    dep = Dependency("minimist", "1.2.5", "npm", True, "package-lock.json")
    vuln = {
        "id": "GHSA-fake-4",
        "summary": "Prototype Pollution in minimist",
        "details": "The `setKey()` function ...",
    }
    r = check(
        tmp_path, {"src/cli.ts": 'import parse from "minimist";\nconst a = parse(process.argv);\n'}, dep, vuln
    )
    assert (r.status, r.level, r.evidence) == (REACHABLE, "function", ["src/cli.ts:1"])
    assert "setKey" in r.reason
    py = Dependency("minimist", "1.0", "PyPI", True, "requirements.txt")  # same name on PyPI: no match
    assert check(tmp_path / "py", {"app.py": "import minimist\n"}, py, vuln).status == NOT_FOUND
