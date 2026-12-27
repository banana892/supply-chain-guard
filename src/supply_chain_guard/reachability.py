"""Reachability: does the project's own code import the vulnerable package, and use the function the
advisory names? Python is read with `ast`, JavaScript/TypeScript with jsindex. No project code is executed.

Labels: reachable, not_found, unknown. "not_found" means no evidence was found, never "safe".
"""

import ast
import builtins
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from packaging.utils import canonicalize_name

from .discover import walk
from .jsindex import index_js
from .models import Dependency, Finding, Reachability

REACHABLE, NOT_FOUND, UNKNOWN = "reachable", "not_found", "unknown"

# Distributions whose import name differs from the PyPI name. Anything else falls back to the name itself.
IMPORT_NAMES = {
    "attrs": ["attr", "attrs"],
    "beautifulsoup4": ["bs4"],
    "djangorestframework": ["rest_framework"],
    "dnspython": ["dns"],
    "gitpython": ["git"],
    "google-cloud-storage": ["google.cloud.storage"],
    "msgpack-python": ["msgpack"],
    "mysqlclient": ["MySQLdb"],
    "opencv-python": ["cv2"],
    "opencv-python-headless": ["cv2"],
    "pillow": ["PIL"],
    "protobuf": ["google.protobuf"],
    "psycopg2-binary": ["psycopg2"],
    "pycryptodome": ["Crypto"],
    "pycryptodomex": ["Cryptodome"],
    "pygithub": ["github"],
    "pyjwt": ["jwt"],
    "pyopenssl": ["OpenSSL"],
    "pyserial": ["serial"],
    "python-dateutil": ["dateutil"],
    "python-jose": ["jose"],
    "python-ldap": ["ldap"],
    "python-multipart": ["multipart"],
    "pyyaml": ["yaml"],
    "pyzmq": ["zmq"],
    "scikit-learn": ["sklearn"],
    "setuptools": ["setuptools", "pkg_resources"],
}

_TEST_DIRS = {"test", "tests", "testing"}
_VENV_DIRS = (".venv", "venv", "env")
_URL = re.compile(r"\S+://\S+")
_DOTTED = re.compile(r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\(\)")
_QUALIFIED_CALL = re.compile(r"(?<![\w$.])(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_]\w*)\(\)")
_BACKTICK = re.compile(r"`([A-Za-z_]\w*)`")
_SNAKE = re.compile(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b")
_BUILTINS = set(dir(builtins))
_CAMEL = re.compile(r"\b([a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+)\b")  # zipObjectDeep: JS's naming style
_JS_GLOBALS = {
    "Function",
    "Object",
    "Array",
    "String",
    "Number",
    "Boolean",
    "Symbol",
    "Promise",
    "RegExp",
    "Error",
    "Date",
    "Math",
    "JSON",
    "eval",
    "require",
    "constructor",
    "prototype",
    "toString",
    "hasOwnProperty",
    "valueOf",
    "setTimeout",
    "fetch",
    "console",
    "log",
}
# The name code conventionally binds an npm package to, so "_.template" in an advisory names lodash.
JS_ALIASES = {"lodash": ["_"], "underscore": ["_"], "jquery": ["$", "jQuery"]}
_MALWARE = re.compile(r"(?i)\bmalware\b|\bmalicious (?:code|package)\b")


def guess_import_names(dist: str) -> list[str]:
    if dist in IMPORT_NAMES:
        return IMPORT_NAMES[dist]
    return sorted({dist.replace("-", "_"), dist.replace("-", ".")})  # zope-interface -> zope.interface


def _top_level(dist_info: Path) -> list[str]:
    """Import names a package installs, from its metadata files (read as text, never imported)."""
    try:
        top = dist_info / "top_level.txt"
        if top.is_file():
            return sorted({ln.strip() for ln in top.read_text().splitlines() if ln.strip()})
        names = set()
        for line in (dist_info / "RECORD").read_text().splitlines():
            first = line.split(",")[0].split("/")[0]
            if ".dist-info" in first or ".data" in first:
                continue
            first = first.split(".")[0]  # yaml.py, _yaml.cpython-311-x86_64-linux-gnu.so
            if first.isidentifier() and first != "__pycache__":
                names.add(first)
        return sorted(names)
    except OSError:
        return []


def installed_import_names(root: Path) -> dict[str, list[str]]:
    """Map distribution -> import names for packages in the project's own virtualenv, if it has one."""
    out: dict[str, list[str]] = {}
    for venv in _VENV_DIRS:
        infos = sorted((root / venv).glob("lib/python*/site-packages/*.dist-info"))
        infos += sorted((root / venv).glob("Lib/site-packages/*.dist-info"))  # Windows layout
        for info in infos:
            names = _top_level(info)
            if names:
                out.setdefault(canonicalize_name(info.name.split("-")[0]), names)
    return out


def _matches(module: str, names: list[str]) -> bool:
    return any(module == n or module.startswith(n + ".") for n in names)


def advisory_symbols(vuln: dict, names: list[str], js: bool = False) -> tuple[list[str], list[str]]:
    """Function/class names an advisory mentions, as (strong, weak). OSV has no structured field
    for this on PyPI, so they come from the text.

    strong: qualified by the package (requests.utils.foo) or written as foo(). Clear enough that
    "imported, but none of these used" is reported as not_found.
    weak: `backticked` names and snake_case words in prose ("the full_load method"). Noisy, so they
    only ever raise the risk (a use makes it reachable) and never lower it.
    """
    text = _URL.sub("", f"{vuln.get('summary') or ''}\n{vuln.get('details') or ''}")
    strong = set()
    for dotted in _DOTTED.findall(text):
        for n in names:
            if dotted.startswith(n + "."):
                parts = [p for p in dotted[len(n) + 1 :].split(".") if not p.startswith("__")]
                if parts:
                    strong.add(parts[-1])
    if js:  # Date.now() in an advisory's example code names JavaScript, not the package
        strong |= {m.group(2) for m in _QUALIFIED_CALL.finditer(text) if m.group(1) not in _JS_GLOBALS}
    else:
        strong |= set(_CALL.findall(text))
    weak = set(_BACKTICK.findall(text)) | set(_SNAKE.findall(text))
    if js:
        weak |= set(_CAMEL.findall(text))
    drop = (_JS_GLOBALS if js else _BUILTINS) | {n.split(".")[-1] for n in names}
    strong = {s for s in strong if s not in drop and not s.startswith("__")}
    weak = {w for w in weak if w not in drop and not w.startswith("__")} - strong
    return sorted(strong), sorted(weak)


@dataclass
class _File:
    path: str
    imports: dict[str, int]  # module -> first line
    refs: list[tuple[str, int]]  # called names, attribute names and from-imported names
    dynamic: bool  # imports a module whose name is computed at runtime


def _index_file(path: Path, rel: str) -> _File:
    tree = ast.parse(path.read_bytes(), filename=rel)
    imports: dict[str, int] = {}
    refs: list[tuple[str, int]] = []
    aliases: dict[str, str] = {}
    dynamic = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports.setdefault(a.name, node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imports.setdefault(node.module, node.lineno)
            for a in node.names:
                imports.setdefault(f"{node.module}.{a.name}", node.lineno)
                refs.append((a.name, node.lineno))
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.Attribute):
            refs.append((node.attr, node.lineno))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name | ast.Attribute):
            name = node.func.id if isinstance(node.func, ast.Name) else node.func.attr
            if name in ("import_module", "__import__"):
                arg = node.args[0] if node.args else None
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    imports.setdefault(arg.value, node.lineno)
                else:
                    dynamic = True
            elif isinstance(node.func, ast.Name):
                refs.append((name, node.lineno))
    refs = [(aliases.get(n, n), line) for n, line in refs]
    return _File(rel, imports, refs, dynamic)


_JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_JS_TEST = re.compile(r"\.(?:test|spec)\.[cm]?[jt]sx?$")
_JS_MAX_BYTES = 1_000_000  # bigger files are bundles or generated code; counted as unparsed


def _index_js_file(path: Path, rel: str) -> _File:
    if path.stat().st_size > _JS_MAX_BYTES:
        raise ValueError("too large")
    imports, refs, dynamic = index_js(path.read_text(encoding="utf-8", errors="replace"))
    return _File(rel, imports, refs, dynamic)


class CodeIndex:
    """Imports and name references of every Python and JavaScript/TypeScript file in the project
    (tests excluded: they don't ship). Python files are in `files`, JS/TS files in `js_files`."""

    def __init__(self, root: Path, exclude=()):
        self.files: list[_File] = []
        self.unparsed: list[str] = []
        self.js_files: list[_File] = []
        self.js_unparsed: list[str] = []
        root = root.resolve()
        self._installed = installed_import_names(root)
        for here, dirnames, filenames in walk(root, exclude):
            dirnames[:] = [
                d for d in dirnames if d not in _TEST_DIRS and d != "__tests__" and not d.startswith(".")
            ]
            for fn in filenames:
                path = here / fn
                rel = os.path.relpath(path, root)
                if fn.endswith(_JS_EXT):
                    if _JS_TEST.search(fn) or fn.endswith((".d.ts", ".min.js")):
                        continue
                    try:
                        self.js_files.append(_index_js_file(path, rel))
                    except (ValueError, OSError):
                        self.js_unparsed.append(rel)
                    continue
                if not fn.endswith(".py") or fn.startswith("test_") or fn.endswith("_test.py"):
                    continue
                if fn == "conftest.py":
                    continue
                try:
                    self.files.append(_index_file(path, rel))
                except (SyntaxError, ValueError, OSError, RecursionError):
                    self.unparsed.append(rel)

    @property
    def dynamic(self) -> bool:
        return any(f.dynamic for f in self.files)

    def import_names(self, dist: str) -> tuple[list[str], str]:
        """(import names, where they came from): installed metadata beats the table beats a guess."""
        if dist in self._installed:
            return self._installed[dist], "installed metadata"
        return guess_import_names(dist), "table" if dist in IMPORT_NAMES else "guess"

    def unclaimed_imports(self, deps: list[Dependency]) -> list[str]:
        """Third-party top-level modules the code imports that no declared package accounts for."""
        local = set()
        for f in self.files:
            parts = Path(f.path).with_suffix("").parts
            local.add(parts[0])
            if parts[0] in ("src", "lib") and len(parts) > 1:
                local.add(parts[1])
        claimed = [n for d in deps if d.ecosystem == "PyPI" for n in self.import_names(d.name)[0]]
        out = set()
        for f in self.files:
            for mod in f.imports:
                top = mod.split(".")[0]
                if top in sys.stdlib_module_names or top in local or top == "__future__":
                    continue
                if not _matches(mod, claimed):
                    out.add(top)
        return sorted(out)

    def importers(self, names: list[str], js: bool = False) -> list[tuple[_File, int]]:
        out = []
        for f in self.js_files if js else self.files:
            # JS imports are already package names; Python ones are dotted module paths
            lines = [
                line for mod, line in f.imports.items() if (mod in names if js else _matches(mod, names))
            ]
            if lines:
                out.append((f, min(lines)))
        return out


# What runs inside a library when your code uses it, so "the advisory's function is not called by your
# code" proves little. Each entry: (package, module your code imports, calls that trigger it, or None if
# importing the module is enough, what runs inside, advisory names it reaches, or None when the input
# decides what runs). Known, hand-checked behaviour only.
# shortcut: a small hand-made table, grow it from evaluation cases (a real call graph is the upgrade).
INTERNAL_CALLS = [
    (
        "pillow",
        "PIL.Image",
        {"open"},
        "Image.open runs the format decoder chosen by the file's contents",
        None,
    ),
    (
        "cryptography",
        "cryptography.fernet",
        {"Fernet", "MultiFernet"},
        "Fernet encrypts and decrypts through Cipher",
        {"Cipher", "update", "finalize", "encryptor", "decryptor"},
    ),
    (
        "requests",
        "requests",
        {"get", "post", "put", "patch", "delete", "head", "options", "request", "Session", "session"},
        "every request goes through Session and its proxy, auth and certificate handling",
        {
            "extract_zipped_paths",
            "merge_environment_settings",
            "should_bypass_proxies",
            "get_environ_proxies",
            "rebuild_auth",
            "rebuild_proxies",
            "resolve_redirects",
        },
    ),
    (
        "django",
        "django.http",
        None,
        "Django parses every request's headers, cookies and body before your view runs",
        {
            "parse_header_parameters",
            "parse_header",
            "parse_cookie",
            "MultiPartParser",
            "QueryDict",
            "get_host",
            "split_domain_port",
            "validate_host",
        },
    ),
    # npm entries carry an "npm:" prefix so a PyPI package of the same name never matches them.
    (
        "npm:minimist",
        "minimist",
        None,  # its only export is the parser, so importing it means parsing with it
        "minimist's parser stores every argument through setKey",
        {"setKey"},
    ),
]


def _internal_call(dist: str, importers, strong: list[str]):
    """(what runs inside, where your code triggers it, advisory names reached; [] = input decides) or None."""
    name = dist if dist.startswith("npm:") else str(canonicalize_name(dist))
    for pkg, module, calls, why, reaches in INTERNAL_CALLS:
        if pkg != name:
            continue
        files = [(f, line) for f, line in importers if module in f.imports]
        if calls is None:
            where = [f"{f.path}:{f.imports[module]}" for f, _ in files]
        else:
            where = [f"{f.path}:{line}" for f, _ in files for n, line in f.refs if n in calls]
        reached = [] if reaches is None else sorted(set(strong) & reaches)
        if where and (reaches is None or reached):
            return why, sorted(set(where)), reached
    return None


def assess(
    finding: Finding, index: CodeIndex, all_deps: list[Dependency] = (), required_by: dict | None = None
) -> Reachability:
    dep = finding.dependency
    if finding.vuln["id"].startswith("MAL-") or _MALWARE.search(finding.vuln.get("summary") or ""):
        # Reachability says nothing here: install scripts and import-time code run without any call from you.
        return Reachability(
            REACHABLE,
            "malicious package: its code can run when it is installed, whether or not you import it",
            "install",
        )
    js = dep.ecosystem == "npm"
    if dep.ecosystem not in ("PyPI", "npm"):
        return Reachability(UNKNOWN, f"reachability is not analyzed for {dep.ecosystem} packages")
    files, unparsed = (index.js_files, index.js_unparsed) if js else (index.files, index.unparsed)
    if not files:
        language = "JavaScript/TypeScript" if js else "Python"
        return Reachability(UNKNOWN, f"no {language} source files found to analyze")

    names, names_from = ([dep.name], "package name") if js else index.import_names(dep.name)
    importers = index.importers(names, js)
    if not importers:
        if not dep.direct:
            return Reachability(
                UNKNOWN, "not imported by your code, but used by other packages whose code is not analyzed"
            )
        if js:
            # shortcut: npm lockfiles' own dependency lists are not read, so another package using this one
            # cannot be ruled out; "not_found" only lowers the score. Read them for an "unknown" like PyPI.
            if any(f.dynamic for f in files):
                return Reachability(
                    UNKNOWN, "no import found, but your code uses require()/import() with a computed name"
                )
            if unparsed:
                return Reachability(
                    UNKNOWN, f"no import found, but {len(unparsed)} file(s) were too large to read"
                )
            return Reachability(
                NOT_FOUND,
                f"no import of {dep.name} found in your code (not proof that it is unused; other packages "
                "may use it)",
            )
        users = (required_by or {}).get(str(canonicalize_name(dep.name)))
        if users:
            return Reachability(
                UNKNOWN,
                f"not imported by your code, but {', '.join(sorted(users)[:3])} depends on it, "
                "and code inside packages is not analyzed",
            )
        if index.dynamic:
            return Reachability(UNKNOWN, "no import found, but your code uses dynamic imports")
        if index.unparsed:
            return Reachability(
                UNKNOWN, f"no import found, but {len(index.unparsed)} file(s) could not be parsed"
            )
        unclaimed = index.unclaimed_imports(all_deps) if names_from == "guess" else []
        if unclaimed:
            return Reachability(
                UNKNOWN,
                f"no import of {', '.join(names)} (guessed import name) found, but your code imports "
                f"{', '.join(unclaimed[:5])}, not matched to any declared package; one may be this package",
            )
        return Reachability(
            NOT_FOUND, f"no import of {', '.join(names)} found in your code (not proof that it is unused)"
        )

    imported_at = [f"{f.path}:{line}" for f, line in importers]
    strong, weak = advisory_symbols(finding.vuln, names + JS_ALIASES.get(dep.name, []) if js else names, js)
    hits = [(n, f"{f.path}:{line}") for f, _ in importers for n, line in f.refs if n in strong or n in weak]
    if hits:
        used, where = sorted({n for n, _ in hits}), sorted({w for _, w in hits})
        return Reachability(REACHABLE, f"uses {', '.join(used)}, named in the advisory", "function", where)
    if strong and (inside := _internal_call(f"npm:{dep.name}" if js else dep.name, importers, strong)):
        why, where, reached = inside
        if reached:
            return Reachability(
                REACHABLE,
                f"reaches {', '.join(reached)} (named in the advisory) through the library: {why}",
                "function",
                where,
            )
        return Reachability(
            UNKNOWN,
            f"no direct use of {', '.join(strong)} (named in the advisory), but your code calls a function "
            f"that dispatches internally: {why}",
            None,
            where,
        )
    if strong:
        return Reachability(
            NOT_FOUND,
            f"imported, but no direct use of {', '.join(strong)} (named in the advisory) was found; "
            "the library may still call it internally",
            None,
            imported_at,
        )
    return Reachability(REACHABLE, "imported; the advisory names no specific function", "import", imported_at)
