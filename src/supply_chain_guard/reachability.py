"""Python reachability: does the project's own code import the vulnerable package, and use the
function the advisory names? Static analysis with `ast` only: no project code is executed.

Labels: reachable, not_found, unknown. "not_found" means no evidence was found, never "safe".
"""

import ast
import builtins
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .discover import SKIP_DIRS
from .models import Finding, Reachability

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
_URL = re.compile(r"\S+://\S+")
_DOTTED = re.compile(r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\(\)")
_BUILTINS = set(dir(builtins))


def import_names(dist: str) -> list[str]:
    if dist in IMPORT_NAMES:
        return IMPORT_NAMES[dist]
    return sorted({dist.replace("-", "_"), dist.replace("-", ".")})  # zope-interface -> zope.interface


def _matches(module: str, names: list[str]) -> bool:
    return any(module == n or module.startswith(n + ".") for n in names)


def advisory_symbols(vuln: dict, names: list[str]) -> list[str]:
    """Function/class names an advisory mentions. OSV has no structured field for this on PyPI,
    so they come from the text: names qualified by the package (requests.utils.foo) or written as foo().
    """
    text = _URL.sub("", f"{vuln.get('summary') or ''}\n{vuln.get('details') or ''}")
    found = set()
    for dotted in _DOTTED.findall(text):
        for n in names:
            if dotted.startswith(n + "."):
                parts = [p for p in dotted[len(n) + 1 :].split(".") if not p.startswith("__")]
                if parts:
                    found.add(parts[-1])
    found |= {c for c in _CALL.findall(text) if c not in _BUILTINS and not c.startswith("__")}
    return sorted(found - {n.split(".")[-1] for n in names})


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


class CodeIndex:
    """Imports and name references of every .py file in the project (tests excluded: they don't ship)."""

    def __init__(self, root: Path):
        self.files: list[_File] = []
        self.unparsed: list[str] = []
        root = root.resolve()
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames if d not in SKIP_DIRS and d not in _TEST_DIRS and not d.startswith(".")
            ]
            for fn in filenames:
                if not fn.endswith(".py") or fn.startswith("test_") or fn.endswith("_test.py"):
                    continue
                if fn == "conftest.py":
                    continue
                path = Path(dirpath) / fn
                rel = os.path.relpath(path, root)
                try:
                    self.files.append(_index_file(path, rel))
                except (SyntaxError, ValueError, OSError, RecursionError):
                    self.unparsed.append(rel)

    @property
    def dynamic(self) -> bool:
        return any(f.dynamic for f in self.files)

    def importers(self, names: list[str]) -> list[tuple[_File, int]]:
        out = []
        for f in self.files:
            lines = [line for mod, line in f.imports.items() if _matches(mod, names)]
            if lines:
                out.append((f, min(lines)))
        return out


def assess(finding: Finding, index: CodeIndex) -> Reachability:
    dep = finding.dependency
    if dep.ecosystem != "PyPI":
        return Reachability(UNKNOWN, "reachability is only analyzed for Python packages")
    if not index.files:
        return Reachability(UNKNOWN, "no Python source files found to analyze")

    names = import_names(dep.name)
    importers = index.importers(names)
    if not importers:
        if not dep.direct:
            return Reachability(
                UNKNOWN, "not imported by your code, but used by other packages whose code is not analyzed"
            )
        if index.dynamic:
            return Reachability(UNKNOWN, "no import found, but your code uses dynamic imports")
        if index.unparsed:
            return Reachability(
                UNKNOWN, f"no import found, but {len(index.unparsed)} file(s) could not be parsed"
            )
        return Reachability(
            NOT_FOUND, f"no import of {', '.join(names)} found in your code (not proof that it is unused)"
        )

    imported_at = [f"{f.path}:{line}" for f, line in importers]
    symbols = advisory_symbols(finding.vuln, names)
    if not symbols:
        return Reachability(
            REACHABLE, "imported; the advisory names no specific function", "import", imported_at
        )

    uses = [f"{f.path}:{line}" for f, _ in importers for n, line in f.refs if n in symbols]
    if uses:
        return Reachability(
            REACHABLE, f"uses {', '.join(symbols)} named in the advisory", "function", sorted(set(uses))
        )
    return Reachability(
        NOT_FOUND,
        f"imported, but no direct use of {', '.join(symbols)} (named in the advisory) was found; "
        "the library may still call it internally",
        None,
        imported_at,
    )
