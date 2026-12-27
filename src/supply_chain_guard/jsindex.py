"""Imports and name references of a JavaScript/TypeScript file, for reachability. Text only: no code runs.

There is no JS parser in the standard library, so comments and strings are first removed by a tokenizer
(string contents are kept aside for module names), then imports and references are matched as patterns.
shortcut: regex literals and `${...}` code inside template strings are not understood; a regex literal
holding a quote can hide the code after it on that line. A real parser (e.g. via Node) is the upgrade.
"""

import re

_TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`",
    re.S,
)
_ID = r"[A-Za-z_$][\w$]*"
Q = r"\x00(\d+)\x00"  # a string literal, replaced by its index in `strings`
_IMPORT_FROM = re.compile(rf"\b(?:import|export)\s+(?:type\s+)?([^;]*?)\s*\bfrom\s*{Q}")
_IMPORT_BARE = re.compile(rf"\bimport\s*{Q}")
_REQUIRE = re.compile(
    rf"(?:\b(?:const|let|var)\s+(\{{[^}}]*\}}|{_ID})\s*=\s*)?\b(?:require|import)\s*\(\s*{Q}\s*\)"
)
_DYNAMIC = re.compile(rf"\b(?:require|import)\s*\(\s*(?!{Q}\s*\))(?!\))")
_MEMBER = re.compile(rf"\.\s*({_ID})")
_CALL = re.compile(rf"\b({_ID})\s*\(")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "require", "import", "typeof"}


def package_of(spec: str) -> str | None:
    """'lodash/merge' -> 'lodash', '@scope/pkg/x' -> '@scope/pkg'; relative paths and URLs -> None."""
    spec = spec.removeprefix("node:")
    if not spec or spec.startswith((".", "/")) or ":" in spec:
        return None
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


def _bindings(clause: str) -> list[tuple[str, str]]:
    """(imported name, local alias) from `{a, b as c}` (import) or `{a, b: c}` (destructured require)."""
    inner = clause[clause.find("{") + 1 : clause.rfind("}")] if "{" in clause else ""
    out = []
    for part in inner.split(","):
        bits = re.split(r"\s+as\s+|\s*:\s*", part.strip().removeprefix("type "))
        if bits[0] and re.fullmatch(_ID, bits[0]):
            out.append((bits[0], bits[-1] if len(bits) > 1 else bits[0]))
    return out


def index_js(text: str):
    """(imports {package: first line}, refs [(name, line)], dynamic) for one file."""
    strings: list[str] = []

    def strip(m: re.Match) -> str:
        tok = m.group(0)
        if tok.startswith("/"):
            return "\n" * tok.count("\n")  # comment
        strings.append(tok[1:-1])
        return f"\x00{len(strings) - 1}\x00" + "\n" * tok.count("\n")

    code = _TOKEN.sub(strip, text)

    def line(pos: int) -> int:
        return code.count("\n", 0, pos) + 1

    imports: dict[str, int] = {}
    refs: list[tuple[str, int]] = []
    aliases: dict[str, str] = {}

    def add(spec: str, pos: int, clause: str = "") -> None:
        pkg = package_of(spec)
        if not pkg:
            return
        imports.setdefault(pkg, line(pos))
        sub = spec.removeprefix("node:")[len(pkg) + 1 :]
        last = sub.split("/")[-1].removesuffix(".js")
        if last and last != "index":  # require("lodash/merge") uses merge
            refs.append((last, line(pos)))
        for name, alias in _bindings(clause):
            refs.append((name, line(pos)))
            aliases[alias] = name

    for m in _IMPORT_FROM.finditer(code):
        add(strings[int(m.group(2))], m.start(), m.group(1))
    for m in _IMPORT_BARE.finditer(code):
        add(strings[int(m.group(1))], m.start())
    for m in _REQUIRE.finditer(code):
        add(strings[int(m.group(2))], m.start(), m.group(1) or "")
    dynamic = bool(_DYNAMIC.search(code))

    for rx in (_MEMBER, _CALL):
        for m in rx.finditer(code):
            if m.group(1) not in _KEYWORDS:
                refs.append((m.group(1), line(m.start())))
    refs = [(aliases.get(n, n), ln) for n, ln in refs]
    return imports, refs, dynamic
