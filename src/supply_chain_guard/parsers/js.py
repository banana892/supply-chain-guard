"""Readers for pnpm-lock.yaml (v5-v9) and yarn.lock (classic v1 and Berry v2+). Text parsing only.

Both formats are read line by line instead of with a YAML library: the tool keeps `packaging` as its only
runtime dependency, and these lockfiles use a small, regular subset (block mappings, one key per line).
shortcut: no YAML anchors, multi-line scalars or flow-style package keys; pnpm/yarn never write them.
"""

import json
import os
import re
from pathlib import Path

from ..models import Dependency

_VERSION = re.compile(r"^\d+\.\d+\.\d+")  # registry releases; git/file/tarball "versions" are not
_LINE = re.compile(
    r"^( *)(?:'([^']*)'|\"([^\"]*)\"|([^\s'\"].*?)):(?: +(.*)|$)"
)  # key ends at ": " or a final ":"
_NOT_REGISTRY = ("link:", "file:", "workspace:", "portal:", "git", "http:", "https:", "github:")


def _lines(text: str):
    """Yield (path of keys, value) for each `key: value` line of a block-mapping YAML file."""
    stack: list[tuple[int, str]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith(("#", "- ")):
            continue
        m = _LINE.match(line)
        if not m:
            continue
        indent, key = len(m.group(1)), next(g for g in m.group(2, 3, 4) if g is not None)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        value = (m.group(5) or "").strip().strip("'\"")
        yield tuple(k for _, k in stack), value


def _version(v: str) -> str | None:
    v = v.split("(")[0]  # pnpm peer suffix: 1.0.0(react@18.2.0)
    return v if _VERSION.match(v) else None


def _pnpm_key(key: str) -> tuple[str, str | None]:
    """/lodash/4.17.20 (v5), /lodash@4.17.20 (v6), lodash@4.17.20(peer@1) (v9), scoped names too."""
    k = key.lstrip("/").split("(")[0]
    if ":" in k:  # name@https://... or name@file:...: not a registry release
        return k[: k.index("@", 1)], None
    if "/" in k and k.rsplit("/", 1)[1][:1].isdigit():  # v5: name/version, peer suffix after "_"
        name, rest = k.rsplit("/", 1)
        return name, _version(rest.split("_")[0])
    at = k.rfind("@")
    return k[:at], _version(k[at + 1 :])


def parse_pnpm_lock(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    source = os.path.relpath(path, root)
    sections = {"dependencies", "devDependencies", "optionalDependencies"}
    direct: set[tuple[str, str | None]] = set()
    packages: dict[str, bool] = {}  # package key -> has an install script
    for keys, value in _lines(path.read_text(encoding="utf-8")):
        # Projects: importers/<dir>/<section>/<name>[/version] (v5-v9) or <section>/<name>[/version] (single).
        body = keys[2:] if keys[0] == "importers" else keys
        if len(body) >= 2 and body[0] in sections:
            if len(body) == 2 and value:  # v5: `name: 1.2.3`
                direct.add((body[1], _version(value)))
            elif len(body) == 3 and body[2] == "version":  # v6+: name: {specifier, version}
                direct.add((body[1], _version(value)))
        elif keys[0] == "packages" and len(keys) >= 2:
            packages.setdefault(keys[1], False)
            if len(keys) == 3 and keys[2] == "requiresBuild" and value == "true":  # v5-v8 only
                packages[keys[1]] = True
    deps = []
    for key, hook in packages.items():
        name, version = _pnpm_key(key)
        deps.append(Dependency(name, version, "npm", (name, version) in direct, source, hook))
    return deps


def _yarn_specs(key: str) -> list[str]:
    return [s.strip().strip('"') for s in key.split(",")]


def parse_yarn_lock(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    source = os.path.relpath(path, root)
    text = path.read_text(encoding="utf-8")
    manifest = path.with_name("package.json")
    wanted: set[str] = set()  # "name@range" as package.json asks for it
    if manifest.is_file():
        pkg = json.loads(manifest.read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            wanted |= {f"{n}@{r}" for n, r in pkg.get(section, {}).items()}
    else:
        warnings.append(f"{source}: no package.json beside it, cannot tell direct from indirect")

    entries: list[tuple[list[str], dict[str, str]]] = []
    if "__metadata:" in text:  # Berry: YAML
        for keys, value in _lines(text):
            if keys[0] == "__metadata":
                continue
            if len(keys) == 1:
                entries.append((_yarn_specs(keys[0]), {}))
            elif len(keys) == 2 and entries:
                entries[-1][1][keys[1]] = value
    else:  # classic v1: `specs:` then indented `version "1.2.3"` / `resolved "..."` lines
        for line in text.splitlines():
            if line and not line.startswith(("#", " ")) and line.endswith(":"):
                entries.append((_yarn_specs(line[:-1]), {}))
            elif line.startswith("  ") and not line.startswith("   ") and entries:
                field, _, value = line.strip().partition(" ")
                entries[-1][1][field] = value.strip('"')

    deps = []
    for specs, fields in entries:
        first = specs[0]
        if "@workspace:" in first or "@workspace:" in fields.get("resolution", ""):
            continue  # the project or one of its workspace packages, not a dependency
        name, spec = first[: first.index("@", 1)], first[first.index("@", 1) + 1 :]
        resolution = fields.get("resolution", "")
        local = spec.startswith(_NOT_REGISTRY) or resolution[resolution.find("@", 1) + 1 :].startswith(
            _NOT_REGISTRY
        )
        # classic: registry tarballs look like .../name/-/name-1.2.3.tgz; anything else is git/URL
        resolved = fields.get("resolved", "")
        local = local or bool(resolved and "/-/" not in resolved)
        version = None if local else _version(fields.get("version", ""))
        is_direct = any(s in wanted or s.replace("@npm:", "@", 1) in wanted for s in specs)
        deps.append(Dependency(name, version, "npm", is_direct, source))
    return deps
