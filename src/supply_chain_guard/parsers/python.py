"""Readers for requirements.txt, pyproject.toml, poetry.lock and uv.lock.
Text parsing only: nothing is installed."""

import os
import re
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from ..models import Dependency

_INCLUDE = re.compile(r"^(?:-r|--requirement)[\s=]*(\S+)")
_COMMENT = re.compile(r"(^|\s)#.*")


def _rel(path: Path, root: Path) -> str:
    return os.path.relpath(path, root)


def _pinned(spec: SpecifierSet) -> str | None:
    """Return the version only for an exact pin like ==1.2.3; ranges cannot be matched to advisories."""
    specs = list(spec)
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        return specs[0].version
    return None


def _from_requirement(text: str, source: str) -> Dependency | None:
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None
    version = None if req.url else _pinned(req.specifier)
    return Dependency(canonicalize_name(req.name), version, "PyPI", True, source)


def parse_requirements(path: Path, root: Path, warnings: list[str], _seen=None) -> list[Dependency]:
    seen = _seen if _seen is not None else set()
    path = path.resolve()
    if path in seen:
        return []
    seen.add(path)
    source = _rel(path, root)
    text = re.sub(r"\\\r?\n", " ", path.read_text(encoding="utf-8"))  # join "\" continuations
    deps = []
    for raw in text.splitlines():
        line = _COMMENT.sub("", raw).strip()
        if not line:
            continue
        if m := _INCLUDE.match(line):
            include = path.parent / m.group(1)
            if include.is_file():
                deps += parse_requirements(include, root, warnings, seen)
            else:
                warnings.append(f"{source}: included file not found: {m.group(1)}")
            continue
        if line.startswith("-"):  # -e, -c, --index-url ...: not a registry package
            continue
        dep = _from_requirement(line.split(" --")[0].strip(), source)  # drop --hash options
        if dep:
            deps.append(dep)
        else:
            warnings.append(f"{source}: could not parse line: {raw.strip()}")
    return deps


def _poetry_exact(spec) -> str | None:
    """Poetry writes an exact pin as "1.2.3" or "==1.2.3"; "^1.2" and friends are ranges."""
    if not isinstance(spec, str):
        return None
    try:
        return str(Version(spec.strip().removeprefix("==").strip()))
    except InvalidVersion:
        return None


def parse_pyproject(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    source = _rel(path, root)
    deps = []

    project = data.get("project", {})
    reqs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        reqs += group
    for group in data.get("dependency-groups", {}).values():  # PEP 735
        reqs += [r for r in group if isinstance(r, str)]
    for r in reqs:
        if dep := _from_requirement(r, source):
            deps.append(dep)
        else:
            warnings.append(f"{source}: could not parse dependency: {r}")

    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            if isinstance(spec, dict):  # {version = "...", extras = [...]} or a git/path dep
                spec = spec.get("version")
            deps.append(Dependency(canonicalize_name(name), _poetry_exact(spec), "PyPI", True, source))
    return deps


_NON_REGISTRY = {"directory", "file", "git", "url"}


def parse_poetry_lock(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    source = _rel(path, root)
    deps = []
    for pkg in data.get("package", []):
        # A git/path package's version is not a PyPI release, so matching it to advisories would be wrong.
        local = pkg.get("source", {}).get("type") in _NON_REGISTRY
        version = None if local else pkg["version"]
        deps.append(Dependency(canonicalize_name(pkg["name"]), version, "PyPI", False, source))
    return deps


def parse_uv_lock(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    """uv.lock lists every resolved package. The project itself (and workspace members) appear as
    editable/virtual entries; what they depend on is direct, everything else is indirect."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    source = _rel(path, root)
    members = {canonicalize_name(m) for m in data.get("manifest", {}).get("members", [])}

    def is_root(pkg) -> bool:
        src = pkg.get("source", {})
        local = src.get("editable") or src.get("virtual")
        return bool(local) and (local == "." or canonicalize_name(pkg["name"]) in members)

    roots = [p for p in data.get("package", []) if is_root(p)]
    direct = set()
    for pkg in roots:
        groups = [pkg.get("dependencies", [])]
        groups += pkg.get("optional-dependencies", {}).values()
        groups += pkg.get("dev-dependencies", {}).values()
        direct |= {canonicalize_name(d["name"]) for group in groups for d in group}

    deps = []
    for pkg in data.get("package", []):
        if is_root(pkg):
            continue  # the project being scanned, not a dependency
        name = canonicalize_name(pkg["name"])
        # Only registry versions are PyPI releases; git/path/url versions must not be matched to advisories.
        version = pkg.get("version") if "registry" in pkg.get("source", {}) else None
        deps.append(Dependency(name, version, "PyPI", name in direct, source))
    return deps
