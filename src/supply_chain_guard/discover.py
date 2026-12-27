"""Find dependency manifests in a project and merge what they list into one list."""

import os
import re
from dataclasses import replace
from fnmatch import fnmatch
from pathlib import Path

from .models import Dependency
from .parsers.js import parse_pnpm_lock, parse_yarn_lock
from .parsers.npm import parse_package_lock
from .parsers.python import parse_poetry_lock, parse_pyproject, parse_requirements, parse_uv_lock

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}
SKIP_DIRS |= {".pytest_cache", ".mypy_cache", ".ruff_cache", ".scg-cache"}  # tool caches, not project files


JS_LOCKS = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}


def _parser_for(path: Path):
    name = path.name
    if name == "pyproject.toml":
        return parse_pyproject
    if name == "poetry.lock":
        return parse_poetry_lock
    if name == "uv.lock":
        return parse_uv_lock
    if name == "package-lock.json":
        return parse_package_lock
    if name == "pnpm-lock.yaml":
        return parse_pnpm_lock
    if name == "yarn.lock":
        return parse_yarn_lock
    if name.endswith(".txt") and (name.startswith("requirements") or path.parent.name == "requirements"):
        return parse_requirements
    return None


def _merge(deps: list[Dependency]) -> list[Dependency]:
    by_key: dict[tuple, Dependency] = {}
    for d in deps:
        key = (d.ecosystem, d.name, d.version)
        old = by_key.get(key)
        by_key[key] = (
            replace(old, direct=old.direct or d.direct, install_script=old.install_script or d.install_script)
            if old
            else d
        )

    # "requests>=2" in pyproject plus "requests 2.31.0" in poetry.lock is one package:
    # keep the pinned entry and carry the direct flag over to it.
    pinned = {(e, n) for (e, n, v) in by_key if v}
    unpinned_direct = {(e, n) for (e, n, v), d in by_key.items() if v is None and d.direct}
    merged = [
        replace(d, direct=d.direct or (e, n) in unpinned_direct)
        for (e, n, v), d in by_key.items()
        if v or (e, n) not in pinned
    ]
    return sorted(merged, key=lambda d: (d.ecosystem, d.name, d.version or ""))


def _lists_workspace(lock_dir: Path, text: str, folder: Path) -> bool:
    """True if a lockfile in lock_dir covers folder: the same folder, or one it lists as a workspace
    (npm "packages" key, pnpm importer, yarn Berry workspace). Unlisted means not scanned: warn."""
    if folder == lock_dir:
        return True
    if not folder.is_relative_to(lock_dir):
        return False
    r = re.escape(folder.relative_to(lock_dir).as_posix())
    return bool(re.search(rf'"{r}":|^  [\'"]?{r}[\'"]?:|@workspace:{r}\b', text, re.MULTILINE))


def excluded(rel: str, patterns) -> bool:
    """True if a project-relative path is, or is inside, an excluded path (globs allowed)."""
    rel = rel.replace(os.sep, "/")
    return any(
        rel == p or rel.startswith(p + "/") or fnmatch(rel, p) for p in (q.strip("/") for q in patterns)
    )


def walk(root: Path, exclude=()):
    """The one project walker: yields (folder, subfolders, file names) without vendored/tool folders
    or excluded paths. Callers may prune `subfolders` further, as with os.walk."""
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)

        def keep(name: str, rel=rel) -> bool:
            return not excluded(name if rel == "." else f"{rel}/{name}", exclude)

        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and keep(d))
        yield Path(dirpath), dirnames, sorted(f for f in filenames if keep(f))


def collect(root: Path, exclude=()) -> tuple[list[Dependency], list[str]]:
    """Return (dependencies, warnings). A warning means the dependency list may be incomplete."""
    root = root.resolve()
    deps: list[Dependency] = []
    warnings: list[str] = []
    locks: list[tuple[Path, str]] = []  # (folder, lockfile text): a workspace's lockfile sits in a parent
    for here, _, filenames in walk(root, exclude):
        for name in sorted(JS_LOCKS & set(filenames)):
            try:
                locks.append((here, (here / name).read_text(encoding="utf-8", errors="replace")))
            except OSError:
                pass  # reported when the parser reads it
        if "package.json" in filenames and not any(_lists_workspace(d, t, here) for d, t in locks):
            rel = os.path.relpath(here / "package.json", root)
            warnings.append(
                f"{rel}: no lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock), packages not scanned"
            )
        for filename in filenames:
            path = here / filename
            parser = _parser_for(path)
            if not parser:
                continue
            try:
                deps += parser(path, root, warnings)
            except (OSError, ValueError, KeyError, TypeError) as e:  # bad JSON/TOML is a ValueError
                warnings.append(f"{os.path.relpath(path, root)}: could not read ({e})")
    return _merge(deps), warnings
