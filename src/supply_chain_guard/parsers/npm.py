"""Reader for package-lock.json (lockfileVersion 1, 2 and 3). Text parsing only: nothing is installed."""

import json
import os
from pathlib import Path

from ..models import Dependency

_DEP_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _names(manifest: dict) -> set[str]:
    return {name for key in _DEP_KEYS for name in manifest.get(key, {})}


def parse_package_lock(path: Path, root: Path, warnings: list[str]) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    source = os.path.relpath(path, root)
    deps = []

    if "packages" in data:  # v2 / v3: flat map of install paths
        packages = data["packages"]
        direct_names = _names(packages.get("", {}))
        for key, info in packages.items():
            # "" is the project itself; keys without node_modules/ are workspace folders; links are local.
            if "node_modules/" not in key or info.get("link"):
                continue
            folder = key.rsplit("node_modules/", 1)[1]
            name = info.get("name") or folder  # "name" is set when the folder is an alias
            direct = key == f"node_modules/{folder}" and folder in direct_names
            hook = bool(info.get("hasInstallScript"))
            deps.append(Dependency(name, info.get("version"), "npm", direct, source, hook))
        return deps

    # v1: nested tree. Top level also holds hoisted indirect packages, so directness needs package.json.
    manifest = path.with_name("package.json")
    direct_names = _names(json.loads(manifest.read_text(encoding="utf-8"))) if manifest.is_file() else set()
    if not manifest.is_file():
        warnings.append(f"{source}: lockfile v1 without package.json, cannot tell direct from indirect")

    def walk(tree: dict, top: bool) -> None:
        for name, info in tree.items():
            deps.append(Dependency(name, info.get("version"), "npm", top and name in direct_names, source))
            walk(info.get("dependencies", {}), False)

    walk(data.get("dependencies", {}), True)
    return deps
