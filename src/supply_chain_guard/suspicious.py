"""Signals that a package may be malicious: typosquatted name, brand-new package, install-time code,
or a name nobody owns on the public registry. Registry metadata is read; packages are never installed.
"""

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from functools import cache
from importlib.resources import files
from urllib.parse import quote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .models import Dependency, Suspicion
from .net import FetchError, JsonClient

TARGETS = 1000  # squatters aim at the most-downloaded names
MIN_NAME_LEN = 5  # short names are one edit from too many real packages
NEW_PACKAGE_DAYS = 30
ESTABLISHED_DAYS = 365  # a digit-suffix name public this long is probably a versioned project
MISSING_TTL = 3600  # a free name can be claimed at any time; everything else we read never changes
INSTALL_HOOKS = ("preinstall", "install", "postinstall")


@cache
def popular(ecosystem: str) -> list[str]:
    """Bundled names, most popular first (see scripts/update_popular.py)."""
    text = files("supply_chain_guard.data").joinpath(f"popular-{ecosystem.lower()}.txt").read_text()
    names = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    return [canonicalize_name(n) for n in names] if ecosystem == "PyPI" else names


@cache
def _popular_set(ecosystem: str) -> frozenset[str]:
    return frozenset(popular(ecosystem))


def is_popular(dep: Dependency) -> bool:
    return dep.name in _popular_set(dep.ecosystem)


def one_edit_apart(a: str, b: str) -> bool:
    """True if one insertion, deletion, substitution or swap of neighbours turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        i, j = diff[0], diff[-1]
        return len(diff) == 2 and j == i + 1 and a[i] == b[j] and a[j] == b[i]
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1 :]


# Filler words squatters bolt onto a popular name. Meaningful suffixes (pytest-django) are left out
# on purpose: plugins are named that way.
AFFIXES = {
    "PyPI": (("py", "py-", "python-", "python3-", "py3-"), ("py", "-py", "-python", "-python3", "-py3")),
    "npm": (("node-", "js-"), ("-js", "js", ".js", "-node", "-npm")),
}
MIN_AFFIX_TARGET_LEN = 4  # "py" + "jwt" style names are too common to judge


@cache
def _targets(ecosystem: str) -> frozenset[str]:
    return frozenset(popular(ecosystem)[:TARGETS])


def affix_target(dep: Dependency) -> tuple[str, str] | None:
    """(popular name, affix) if the name is a popular package plus a filler prefix or suffix."""
    if is_popular(dep):
        return None
    prefixes, suffixes = AFFIXES.get(dep.ecosystem, ((), ()))
    name = dep.name
    candidates = [(name[len(p) :], p) for p in prefixes if name.startswith(p)]
    candidates += [(name[: -len(x)], x) for x in suffixes if name.endswith(x)]
    return next(
        ((t, a) for t, a in candidates if len(t) >= MIN_AFFIX_TARGET_LEN and t in _targets(dep.ecosystem)),
        None,
    )


def typosquat_target(dep: Dependency) -> str | None:
    if len(dep.name) < MIN_NAME_LEN or is_popular(dep):
        return None
    return next((t for t in popular(dep.ecosystem)[:TARGETS] if one_edit_apart(dep.name, t)), None)


def digit_variant(name: str, target: str) -> bool:
    return name.rstrip("0123456789") == target.rstrip("0123456789")


def check_names(deps: list[Dependency]) -> list[Suspicion]:
    """Checks that need no network: typosquatting and npm install scripts from the lockfile."""
    out = []
    for d in deps:
        if target := typosquat_target(d):
            # foo2 next to foo is a common legitimate naming pattern (gitdb2, elasticsearch8)
            severity = "medium" if digit_variant(d.name, target) else "high"
            reason = f"name is one typo away from the popular package '{target}'"
            out.append(Suspicion(d, "typosquat", severity, reason))
        elif hit := affix_target(d):
            target, affix = hit
            reason = f"name is the popular package '{target}' with '{affix}' added"
            out.append(Suspicion(d, "typosquat", "medium", reason))
        if d.install_script:
            out.append(_install_hook(d, "lockfile marks it as running an install script"))
    return out


def _install_hook(d: Dependency, how: str) -> Suspicion:
    # Popular packages with install steps (esbuild, sharp...) are common and visible; note them quietly.
    return Suspicion(
        d, "install_script", "low" if is_popular(d) else "medium", f"runs code at install time: {how}"
    )


EXTRA = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]""")


class RegistryClient(JsonClient):
    """Package age and install hooks from PyPI / npm metadata."""

    def _fetch(self, d: Dependency) -> dict:
        key = f"registry:{d.ecosystem}:{d.name}:{d.version}"
        cached = self.cache.get(key)
        if cached is not None and not (cached.get("missing") and self.cache.get(key, MISSING_TTL) is None):
            return cached
        try:
            if d.ecosystem == "PyPI":
                info = _pypi_info(self._call("GET", f"https://pypi.org/pypi/{d.name}/json"), d.version)
            else:
                info = _npm_info(
                    self._call("GET", f"https://registry.npmjs.org/{quote(d.name, safe='@')}"), d.version
                )
        except FetchError as e:
            if e.status != 404:
                raise
            info = {"missing": True}
        self.cache.set(key, info)
        return info

    def _wheel_requires(self, d: Dependency) -> list[str] | None:
        """Requires-Dist lines from a wheel's own METADATA file, which PyPI serves on its own (PEP 658),
        so nothing is downloaded or installed. Used when the JSON API has no list (old releases)."""
        index = self._call(
            "GET", f"https://pypi.org/simple/{d.name}/?format=application/vnd.pypi.simple.v1+json"
        )
        for f in index.get("files", []):
            meta = f.get("core-metadata") or f.get("dist-info-metadata")
            if not f["filename"].endswith(".whl") or not isinstance(meta, dict):
                continue
            try:
                if parse_wheel_filename(f["filename"])[1] != Version(d.version):
                    continue
            except (InvalidWheelFilename, InvalidVersion):
                continue
            text = self._call("GET", f["url"] + ".metadata")["text"]
            if hashlib.sha256(text.encode()).hexdigest() != meta.get("sha256"):
                return None  # not the file the index describes: trust nothing in it
            headers = text.split("\n\n", 1)[0]
            return [
                ln.split(":", 1)[1].strip()
                for ln in headers.splitlines()
                if ln.lower().startswith("requires-dist:")
            ]
        return None

    def _requires(self, d: Dependency) -> dict[str, list[str]] | None:
        """{dependency: [extras that pull it in; "" = always]} for a released PyPI version, or None when
        no dependency list can be found, which is not the same as "no dependencies".
        Cached for good: a published version's metadata does not change."""
        key = f"requires:v2:PyPI:{d.name}:{d.version}"
        cached = self.cache.get(key)
        if cached is not None:
            return cached["requires"]
        lines = self._call("GET", f"https://pypi.org/pypi/{d.name}/{d.version}/json")["info"].get(
            "requires_dist"
        )
        if lines is None:
            try:
                lines = self._wheel_requires(d)
            except FetchError as e:
                if e.status != 404:  # a 404 is a lasting answer (no wheel listing); other errors are retried
                    raise
        out: dict[str, list[str]] | None = None
        if lines is not None:
            found: dict[str, set[str]] = {}
            for line in lines:
                try:
                    req = Requirement(line)
                except InvalidRequirement:
                    continue
                extra = EXTRA.search(str(req.marker)) if req.marker else None
                found.setdefault(str(canonicalize_name(req.name)), set()).add(extra.group(1) if extra else "")
            out = {n: sorted(e) for n, e in found.items()}
        self.cache.set(key, {"requires": out})
        return out

    def requirements(self, deps: list[Dependency]) -> tuple[dict[str, list[str]], list[str]]:
        """({package: [project packages that require it]}, [packages whose dependencies are unknown]).
        Lets reachability tell "unused" from "used only through another package". A package that
        another one lists only under an optional extra counts too: it is installed, so most likely
        for that extra (FastAPI's file uploads need python-multipart, listed under 'all')."""
        pinned = [d for d in deps if d.ecosystem == "PyPI" and d.version]

        def one(d):
            try:
                return d, self._requires(d)
            except (FetchError, KeyError, TypeError, ValueError):
                return d, None  # shortcut: errors and missing metadata share one note; split if users ask

        required_by: dict[str, list[str]] = {}
        failed = []
        with ThreadPoolExecutor(8) as pool:
            for d, names in pool.map(one, pinned):
                if names is None:
                    failed.append(d.name)
                for n, extras in (names or {}).items():
                    user = d.name if "" in extras else f"{d.name} (optional extra '{extras[0]}')"
                    required_by.setdefault(n, []).append(user)
        return required_by, failed

    def soften(self, suspicious: list[Suspicion], now: datetime | None = None) -> list[Suspicion]:
        """Lower digit-suffix name matches (elasticsearch8 next to elasticsearch) to low when the package
        has been public for over a year: malicious squats are usually removed within days. Reads the
        metadata check() already cached; a failed lookup leaves the signal as it was."""
        now = now or datetime.now(UTC)
        out = []
        for s in suspicious:
            target = typosquat_target(s.dependency) if s.kind == "typosquat" else None
            if target and s.severity == "medium" and digit_variant(s.dependency.name, target):
                try:
                    created = self._fetch(s.dependency).get("created")
                except (FetchError, KeyError, TypeError, ValueError):
                    created = None
                if created:
                    first = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    if (now - first).days >= ESTABLISHED_DAYS:
                        s = Suspicion(
                            s.dependency,
                            s.kind,
                            "low",
                            f"{s.reason}; but it has been public since {first.date()}, "
                            "which makes a malicious copy unlikely",
                        )
            out.append(s)
        return out

    def check(self, deps: list[Dependency], now: datetime | None = None) -> tuple[list[Suspicion], list[str]]:
        """Return (suspicions, errors). Popular packages are skipped: they are not new, and their
        metadata is huge (react's is 7 MB)."""
        now = now or datetime.now(UTC)
        out, errors = [], []
        for d in deps:
            if is_popular(d):
                continue
            try:
                info = self._fetch(d)
            except (FetchError, KeyError, TypeError, ValueError) as e:
                errors.append(f"registry lookup failed for {d.name}: {e}")
                continue
            registry = "PyPI" if d.ecosystem == "PyPI" else "npm"
            if info.get("missing"):
                out.append(
                    Suspicion(
                        d,
                        "not_on_registry",
                        "medium",
                        f"not found on {registry}: if this is a private package, anyone could "
                        "publish a public one with this name (dependency confusion)",
                    )
                )
                continue
            if info.get("created"):
                created = datetime.fromisoformat(info["created"].replace("Z", "+00:00"))
                age = (now - created).days
                if age < NEW_PACKAGE_DAYS:
                    out.append(
                        Suspicion(
                            d,
                            "new_package",
                            "medium",
                            f"first published on {registry} {age} days ago ({created.date()})",
                        )
                    )
            if info.get("hooks") and not d.install_script:
                out.append(_install_hook(d, f"declares {', '.join(info['hooks'])} scripts"))
            if info.get("sdist_only"):
                out.append(_install_hook(d, "no wheel for this version, so installing it runs its setup.py"))
        return out, errors


def _pypi_info(doc: dict, version: str | None) -> dict:
    uploads = [f["upload_time_iso_8601"] for files_ in doc["releases"].values() for f in files_]
    mine = doc["releases"].get(version or "", [])
    return {
        "created": min(uploads) if uploads else None,
        "sdist_only": bool(mine) and all(f["packagetype"] == "sdist" for f in mine),
    }


def _npm_info(doc: dict, version: str | None) -> dict:
    scripts = doc.get("versions", {}).get(version or "", {}).get("scripts") or {}
    return {
        "created": doc.get("time", {}).get("created"),
        "hooks": [h for h in INSTALL_HOOKS if h in scripts],
    }
