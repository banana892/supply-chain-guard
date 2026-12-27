from dataclasses import dataclass


@dataclass(frozen=True)
class Dependency:
    name: str  # normalized: PEP 503 for PyPI, as-is for npm
    version: str | None  # exact version, or None when not pinned (cannot be matched to advisories)
    ecosystem: str  # OSV ecosystem name: "PyPI" or "npm"
    direct: bool  # listed by the project itself, not pulled in by another package
    source: str  # manifest it came from, relative to the scanned folder
