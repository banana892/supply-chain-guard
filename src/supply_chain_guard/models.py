from dataclasses import dataclass


@dataclass(frozen=True)
class Dependency:
    name: str  # normalized: PEP 503 for PyPI, as-is for npm
    version: str | None  # exact version, or None when not pinned (cannot be matched to advisories)
    ecosystem: str  # OSV ecosystem name: "PyPI" or "npm"
    direct: bool  # listed by the project itself, not pulled in by another package
    source: str  # manifest it came from, relative to the scanned folder


@dataclass
class Finding:
    dependency: Dependency
    vuln: dict  # the OSV record as returned by the API


@dataclass
class ScanResult:
    dependencies: list[Dependency]
    findings: list[Finding]
    unchecked: list[tuple[Dependency, str]]  # (dependency, why it was not checked)
    warnings: list[str]  # manifest problems: the dependency list itself may be incomplete
    errors: list[str]  # lookup problems: some packages were not checked

    @property
    def complete(self) -> bool:
        return not self.warnings and not self.errors
