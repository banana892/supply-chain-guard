from dataclasses import dataclass, field


@dataclass(frozen=True)
class Dependency:
    name: str  # normalized: PEP 503 for PyPI, as-is for npm
    version: str | None  # exact version, or None when not pinned (cannot be matched to advisories)
    ecosystem: str  # OSV ecosystem name: "PyPI" or "npm"
    direct: bool  # listed by the project itself, not pulled in by another package
    source: str  # manifest it came from, relative to the scanned folder
    install_script: bool = False  # npm lockfile says it runs a script at install time


@dataclass
class Reachability:
    status: str  # reachable | not_found | unknown
    reason: str
    level: str | None = None  # for reachable: "function" (named function used) or "import" (only imported)
    evidence: list[str] = field(default_factory=list)  # "file:line"


@dataclass
class Score:
    total: int  # 0-100
    priority: str  # P1 (act now) .. P4
    severity: str | None  # CRITICAL / HIGH / MEDIUM / LOW, None if the advisory has none
    cvss: float | None  # CVSS v3 base score when the advisory has a v3 vector
    fixed_version: str | None
    reasons: list[str]  # one line per component of the total


@dataclass
class Finding:
    dependency: Dependency
    vuln: dict  # the OSV record as returned by the API
    reachability: Reachability | None = None
    score: Score | None = None


@dataclass
class Suspicion:
    dependency: Dependency
    kind: str  # typosquat | new_package | install_script | not_on_registry
    severity: str  # high | medium | low
    reason: str


@dataclass
class SecretFinding:
    rule: str
    file: str
    line: int
    masked: str  # never the raw value
    fingerprint: str  # stable id for ignores and PR diffs; derived from location, not the secret
    commit: str = ""  # set when found only in git history: the commit that added it

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}" + (f" (commit {self.commit}, since removed)" if self.commit else "")


@dataclass
class ScanResult:
    dependencies: list[Dependency]
    findings: list[Finding]
    unchecked: list[tuple[Dependency, str]]  # (dependency, why it was not checked)
    warnings: list[str]  # manifest problems: the dependency list itself may be incomplete
    errors: list[str]  # lookup problems: some packages were not checked
    suspicious: list[Suspicion] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # checks the user chose to skip

    @property
    def complete(self) -> bool:
        return not self.warnings and not self.errors
