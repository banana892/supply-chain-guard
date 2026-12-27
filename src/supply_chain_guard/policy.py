"""Policy file (scg-policy.toml): what fails the build, and ignores that need a reason and an expiry.

Example:

    [fail_on]
    min_priority = "P2"          # vulnerabilities at P2 or P1 fail ("none" = never)
    min_severity = "LOW"         # and at least this severity
    reachability = ["reachable", "unknown", "not_found"]
    secrets = true
    suspicious = "medium"        # suspicious signals at medium or high fail ("none" = never)
    incomplete = true            # an incomplete scan fails (exit code 3)
    unpinned = false             # packages skipped because they are not pinned

    [scan]
    exclude = ["tests/fixtures"]  # paths left out of the scan (listed in every report)

    [[ignore]]
    id = "GHSA-xxxx-xxxx-xxxx"   # or an alias such as a CVE id
    package = "requests"         # optional
    reason = "Only used with trusted URLs; upgrade tracked in #42"
    expires = 2027-03-31
"""

import tomllib
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from packaging.utils import canonicalize_name

from .models import Dependency, Finding, ScanResult, SecretFinding, Suspicion

POLICY_FILE = "scg-policy.toml"
PRIORITIES = ["P1", "P2", "P3", "P4"]  # most urgent first
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SUSPICIOUS_LEVELS = ["high", "medium", "low"]
REACHABILITY = ("reachable", "unknown", "not_found")
MAX_IGNORE_DAYS = 365  # an ignore must come up for review at least once a year


class PolicyError(Exception):
    pass


@dataclass
class Ignore:
    reason: str
    expires: date
    id: str | None = None
    secret: str | None = None
    suspicious: str | None = None
    package: str | None = None

    def describe(self) -> str:
        what = self.id or (f"secret {self.secret}" if self.secret else f"suspicious {self.suspicious}")
        return f"{what} ({self.package})" if self.package else what


@dataclass
class Policy:
    min_priority: str = "P2"
    min_severity: str = "LOW"
    reachability: tuple[str, ...] = REACHABILITY
    secrets: bool = True
    suspicious: str = "medium"
    incomplete: bool = True
    unpinned: bool = False
    ignores: list[Ignore] = field(default_factory=list)
    exclude: tuple[str, ...] = ()  # paths left out of the scan, e.g. test fixtures


def _choice(table: dict, key: str, options: list[str], default: str, allow_none: bool) -> str:
    value = table.get(key, default)
    allowed = options + (["none"] if allow_none else [])
    if value not in allowed:
        raise PolicyError(f"fail_on.{key} must be one of {', '.join(allowed)}, not {value!r}")
    return value


def _bool(table: dict, key: str, default: bool) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise PolicyError(f"fail_on.{key} must be true or false")
    return value


def _ignore(raw: dict, n: int, today: date) -> Ignore:
    where = f"ignore #{n}"
    unknown = set(raw) - {"id", "secret", "suspicious", "package", "reason", "expires"}
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")
    targets = [k for k in ("id", "secret", "suspicious") if raw.get(k)]
    if len(targets) != 1:
        raise PolicyError(f"{where}: give exactly one of id, secret or suspicious")
    if targets == ["suspicious"] and not raw.get("package"):
        raise PolicyError(f"{where}: a suspicious-package ignore needs a package")
    reason = raw.get("reason")
    if not isinstance(reason, str) or len(reason.strip()) < 10:
        raise PolicyError(
            f"{where}: needs a reason (at least 10 characters) explaining why it is safe to ignore"
        )
    expires = raw.get("expires")
    if isinstance(expires, str):
        try:
            expires = date.fromisoformat(expires)
        except ValueError:
            expires = None
    if not isinstance(expires, date):
        raise PolicyError(f"{where}: needs an expiry date, e.g. expires = 2027-03-31")
    if expires > today + timedelta(days=MAX_IGNORE_DAYS):
        raise PolicyError(
            f"{where}: expires more than {MAX_IGNORE_DAYS} days ahead; ignores must be reviewed"
        )
    return Ignore(
        reason.strip(), expires, raw.get("id"), raw.get("secret"), raw.get("suspicious"), raw.get("package")
    )


def load_policy(path: Path | None, today: date | None = None) -> Policy:
    if path is None:
        return Policy()
    today = today or date.today()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyError(f"cannot read {path}: {e}") from e
    if unknown := set(data) - {"fail_on", "ignore", "scan"}:
        raise PolicyError(f"unknown section(s): {', '.join(sorted(unknown))}")
    fail = data.get("fail_on", {})
    known = {
        "min_priority",
        "min_severity",
        "reachability",
        "secrets",
        "suspicious",
        "incomplete",
        "unpinned",
    }
    if unknown := set(fail) - known:  # a typo must not silently weaken the policy
        raise PolicyError(f"unknown fail_on key(s): {', '.join(sorted(unknown))}")
    scan = data.get("scan", {})
    if unknown := set(scan) - {"exclude"}:
        raise PolicyError(f"unknown scan key(s): {', '.join(sorted(unknown))}")
    exclude = scan.get("exclude", [])
    if not isinstance(exclude, list) or not all(isinstance(x, str) and x.strip("/") for x in exclude):
        raise PolicyError('scan.exclude must be a list of paths, e.g. ["tests/fixtures"]')
    reach = fail.get("reachability", list(REACHABILITY))
    if not isinstance(reach, list) or not set(reach) <= set(REACHABILITY):
        raise PolicyError(f"fail_on.reachability must be a list drawn from {', '.join(REACHABILITY)}")
    return Policy(
        min_priority=_choice(fail, "min_priority", PRIORITIES, "P2", True),
        min_severity=_choice(fail, "min_severity", SEVERITIES, "LOW", False),
        reachability=tuple(reach),
        secrets=_bool(fail, "secrets", True),
        suspicious=_choice(fail, "suspicious", SUSPICIOUS_LEVELS, "medium", True),
        incomplete=_bool(fail, "incomplete", True),
        unpinned=_bool(fail, "unpinned", False),
        ignores=[_ignore(raw, n, today) for n, raw in enumerate(data.get("ignore", []), 1)],
        exclude=tuple(exclude),
    )


# ---------- stable keys, shared with PR mode ----------


def finding_key(f: Finding) -> str:
    d = f.dependency  # no version: an advisory that survives an upgrade is not new
    return f"vuln:{d.ecosystem}:{d.name}:{f.vuln['id']}"


def suspicion_key(s: Suspicion) -> str:
    return f"suspicious:{s.kind}:{s.dependency.ecosystem}:{s.dependency.name}"


def secret_key(s: SecretFinding) -> str:
    return f"secret:{s.fingerprint}"


def unchecked_key(d: Dependency, why: str) -> str:
    return f"unchecked:{d.ecosystem}:{d.name}:{why}"


# ---------- evaluation ----------


@dataclass
class Verdict:
    violations: list[str] = field(default_factory=list)
    failing: set[str] = field(default_factory=set)  # keys of items that break the policy
    ignored: dict[str, Ignore] = field(default_factory=dict)  # key -> the ignore that matched
    unused: list[Ignore] = field(default_factory=list)
    incomplete: bool = False  # scan incomplete and the policy fails on that

    @property
    def passed(self) -> bool:
        return not self.violations and not self.incomplete


def _same_package(ignore_pkg: str | None, d: Dependency) -> bool:
    if ignore_pkg is None:
        return True
    return (canonicalize_name(ignore_pkg) if d.ecosystem == "PyPI" else ignore_pkg) == d.name


def finding_fails(f: Finding, p: Policy) -> bool:
    if p.min_priority == "none" or not f.score:
        return False
    severity = f.score.severity or "MEDIUM"  # same assumption as the score
    status = f.reachability.status if f.reachability else "unknown"
    return (
        PRIORITIES.index(f.score.priority) <= PRIORITIES.index(p.min_priority)
        and SEVERITIES.index(severity) <= SEVERITIES.index(p.min_severity)
        and status in p.reachability
    )


def suspicion_fails(s: Suspicion, p: Policy) -> bool:
    return p.suspicious != "none" and SUSPICIOUS_LEVELS.index(s.severity) <= SUSPICIOUS_LEVELS.index(
        p.suspicious
    )


def evaluate(r: ScanResult, p: Policy, today: date | None = None) -> Verdict:
    today = today or date.today()
    v = Verdict()
    active = [i for i in p.ignores if i.expires >= today]
    used: set[int] = set()
    for i in p.ignores:
        if i.expires < today:
            v.violations.append(f"ignore for {i.describe()} expired on {i.expires} (reason was: {i.reason})")

    def check(key: str, fails: bool, message: str, match) -> None:
        hit = next((n for n, i in enumerate(active) if match(i)), None)
        if hit is not None:
            used.add(hit)
            v.ignored[key] = active[hit]
        elif fails:
            v.failing.add(key)
            v.violations.append(message)

    for f in r.findings:
        d, sc = f.dependency, f.score
        ids = {f.vuln["id"], *f.vuln.get("aliases", [])}
        check(
            finding_key(f),
            finding_fails(f, p),
            f"{d.name} {d.version}: {f.vuln['id']} is {sc.priority} (score {sc.total})"
            if sc
            else f.vuln["id"],
            lambda i, d=d, ids=ids: i.id in ids and _same_package(i.package, d),
        )
    for s in r.suspicious:
        d = s.dependency
        check(
            suspicion_key(s),
            suspicion_fails(s, p),
            f"{d.name}: suspicious ({s.kind}, {s.severity}): {s.reason}",
            lambda i, s=s, d=d: i.suspicious == s.kind and _same_package(i.package, d),
        )
    for s in r.secrets:
        check(
            secret_key(s),
            p.secrets,
            f"possible secret {s.rule} at {s.file}:{s.line} ({s.masked}); fingerprint {s.fingerprint}",
            lambda i, s=s: i.secret == s.fingerprint,
        )
    if p.unpinned:
        for d, why in r.unchecked:
            if why == "version not pinned":
                v.failing.add(unchecked_key(d, why))
                v.violations.append(f"{d.name} is not pinned to an exact version, so it was not checked")

    v.unused = [i for n, i in enumerate(active) if n not in used]
    v.incomplete = p.incomplete and not r.complete
    return v
