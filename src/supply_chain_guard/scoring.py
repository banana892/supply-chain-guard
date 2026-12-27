"""Risk score 0-100 = severity (max 50) + reachability (max 40) + fix available (10).

Additive on purpose: every point can be shown as one line of the explanation.
"""

import math

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .models import Finding, Score

SEVERITY_POINTS = {"CRITICAL": 50, "HIGH": 38, "MEDIUM": 25, "LOW": 12}
UNKNOWN_SEVERITY_AS = "MEDIUM"
REACH_POINTS = {"install": 40, "function": 40, "import": 30, "unknown": 20, "not_found": 5}
FIX_POINTS = 10  # a fix makes the issue cheap to act on, so fixable issues rise to the top of the queue
PRIORITIES = [(75, "P1"), (55, "P2"), (35, "P3"), (0, "P4")]

# CVSS v3.x base metric weights (FIRST.org specification, section 7.4)
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    """CVSS 3.1 Roundup: smallest one-decimal number >= x, robust to float noise."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        scope = m["S"]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploit = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[scope][m["PR"]] * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = impact + exploit if scope == "U" else 1.08 * (impact + exploit)
    return _roundup(min(total, 10))


def _label_for(score: float) -> str:
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"


def severity(vuln: dict) -> tuple[str | None, float | None]:
    """(label, CVSS v3 base score). The GitHub-reviewed label wins; otherwise derive it from CVSS v3."""
    cvss = None
    for s in vuln.get("severity", []):
        if s.get("type") == "CVSS_V3":
            cvss = cvss3_base_score(s.get("score", ""))
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.upper() in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        return ("MEDIUM" if label.upper() == "MODERATE" else label.upper()), cvss
    return (_label_for(cvss) if cvss is not None else None), cvss


def _same_package(affected_pkg: dict, name: str, ecosystem: str) -> bool:
    if affected_pkg.get("ecosystem") != ecosystem:
        return False
    other = affected_pkg.get("name", "")
    return canonicalize_name(other) == name if ecosystem == "PyPI" else other == name


def fixed_version(vuln: dict, name: str, ecosystem: str, current: str) -> str | None:
    """Lowest fixed version above the installed one, for this exact package and ecosystem."""
    try:
        now = Version(current)
    except InvalidVersion:
        return None
    candidates = []
    for aff in vuln.get("affected", []):
        if not _same_package(aff.get("package", {}), name, ecosystem):
            continue
        for rng in aff.get("ranges", []):
            for event in rng.get("events", []):
                try:
                    v = Version(event["fixed"]) if "fixed" in event else None
                except InvalidVersion:  # e.g. an odd npm prerelease tag: skip rather than guess
                    continue
                if v is not None and v > now:
                    candidates.append((v, event["fixed"]))
    return min(candidates)[1] if candidates else None


def score(finding: Finding) -> Score:
    dep, reach = finding.dependency, finding.reachability
    label, cvss = severity(finding.vuln)
    fix = fixed_version(finding.vuln, dep.name, dep.ecosystem, dep.version or "")
    reasons = []

    sev_used = label or UNKNOWN_SEVERITY_AS
    sev_pts = SEVERITY_POINTS[sev_used]
    cvss_txt = f", CVSS {cvss}" if cvss is not None else ""
    if label:
        reasons.append(f"severity {label}{cvss_txt}: +{sev_pts}")
    else:
        reasons.append(f"severity not published, treated as {UNKNOWN_SEVERITY_AS}: +{sev_pts}")

    key = (reach.level if reach.status == "reachable" else reach.status) if reach else "unknown"
    reach_pts = REACH_POINTS[key]
    what = {
        "install": "malicious package, its code runs when installed",
        "function": "reachable, the advisory's function is used",
        "import": "reachable, the package is imported",
        "unknown": "reachability unknown",
        "not_found": "no use found (not proof of safety)",
    }[key]
    reasons.append(f"{what}: +{reach_pts}")

    fix_pts = FIX_POINTS if fix else 0
    reasons.append(
        f"fix available, upgrade to {fix}: +{fix_pts}" if fix else "no fixed version published: +0"
    )

    total = sev_pts + reach_pts + fix_pts
    priority = next(p for threshold, p in PRIORITIES if total >= threshold)
    return Score(total, priority, label, cvss, fix, reasons)
