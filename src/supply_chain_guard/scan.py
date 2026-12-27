from pathlib import Path

from .cache import JsonCache
from .discover import collect
from .models import ScanResult
from .osv import OSVClient
from .reachability import CodeIndex, assess
from .scoring import score


def scan(path: Path, client: OSVClient | None = None) -> ScanResult:
    deps, warnings = collect(path)
    client = client or OSVClient(JsonCache(None))
    findings, unchecked, errors = client.check(deps)
    if findings:
        index = CodeIndex(path)
        for f in findings:
            f.reachability = assess(f, index, deps)
            f.score = score(f)
        findings.sort(key=lambda f: (-f.score.total, f.dependency.name, f.vuln["id"]))
    return ScanResult(deps, findings, unchecked, warnings, errors)
