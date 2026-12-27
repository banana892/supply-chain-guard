from pathlib import Path

from .cache import JsonCache
from .discover import collect
from .models import ScanResult
from .osv import OSVClient
from .reachability import CodeIndex, assess
from .scoring import score
from .secret_scan import scan_secrets
from .suspicious import RegistryClient, check_names


def scan(
    path: Path,
    client: OSVClient | None = None,
    registry: RegistryClient | None = None,
    use_registry: bool = True,
) -> ScanResult:
    deps, warnings = collect(path)
    client = client or OSVClient(JsonCache(None))
    findings, unchecked, errors = client.check(deps)
    if findings:
        index = CodeIndex(path)
        for f in findings:
            f.reachability = assess(f, index, deps)
            f.score = score(f)
        findings.sort(key=lambda f: (-f.score.total, f.dependency.name, f.vuln["id"]))

    suspicious, notes = check_names(deps), []
    if use_registry:
        found, reg_errors = (registry or RegistryClient(client.cache)).check(deps)
        suspicious += found
        errors += reg_errors
    else:
        notes.append(
            "registry checks skipped (--no-registry): package age, unclaimed names, PyPI install hooks"
        )

    return ScanResult(deps, findings, unchecked, warnings, errors, suspicious, scan_secrets(path), notes)
