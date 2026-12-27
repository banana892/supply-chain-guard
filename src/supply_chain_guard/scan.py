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
    exclude: tuple[str, ...] = (),
) -> ScanResult:
    deps, warnings = collect(path, exclude)
    client = client or OSVClient(JsonCache(None))
    findings, unchecked, errors = client.check(deps)
    notes = [f"excluded from the scan: {', '.join(exclude)}"] if exclude else []
    registry = registry or RegistryClient(client.cache)
    if findings:
        index = CodeIndex(path, exclude)
        required_by = {}
        if use_registry:
            required_by, failed = registry.requirements(deps)
            if failed:
                notes.append(
                    f"no dependency list from PyPI for {', '.join(failed[:5])}"
                    f"{' and others' if len(failed) > 5 else ''} (none declared, old metadata, or lookup "
                    "failed): packages only they use may be labelled not_found instead of unknown"
                )
        for f in findings:
            f.reachability = assess(f, index, deps, required_by)
            f.score = score(f)
        findings.sort(key=lambda f: (-f.score.total, f.dependency.name, f.vuln["id"]))

    suspicious = check_names(deps)
    if use_registry:
        found, reg_errors = registry.check(deps)
        suspicious = registry.soften(suspicious + found)
        errors += reg_errors
    else:
        notes.append(
            "registry checks skipped (--no-registry): package age, unclaimed names, PyPI install hooks"
        )

    return ScanResult(
        deps, findings, unchecked, warnings, errors, suspicious, scan_secrets(path, exclude), notes
    )
