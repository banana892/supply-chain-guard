from pathlib import Path

from .cache import JsonCache
from .discover import collect
from .models import ScanResult
from .osv import OSVClient


def scan(path: Path, client: OSVClient | None = None) -> ScanResult:
    deps, warnings = collect(path)
    client = client or OSVClient(JsonCache(None))
    findings, unchecked, errors = client.check(deps)
    return ScanResult(deps, findings, unchecked, warnings, errors)
