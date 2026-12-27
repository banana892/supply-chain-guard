import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .cache import JsonCache
from .discover import collect
from .models import ScanResult
from .osv import OSVClient
from .scan import scan
from .suspicious import RegistryClient

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3


def _result_dict(r: ScanResult) -> dict:
    return {
        "status": "complete" if r.complete else "incomplete",
        "findings": [
            {
                **asdict(f.dependency),
                "id": f.vuln["id"],
                "aliases": f.vuln.get("aliases", []),
                "summary": f.vuln.get("summary", ""),
                "reachability": asdict(f.reachability) if f.reachability else None,
                "score": asdict(f.score) if f.score else None,
            }
            for f in r.findings
        ],
        "unchecked": [{**asdict(d), "reason": why} for d, why in r.unchecked],
        "suspicious": [
            {**asdict(x.dependency), **{k: v for k, v in asdict(x).items() if k != "dependency"}}
            for x in r.suspicious
        ],
        "secrets": [asdict(x) for x in r.secrets],
        "notes": r.notes,
        "warnings": r.warnings,
        "errors": r.errors,
    }


def _print_result(r: ScanResult) -> None:
    for f in r.findings:
        d, reach, sc = f.dependency, f.reachability, f.score
        head = f"[{sc.priority} {sc.total:3}] " if sc else ""
        print(f"{head}{d.ecosystem} {d.name} {d.version}  {f.vuln['id']}  {f.vuln.get('summary', '')}")
        if reach:
            where = f" [{', '.join(reach.evidence[:3])}]" if reach.evidence else ""
            print(f"           reachability: {reach.status} - {reach.reason}{where}")
        if sc:
            print(f"           why: {' | '.join(sc.reasons)}")
    for d, why in r.unchecked:
        print(f"NOT CHECKED {d.ecosystem:5} {d.name}  ({why})")
    for x in r.suspicious:
        d = x.dependency
        print(f"SUSPICIOUS  [{x.severity}] {d.ecosystem} {d.name} {d.version or ''}  {x.kind}: {x.reason}")
    for x in r.secrets:
        print(f"SECRET      {x.file}:{x.line}  {x.rule}  {x.masked}")
    for n in r.notes:
        print(f"note: {n}")
    for w in r.warnings + r.errors:
        print(f"warning: {w}", file=sys.stderr)

    checked = len(r.dependencies) - len(r.unchecked)
    vulnerable = len({f.dependency for f in r.findings})
    print(
        f"\n{len(r.dependencies)} dependencies, {checked} checked, {len(r.unchecked)} not checked, "
        f"{len(r.findings)} known vulnerabilities in {vulnerable} packages, "
        f"{len(r.suspicious)} suspicious package signals, {len(r.secrets)} possible secrets"
    )
    if not r.complete:
        print("Status: INCOMPLETE - some packages could not be checked, so this is NOT a clean result.")
    elif r.unchecked:
        print("Status: complete lookup, but unpinned packages were not checked.")
    elif not r.findings:
        print("Status: no known vulnerabilities in the checked packages.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scg", description="Supply Chain Guard")
    sub = parser.add_subparsers(dest="command", required=True)

    deps_cmd = sub.add_parser("deps", help="list the dependencies found in a project")
    scan_cmd = sub.add_parser("scan", help="check dependencies for known vulnerabilities (OSV.dev)")
    for p in (deps_cmd, scan_cmd):
        p.add_argument("path", nargs="?", default=".", type=Path)
        p.add_argument("--json", action="store_true", help="print JSON instead of text")
    scan_cmd.add_argument("--cache-dir", type=Path, help="default: ~/.cache/supply-chain-guard")
    scan_cmd.add_argument("--no-cache", action="store_true")
    scan_cmd.add_argument("--no-registry", action="store_true", help="skip PyPI/npm metadata lookups")
    args = parser.parse_args(argv)

    if not args.path.is_dir():
        parser.error(f"not a folder: {args.path}")

    if args.command == "deps":
        deps, warnings = collect(args.path)
        if args.json:
            print(json.dumps({"dependencies": [asdict(d) for d in deps], "warnings": warnings}, indent=2))
            return EXIT_OK
        for d in deps:
            kind = "direct" if d.direct else "indirect"
            print(f"{d.ecosystem:5} {d.name:30} {d.version or '(unpinned)':15} {kind:8} {d.source}")
        print(f"\n{len(deps)} dependencies")
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        return EXIT_OK

    cache = JsonCache(args.cache_dir, enabled=not args.no_cache)
    result = scan(args.path, OSVClient(cache), RegistryClient(cache), use_registry=not args.no_registry)
    if args.json:
        print(json.dumps(_result_dict(result), indent=2))
    else:
        _print_result(result)
    # Until a policy file exists (stage 7): fail on vulnerabilities, secrets and medium/high suspicions.
    if result.findings or result.secrets or any(x.severity != "low" for x in result.suspicious):
        return EXIT_FINDINGS
    return EXIT_OK if result.complete else EXIT_INCOMPLETE


if __name__ == "__main__":
    sys.exit(main())
