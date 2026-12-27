import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .cache import JsonCache
from .discover import collect
from .models import ScanResult
from .osv import OSVClient
from .policy import POLICY_FILE, PolicyError, Verdict, evaluate, load_policy
from .prmode import BaseRefError, base_tree, only_new
from .reports import to_cyclonedx, to_html, to_json, to_markdown, to_sarif
from .scan import scan
from .suspicious import RegistryClient

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 0, 1, 2, 3
REPORTS = {
    "json": "a JSON report",
    "sarif": "SARIF 2.1.0",
    "sbom": "a CycloneDX 1.6 SBOM",
    "html": "an HTML report",
    "markdown": "a Markdown summary",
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
        print(f"SECRET      {x.where}  {x.rule}  {x.masked}")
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
    deps_cmd.add_argument("path", nargs="?", default=".", type=Path)
    deps_cmd.add_argument("--json", action="store_true", help="print JSON instead of text")
    scan_cmd.add_argument("path", nargs="?", default=".", type=Path)
    for flag, what in REPORTS.items():
        scan_cmd.add_argument(
            f"--{flag}", nargs="?", const="-", metavar="FILE", help=f"write {what} ('-' = stdout)"
        )
    scan_cmd.add_argument("--cache-dir", type=Path, help="default: ~/.cache/supply-chain-guard")
    scan_cmd.add_argument("--no-cache", action="store_true")
    scan_cmd.add_argument("--no-registry", action="store_true", help="skip PyPI/npm metadata lookups")
    scan_cmd.add_argument(
        "--policy", type=Path, help=f"policy file (default: {POLICY_FILE} in the scanned folder)"
    )
    scan_cmd.add_argument(
        "--base-ref", metavar="REF", help="PR mode: report only issues not present at this git ref"
    )
    scan_cmd.add_argument(
        "--history", action="store_true", help="also look for secrets in git history (needs a full clone)"
    )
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

    policy_path = args.policy or (args.path / POLICY_FILE)
    try:
        policy = load_policy(policy_path if (args.policy or policy_path.is_file()) else None)
    except PolicyError as e:
        print(f"policy error: {e}", file=sys.stderr)
        return EXIT_USAGE

    cache = JsonCache(args.cache_dir, enabled=not args.no_cache)

    def run(path: Path, rev: str):
        return scan(
            path,
            OSVClient(cache),
            RegistryClient(cache),
            use_registry=not args.no_registry,
            exclude=policy.exclude,
            history=(args.path, rev) if args.history else None,  # base history comes from the same repo
        )

    result = run(args.path, "HEAD")
    unused = evaluate(result, policy).unused  # judged on the full scan, not the PR-filtered one
    if args.base_ref:
        try:
            with base_tree(args.path, args.base_ref) as base_path:
                base = run(base_path, args.base_ref)
        except BaseRefError as e:
            print(f"cannot read base ref {args.base_ref!r}: {e}", file=sys.stderr)
            return EXIT_USAGE
        result = only_new(result, base, policy)
    verdict = evaluate(result, policy)
    verdict.unused = unused

    builders = {
        "json": lambda: json.dumps(to_json(result, verdict), indent=2),
        "sarif": lambda: json.dumps(to_sarif(result, args.path, verdict), indent=2),
        "sbom": lambda: json.dumps(to_cyclonedx(result, args.path), indent=2),
        "html": lambda: to_html(result, args.path, verdict),
        "markdown": lambda: to_markdown(result, verdict),
    }
    to_stdout = False
    for flag, build in builders.items():
        target = getattr(args, flag)
        if target == "-":
            print(build())
            to_stdout = True
        elif target:
            Path(target).write_text(build() + "\n", encoding="utf-8")
    if not to_stdout:
        _print_result(result)
        _print_verdict(verdict)
    if verdict.violations:
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if verdict.incomplete else EXIT_OK


def _print_verdict(v: Verdict) -> None:
    for key, ig in v.ignored.items():
        print(f"IGNORED     {key}  until {ig.expires}: {ig.reason}")
    for ig in v.unused:
        print(f"note: ignore for {ig.describe()} matched nothing; consider removing it")
    if v.violations:
        print(f"\nPOLICY: FAIL ({len(v.violations)} violation(s))")
        for msg in v.violations:
            print(f"  - {msg}")
    elif v.incomplete:
        print("\nPOLICY: FAIL (scan incomplete)")
    else:
        print("\nPOLICY: PASS")


if __name__ == "__main__":
    sys.exit(main())
