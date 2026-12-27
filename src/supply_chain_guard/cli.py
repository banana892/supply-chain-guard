import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .discover import collect


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scg", description="Supply Chain Guard")
    sub = parser.add_subparsers(dest="command", required=True)
    deps_cmd = sub.add_parser("deps", help="list the dependencies found in a project")
    deps_cmd.add_argument("path", nargs="?", default=".", type=Path)
    deps_cmd.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)

    if not args.path.is_dir():
        parser.error(f"not a folder: {args.path}")
    deps, warnings = collect(args.path)

    if args.json:
        print(json.dumps({"dependencies": [asdict(d) for d in deps], "warnings": warnings}, indent=2))
    else:
        for d in deps:
            kind = "direct" if d.direct else "indirect"
            print(f"{d.ecosystem:5} {d.name:30} {d.version or '(unpinned)':15} {kind:8} {d.source}")
        print(f"\n{len(deps)} dependencies")
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
