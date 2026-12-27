"""Write docs/coverage.svg from coverage.json, or check that it is up to date.

    pytest --cov --cov-report=json && python scripts/coverage_badge.py          # write
    pytest --cov --cov-report=json && python scripts/coverage_badge.py --check  # CI: fail if stale

The badge lives in the repository, so no third-party service, token or write permission is needed.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BADGE = ROOT / "docs" / "coverage.svg"
TOLERANCE = 1  # percentage points: small differences between Python versions are not "stale"


def color(pct: int) -> str:
    return "#2e7d32" if pct >= 90 else "#9e9d24" if pct >= 80 else "#ef6c00" if pct >= 70 else "#c62828"


def svg(pct: int) -> str:
    value = f"{pct}%"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="104" height="20" role="img"
 aria-label="coverage: {value}">
<title>coverage: {value}</title>
<rect width="61" height="20" fill="#555"/><rect x="61" width="43" height="20" fill="{color(pct)}"/>
<g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">
<text x="30.5" y="14">coverage</text><text x="82.5" y="14">{value}</text></g>
</svg>
"""


def main(argv: list[str]) -> int:
    report = json.loads((ROOT / "coverage.json").read_text())
    pct = int(report["totals"]["percent_covered"])  # rounded down: never overstate
    if "--check" in argv:
        found = re.search(r"coverage: (\d+)%", BADGE.read_text()) if BADGE.exists() else None
        if not found or abs(int(found.group(1)) - pct) > TOLERANCE:
            shown = found.group(1) + "%" if found else "missing"
            print(
                f"docs/coverage.svg is stale: shows {shown}, measured {pct}%. Run scripts/coverage_badge.py."
            )
            return 1
        print(f"coverage badge up to date ({pct}%)")
        return 0
    BADGE.write_text(svg(pct))
    print(f"wrote {BADGE.relative_to(ROOT)} ({pct}%)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
