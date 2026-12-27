"""Rebuild the bundled popular-package lists used by the typosquatting check.

Sources (names only are kept, ordered by popularity):
  PyPI: https://hugovk.github.io/top-pypi-packages/ (download counts from PyPI's public BigQuery data)
  npm:  https://github.com/wooorm/npm-high-impact (MIT)
Run: python scripts/update_popular.py
"""

import json
import re
import urllib.request
from datetime import date
from pathlib import Path

N = 5000
OUT = Path(__file__).resolve().parent.parent / "src/supply_chain_guard/data"
PYPI = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
NPM = "https://unpkg.com/npm-high-impact/lib/top.js"


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "supply-chain-guard"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode()


def write(name: str, source: str, names: list[str]) -> None:
    header = f"# Top {len(names)} packages by popularity. Source: {source}. Fetched {date.today()}.\n"
    (OUT / name).write_text(header + "\n".join(names) + "\n")


if __name__ == "__main__":
    pypi = [row["project"] for row in json.loads(fetch(PYPI))["rows"][:N]]
    npm = re.findall(r"^\s*'([^']+)',?$", fetch(NPM), re.M)[:N]
    write("popular-pypi.txt", PYPI, pypi)
    write("popular-npm.txt", NPM, npm)
    print(f"wrote {len(pypi)} PyPI and {len(npm)} npm names to {OUT}")
