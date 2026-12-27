"""Evaluate Supply Chain Guard on hand-labelled projects and compare it with pip-audit.

    pip install -e ".[dev,eval]"
    python eval/run_eval.py

Needs network (OSV, PyPI, npm). Writes eval/results/results.json and eval/RESULTS.md.
Nothing in eval/projects is installed or run: both tools only read the files.

Ground truth
- Packages: listed by hand in each project's expected.toml (indirect ones included).
- Vulnerabilities: OSV's /v1/query for each of those packages, fetched here with plain urllib
  (not the scanner's client), aliases merged into one advisory group. So detection numbers measure
  how completely a tool covers OSV's data for the project, not how accurate OSV itself is.
- Reachability: "used"/"unused" per package (Python and npm), written by hand.
- Suspicious packages: names planted on purpose.
- Secrets: {{FAKE:kind}} markers in *.tmpl files, filled with random fake values at run time,
  so the repository never contains a token-shaped string.
"""

import json
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECTS = ROOT / "projects"
OSV_QUERY = "https://api.osv.dev/v1/query"
NAME_SIGNALS = {"typosquat", "not_on_registry"}  # what the suspicious-package metric scores
MARKER = re.compile(r"\{\{FAKE:(\w+)\}\}")


def norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


# ---------- ground truth from OSV ----------


def osv_query(eco: str, name: str, ver: str) -> list[dict]:
    vulns, token = [], None
    while True:
        body = {"package": {"name": name, "ecosystem": eco}, "version": ver} | (
            {"page_token": token} if token else {}
        )
        req = urllib.request.Request(
            OSV_QUERY, json.dumps(body).encode(), {"Content-Type": "application/json"}
        )
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    data = json.load(r)
                break
            except OSError:
                if attempt == 3:
                    raise
                time.sleep(2 * (attempt + 1))
        vulns += data.get("vulns", [])
        token = data.get("next_page_token")
        if not token:
            return [v for v in vulns if not v.get("withdrawn")]


def alias_groups(vulns: list[dict]) -> list[frozenset[str]]:
    """Merge records that name each other (GHSA / PYSEC / CVE) into one advisory."""
    groups: list[set[str]] = []
    for v in vulns:
        ids = {v["id"], *v.get("aliases", [])}
        touching = [g for g in groups if g & ids]
        for g in touching:
            ids |= g
            groups.remove(g)
        groups.append(ids)
    return [frozenset(g) for g in groups]


# ---------- running the tools ----------


def run(cmd: list[str], **kw) -> tuple[subprocess.CompletedProcess, float]:
    start = time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p, time.monotonic() - start


def run_scg(project: Path, cache: Path) -> tuple[dict, float]:
    p, secs = run(
        [
            sys.executable,
            "-m",
            "supply_chain_guard",
            "scan",
            str(project),
            "--json",
            "-",
            "--cache-dir",
            str(cache),
        ]
    )
    if p.returncode not in (0, 1, 3):
        raise RuntimeError(f"scg failed on {project.name}: {p.stderr}")
    return json.loads(p.stdout), secs


def run_pip_audit(requirements: Path, cache: Path) -> tuple[dict, float]:
    # --no-deps --disable-pip: read the pinned list only. pip-audit's default mode installs the
    # requirements into a temporary environment, which would run the packages' build scripts.
    p, secs = run(
        [
            sys.executable,
            "-m",
            "pip_audit",
            "-r",
            str(requirements),
            "--no-deps",
            "--disable-pip",
            "-s",
            "osv",
            "-f",
            "json",
            "--progress-spinner",
            "off",
            "--cache-dir",
            str(cache),
        ]
    )
    if p.returncode not in (0, 1):
        raise RuntimeError(f"pip-audit failed on {requirements}: {p.stderr[-800:]}")
    return json.loads(p.stdout), secs


def scg_reported(report: dict) -> dict[tuple, list[set[str]]]:
    out: dict[tuple, list[set[str]]] = {}
    for f in report["findings"]:
        out.setdefault((f["ecosystem"], norm(f["ecosystem"], f["name"]), f["version"]), []).append(
            {f["id"], *f["aliases"]}
        )
    return out


def pip_audit_reported(report: dict) -> dict[tuple, list[set[str]]]:
    out: dict[tuple, list[set[str]]] = {}
    for d in report.get("dependencies", []):
        for v in d.get("vulns", []):
            out.setdefault(("PyPI", norm("PyPI", d["name"]), d["version"]), []).append(
                {v["id"], *v.get("aliases", [])}
            )
    return out


# ---------- scoring ----------


def detection(truth: dict[tuple, list[frozenset]], reported: dict[tuple, list[set[str]]]) -> dict:
    tp = fp = fn = dup = 0
    misses, extras = [], []
    for pkg, groups in truth.items():
        matched: set[int] = set()
        for ids in reported.get(pkg, []):
            hit = next((i for i, g in enumerate(groups) if g & ids), None)
            if hit is None:
                fp += 1
                extras.append(f"{pkg[1]} {pkg[2]}: {min(ids)}")
            elif hit in matched:
                dup += 1  # the same advisory reported twice under different ids
            else:
                matched.add(hit)
        tp += len(matched)
        fn += len(groups) - len(matched)
        misses += [f"{pkg[1]} {pkg[2]}: {min(g)}" for i, g in enumerate(groups) if i not in matched]
    for pkg, items in reported.items():
        if pkg not in truth:
            fp += len(items)
            extras += [f"{pkg[1]} {pkg[2]}: {min(ids)}" for ids in items]
    return {"tp": tp, "fp": fp, "fn": fn, "duplicates": dup, "misses": misses, "extras": extras}


def ratio(a: int, b: int) -> float | None:
    return round(a / b, 3) if b else None


def prf(m: dict) -> dict:
    return m | {"precision": ratio(m["tp"], m["tp"] + m["fp"]), "recall": ratio(m["tp"], m["tp"] + m["fn"])}


def add(a: dict, b: dict) -> dict:
    return {k: a.get(k, 0) + b.get(k, 0) for k in ("tp", "fp", "fn", "tn", "duplicates") if k in a or k in b}


# ---------- secrets fixture rendering ----------

ALNUM = string.ascii_letters + string.digits


def fake(kind: str, rng: random.Random) -> str:
    pick = lambda chars, n: "".join(rng.choice(chars) for _ in range(n))  # noqa: E731
    return {
        "aws": "AKIA" + pick(string.ascii_uppercase + string.digits, 16),
        "stripe": "sk_" + "live_" + pick(ALNUM, 24),
        "slack": "xoxb-" + pick(string.digits, 11) + "-" + pick(ALNUM, 24),
        "npm": "npm_" + pick(ALNUM, 36),
        "github": "ghp_" + pick(ALNUM, 36),
        "generic": pick(ALNUM, 32),
        "private_key": "-----BEGIN RSA "
        + "PRIVATE KEY-----\n"
        + "\n".join(pick(ALNUM + "+/", 64) for _ in range(4))
        + "\n-----END RSA PRIVATE KEY-----",
    }[kind]


def render_templates(project: Path, rng: random.Random) -> set[tuple[str, int]]:
    """Fill *.tmpl files in place (in the temporary copy) and return the (file, line) of each secret."""
    truth = set()
    for tmpl in sorted(project.rglob("*.tmpl")):
        out = tmpl.with_suffix("")
        rel = out.relative_to(project).as_posix()
        lines = []
        for n, line in enumerate(tmpl.read_text().splitlines(), 1):
            if MARKER.search(line):
                truth.add((rel, n))
                line = MARKER.sub(lambda m: fake(m.group(1), rng), line)
            lines.append(line)
        out.write_text("\n".join(lines) + "\n")
        tmpl.unlink()
    return truth


# ---------- main ----------


def evaluate_project(src: Path, work: Path, rng: random.Random) -> dict:
    expected = tomllib.loads((src / "expected.toml").read_text())
    project = work / src.name
    shutil.copytree(src, project, ignore=shutil.ignore_patterns("expected.toml"))
    secret_truth = render_templates(project, rng)

    packages = [(eco, norm(eco, name), ver) for eco, name, ver in expected["packages"]]
    truth = {p: alias_groups(osv_query(p[0], p[1], p[2])) for p in packages}
    truth = {p: g for p, g in truth.items() if g}

    scg, scg_secs = run_scg(project, work / "scg-cache")
    result = {
        "name": src.name,
        # unseen = added for this version, after its fixes: the fair test of them
        "unseen": expected.get("added_in") == version("supply-chain-guard"),
        "description": expected["description"],
        "packages": len(packages),
        "advisories": sum(len(g) for g in truth.values()),
        "scg_seconds": round(scg_secs, 2),
        "scg_status": scg["status"],
    }
    result["scg"] = prf(detection(truth, scg_reported(scg)))

    py_truth = {p: g for p, g in truth.items() if p[0] == "PyPI"}
    reqs = project / "requirements.txt"
    if reqs.is_file():
        pa, secs = run_pip_audit(reqs, work / "pa-cache")
        result["pip_audit_native"] = prf(detection(py_truth, pip_audit_reported(pa))) | {
            "seconds": round(secs, 2)
        }
    else:
        result["pip_audit_native"] = (
            None  # pip-audit cannot read poetry.lock or package-lock.json without installing
        )
    flat = [p for p in packages if p[0] == "PyPI"]
    if flat:
        flat_file = work / f"{src.name}-flat.txt"
        flat_file.write_text("".join(f"{n}=={v}\n" for _, n, v in flat))
        pa, secs = run_pip_audit(flat_file, work / "pa-cache")
        result["pip_audit_flat"] = prf(detection(py_truth, pip_audit_reported(pa))) | {
            "seconds": round(secs, 2)
        }
        # scg on the same PyPI-only truth, for a like-for-like row
        result["scg_python"] = prf(
            detection(py_truth, {k: v for k, v in scg_reported(scg).items() if k[0] == "PyPI"})
        )
    else:
        result["pip_audit_flat"] = result["scg_python"] = None

    # Reachability: one row per finding (Python or npm) whose package has a hand label.
    raw_labels = expected.get("reachability", {})
    functions = expected.get("functions", {})
    rows = []
    for f in scg["findings"]:
        labels = {norm(f["ecosystem"], k): v for k, v in raw_labels.items()}
        if norm(f["ecosystem"], f["name"]) in labels:
            rows.append(
                {
                    "package": f["name"],
                    "id": f["id"],
                    "truth": labels[norm(f["ecosystem"], f["name"])],
                    "label": f["reachability"]["status"],
                    "reason": f["reachability"]["reason"],
                    "priority": f["score"]["priority"],
                    "function_truth": functions.get(f["id"], "unlabelled"),
                }
            )
    result["reachability"] = rows

    # Suspicious packages: name-based signals against the planted set.
    planted = set(expected.get("suspicious", {}).get("packages", []))
    flagged = {s["name"] for s in scg["suspicious"] if s["kind"] in NAME_SIGNALS and s["severity"] != "low"}
    names = {n for _, n, _ in packages}
    result["suspicious"] = {
        "tp": len(flagged & planted),
        "fp": len(flagged - planted),
        "fn": len(planted - flagged),
        "tn": len(names - planted - flagged),
        "false_positives": sorted(flagged - planted),
        "missed": sorted(planted - flagged),
        "other_signals": sorted(
            f"{s['name']}: {s['kind']} ({s['severity']})"
            for s in scg["suspicious"]
            if s["kind"] not in NAME_SIGNALS or s["severity"] == "low"
        ),
    }

    found = {(s["file"], s["line"]) for s in scg["secrets"]}
    result["secrets"] = {
        "tp": len(found & secret_truth),
        "fp": len(found - secret_truth),
        "fn": len(secret_truth - found),
        "false_positives": sorted(f"{f}:{n}" for f, n in found - secret_truth),
        "missed": sorted(f"{f}:{n}" for f, n in secret_truth - found),
    }
    return result


def function_level(row: dict) -> bool:
    """The package is imported and the advisory names functions the code was not seen calling."""
    return row["reason"].startswith(("imported, but", "no direct use of", "reaches "))


def package_verdicts(projects: list[dict]) -> list[dict]:
    """One verdict per (project, package): did the tool see the package as used by the app?"""
    out = []
    for p in projects:
        per: dict[str, list[dict]] = {}
        for row in p["reachability"]:
            per.setdefault(row["package"], []).append(row)
        for pkg, rows in sorted(per.items()):
            labels = {r["label"] for r in rows}
            if "reachable" in labels or any(function_level(r) for r in rows):
                verdict = "imported"
            else:
                verdict = "unknown" if "unknown" in labels else "not imported"
            out.append(
                {
                    "project": p["name"],
                    "package": pkg,
                    "truth": rows[0]["truth"],
                    "verdict": verdict,
                    "findings": len(rows),
                }
            )
    return out


def package_confusion(verdicts: list[dict]) -> dict:
    """Positive = kept in view (imported or unknown); negative = dismissed (not imported)."""
    m = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for v in verdicts:
        kept = v["verdict"] != "not imported"
        used = v["truth"] == "used"
        m["tp" if kept and used else "fp" if kept else "fn" if used else "tn"] += 1
    return m


def group_metrics(projects: list[dict]) -> dict:
    verdicts = package_verdicts(projects)
    reach = package_confusion(verdicts)
    reach |= {"recall": ratio(reach["tp"], reach["tp"] + reach["fn"]), "packages": verdicts}
    # every hand-labelled advisory counts, whatever the tool said, so wrong "reachable" claims are scored too
    rows = [
        r
        for p in projects
        for r in p["reachability"]
        if function_level(r) or r["function_truth"] != "unlabelled"
    ]
    cells = {"dismissed_correct": 0, "dismissed_wrong": 0, "kept_reachable": 0, "kept_noise": 0}
    other = {"unclear": 0, "unlabelled": 0}
    wrong = []
    for r in rows:
        t = r["function_truth"]
        if t in other:
            other[t] += 1
            continue
        kept, reachable = r["label"] != "not_found", t == "reachable"
        if kept:
            cells["kept_reachable" if reachable else "kept_noise"] += 1
        else:
            cells["dismissed_wrong" if reachable else "dismissed_correct"] += 1
            if reachable:
                wrong.append(f"{r['package']} {r['id']}")
    reach["functions"] = cells | other | {"total": len(rows), "wrongly_dismissed": sorted(wrong)}
    return {
        "projects": [p["name"] for p in projects],
        "reachability": reach,
        "suspicious": prf({k: sum(p["suspicious"][k] for p in projects) for k in ("tp", "fp", "fn", "tn")}),
        "secrets": prf({k: sum(p["secrets"][k] for p in projects) for k in ("tp", "fp", "fn")}),
    }


def fmt(x) -> str:
    return "n/a" if x is None else f"{x:.2f}" if isinstance(x, float) else str(x)


def group_markdown(n: int, title: str, g: dict, P: list[dict]) -> list[str]:
    r, s, k = g["reachability"], g["suspicious"], g["secrets"]
    fd = r["functions"]
    out = [
        "",
        f"## {n}. {title}",
        "",
        f"Projects: {', '.join(g['projects'])}.",
        "",
        "### Reachability: is the package used at all? (one row per package with findings)",
        "",
        "Truth is a hand label: used by the app's own code, directly or through another package. "
        '"Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.',
        "",
        "| | Truth: used | Truth: unused |",
        "|---|---|---|",
        f"| Kept in view | {r['tp']} (correct) | {r['fp']} (noise) |",
        f"| Dismissed | {r['fn']} (**missed**) | {r['tn']} (correct) |",
        "",
        f"Recall on used packages: {fmt(r['recall'])}.",
        "",
        "| Project | Package | Truth | Tool | Findings |",
        "|---|---|---|---|---|",
        *[
            f"| {v['project']} | {v['package']} | {v['truth']} | {v['verdict']} | {v['findings']} |"
            for v in r["packages"]
        ],
        "",
        "### Reachability: advisories that name a function (hand-labelled per advisory)",
        "",
        f"{fd['total']} findings. Each was judged by hand from the advisory summary (one annotator, labels in "
        "each project's expected.toml):",
        "",
        "| | Truth: reachable | Truth: not reachable |",
        "|---|---|---|",
        f"| Kept in view (reachable or unknown) | {fd['kept_reachable']} (correct) | {fd['kept_noise']} (noise) |",
        f"| Dismissed (not_found) | {fd['dismissed_wrong']} (**wrong**) | {fd['dismissed_correct']} (correct) |",
        "",
        f"Unclear: {fd['unclear']}. Not labelled yet (new advisories): {fd['unlabelled']}. "
        f"Wrongly dismissed: {', '.join(fd['wrongly_dismissed']) or 'none'}.",
        "",
        "### Suspicious packages",
        "",
        "Scored: typosquat and not-on-registry signals of medium or high severity, against names planted on purpose.",
        "",
        f"Planted found {s['tp']}, missed {s['fn']}, false alarms {s['fp']}, legitimate packages left alone {s['tn']}. "
        f"Precision {fmt(s['precision'])}, recall {fmt(s['recall'])}.",
        "",
    ]
    for p in P:
        x = p["suspicious"]
        if x["false_positives"] or x["missed"] or x["other_signals"]:
            out.append(
                f"- **{p['name']}**: false alarms {x['false_positives'] or 'none'}; missed {x['missed'] or 'none'}; "
                f"other signals (not scored) {x['other_signals'] or 'none'}"
            )
    out += [
        "",
        "### Secrets",
        "",
        f"Planted found {k['tp']}, missed {k['fn']}, false alarms on decoys {k['fp']}. "
        f"Precision {fmt(k['precision'])}, recall {fmt(k['recall'])}.",
        "",
    ]
    for p in P:
        x = p["secrets"]
        if x["false_positives"] or x["missed"]:
            out.append(
                f"- **{p['name']}**: false alarms {x['false_positives'] or 'none'}; missed {x['missed'] or 'none'}"
            )
    return out


def write_markdown(results: dict) -> str:
    P = results["projects"]
    t = results["totals"]
    out = [
        "# Evaluation results (generated)",
        "",
        f"Generated {results['generated_at']} by `eval/run_eval.py`. Supply Chain Guard {results['versions']['scg']}, "
        f"pip-audit {results['versions']['pip_audit']}, Python {results['versions']['python']}. "
        "Vulnerability data comes from OSV at run time, so numbers change as advisories are published.",
        "",
        "## 1. Vulnerability detection",
        "",
        "Ground truth: every advisory OSV returns for the packages listed by hand in each project, aliases merged.",
        "",
        "| Project | Advisories | scg found | scg missed | scg extra | pip-audit (own input) found / missed | pip-audit (flattened list) found / missed |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in P:
        native = p["pip_audit_native"]
        flat = p["pip_audit_flat"]
        out.append(
            f"| {p['name']} | {p['advisories']} | {p['scg']['tp']} | {p['scg']['fn']} | {p['scg']['fp']} | "
            + (f"{native['tp']} / {native['fn']}" if native else "cannot read this format")
            + " | "
            + (f"{flat['tp']} / {flat['fn']}" if flat else "n/a (npm)")
            + " |"
        )
    out += [
        "",
        "| Totals | Precision | Recall | Duplicates reported |",
        "|---|---|---|---|",
        f"| scg, all ecosystems | {fmt(t['scg']['precision'])} | {fmt(t['scg']['recall'])} | {t['scg']['duplicates']} |",
        f"| scg, Python only | {fmt(t['scg_python']['precision'])} | {fmt(t['scg_python']['recall'])} | {t['scg_python']['duplicates']} |",
        f"| pip-audit on each project's own files (Python advisories) | {fmt(t['pip_audit_native']['precision'])} | {fmt(t['pip_audit_native']['recall'])} | {t['pip_audit_native']['duplicates']} |",
        f"| pip-audit on a flattened, fully pinned list | {fmt(t['pip_audit_flat']['precision'])} | {fmt(t['pip_audit_flat']['recall'])} | {t['pip_audit_flat']['duplicates']} |",
        "",
    ]
    for p in P:
        for tool in ("scg", "pip_audit_native", "pip_audit_flat"):
            m = p.get(tool)
            if m and (m["misses"] or m["extras"]):
                out.append(
                    f"- **{p['name']} / {tool}**: missed {m['misses'] or 'none'}; extra {m['extras'] or 'none'}"
                )
    titles = {
        "original": f"Earlier projects (the {results['versions']['scg']} fixes were designed while looking at these: optimistic)",
        "unseen": f"Projects added for {results['versions']['scg']} (after its fixes, labels written first: the fair test)",
    }
    n = 1
    for name, g in results["groups"].items():
        if g["projects"]:
            n += 1
            out += group_markdown(n, titles[name], g, [p for p in P if p["name"] in g["projects"]])
    out += [
        "",
        f"## {n + 1}. Run time (cold cache, includes network)",
        "",
        "| Project | scg | pip-audit (own input) |",
        "|---|---|---|",
    ]
    for p in P:
        n = p["pip_audit_native"]
        out.append(f"| {p['name']} | {p['scg_seconds']} s | {str(n['seconds']) + ' s' if n else 'n/a'} |")
    return "\n".join(out) + "\n"


def main() -> None:
    rng = random.Random(20261227)  # fixed seed: the same fake secrets every run
    with tempfile.TemporaryDirectory(prefix="scg-eval-") as tmp:
        work = Path(tmp)
        projects = [evaluate_project(p, work, rng) for p in sorted(PROJECTS.iterdir()) if p.is_dir()]

    totals = {}
    for tool in ("scg", "scg_python", "pip_audit_native", "pip_audit_flat"):
        acc = {"tp": 0, "fp": 0, "fn": 0, "duplicates": 0}
        for p in projects:
            if p.get(tool):
                acc = add(acc, p[tool])
        totals[tool] = prf(acc)
    groups = {
        name: group_metrics([p for p in projects if p["unseen"] == unseen])
        for name, unseen in (("original", False), ("unseen", True))
    }

    results = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "versions": {
            "scg": version("supply-chain-guard"),
            "pip_audit": version("pip-audit"),
            "python": sys.version.split()[0],
        },
        "projects": projects,
        "totals": totals,
        "groups": groups,
    }
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results" / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (ROOT / "RESULTS.md").write_text(write_markdown(results))
    print(write_markdown(results))


if __name__ == "__main__":
    main()
