# Supply Chain Guard

[![CI](https://github.com/banana892/supply-chain-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/banana892/supply-chain-guard/actions/workflows/ci.yml)

A dependency checker for pull requests. It reads a project's Python and npm dependencies, finds known
vulnerabilities, checks whether your code actually uses the vulnerable package, ranks what it finds and
explains each score. It also flags suspicious packages and leaked secrets. It runs as a CLI (`scg`) or as a
GitHub Action, and **never installs or runs the packages it scans**.

![Terminal output: ranked findings with reachability and score explanations, a masked secret, an ignored advisory and the policy result](docs/screenshots/terminal.png)

## What it does

| Feature | Details |
|---|---|
| **Reads dependencies** | `requirements.txt` (with `-r` includes), `pyproject.toml` (PEP 621, PEP 735, Poetry), `poetry.lock`, `package-lock.json` v1–v3. Indirect dependencies are read wherever a lockfile lists them. |
| **Known vulnerabilities** | [OSV.dev](https://osv.dev) batch API with a local cache. GHSA, PYSEC and CVE aliases are merged into one finding. If OSV can't be reached, the result is **"incomplete"** (exit code 3), never "clean". |
| **Reachability (Python)** | Parses your code with `ast`, without importing it. Labels each finding **reachable**, **unknown** or **not_found**. Uses PyPI dependency lists to spot packages used only through other packages. "not_found" is never treated as safe: it lowers the score but the finding stays in the report. |
| **Ranking** | Score = severity + reachability + fix available, giving P1–P4. Every score comes with its breakdown, e.g. `CRITICAL +50 \| function used +40 \| fix available +10`. |
| **Suspicious packages** | Typosquats (one edit away, or a prefix/suffix like `requests-py`) of the top 1000 packages, packages under 30 days old, install scripts, and names missing from the registry (dependency confusion). |
| **Secrets** | 8 token formats plus a generic rule (`api_key = "..."` with high entropy). Values are **always masked** (`sk_l********`) in every output. |
| **Reports** | Terminal, JSON, CycloneDX 1.6 SBOM, SARIF 2.1.0 (GitHub code scanning), HTML, Markdown. The SBOM and SARIF are checked against the official schemas in the tests. |
| **PR mode** | `--base-ref main` scans the base commit too, using `git archive` without a checkout, and reports **only the issues the PR adds**. |
| **Policy** | `scg-policy.toml` decides what fails the build. Every ignore needs a reason and an expiry date at most a year ahead. An expired ignore fails the build. |

## Quick start

```sh
git clone https://github.com/banana892/supply-chain-guard
cd supply-chain-guard
python -m venv .venv && . .venv/bin/activate
pip install -e .

scg scan path/to/project                       # terminal report
scg scan . --html report.html --sarif scg.sarif --sbom sbom.json
scg scan . --base-ref origin/main              # only what this branch adds
scg deps .                                     # just list the dependencies found
```

Exit codes: `0` pass · `1` policy violation · `2` usage or policy-file error · `3` scan incomplete.

The HTML report is a single file with no JavaScript, and everything in it is escaped:

![HTML report: policy banner, summary cards and the vulnerability table with reachability and fixes](docs/screenshots/html-report.png)

## GitHub Action

```yaml
# .github/workflows/dependencies.yml
name: Dependencies
on: [pull_request]
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only for the SARIF upload
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: banana892/supply-chain-guard@<commit-sha> # v0.1.0
```

On a pull request it compares against the base commit automatically ([example: test PR #1](https://github.com/banana892/supply-chain-guard/pull/1), where only the newly added pyyaml advisories were reported). It uploads SARIF to code scanning,
writes a summary table to the job page and attaches all reports as an artifact. The inputs are `path`,
`policy`, `base-ref`, `registry`, `upload-sarif` and `python-version`. See [action.yml](action.yml).

How the workflows themselves are secured. `tests/test_workflows.py` checks all of these on every run, and
[zizmor](https://github.com/zizmorcore/zizmor) audits the workflows in CI:
- every third-party action is pinned to a full commit SHA;
- `permissions: {}` at the top, and each job asks only for what it needs;
- no `pull_request_target` or `workflow_run`;
- no `${{ }}` inside `run:` scripts, since values go through `env:` (this prevents script injection);
- `persist-credentials: false` on checkout;
- the Action installs only `packaging`, from a hash-pinned wheel (`--require-hashes --only-binary=:all:`).

## Policy file

```toml
# scg-policy.toml (read from the scanned folder, or pass --policy)
[fail_on]
min_priority = "P2"          # P1 and P2 vulnerabilities fail ("none" = never)
min_severity = "LOW"
reachability = ["reachable", "unknown", "not_found"]
secrets = true
suspicious = "medium"
incomplete = true            # an incomplete scan fails
unpinned = false

[scan]
exclude = ["tests/fixtures"] # listed in every report, never silently skipped

[[ignore]]
id = "GHSA-xxxx-xxxx-xxxx"   # or a CVE alias
reason = "Only used with trusted URLs; upgrade tracked in #42"
expires = 2027-03-31

[[ignore]]
secret = "<fingerprint>"     # 16 hex characters from the report; the secret itself never goes here
reason = "Revoked test key, history rewrite scheduled"
expires = 2027-01-31
```

Unknown keys are errors, so a typo can't silently turn a check off. Ignores that no longer match anything are
reported, so they can be removed.

## How it works

```
manifests ──► parsers ──► dependency list ──┬─► OSV (cached) ──► findings ──► reachability (ast) ──► score
                                            ├─► name checks + PyPI/npm metadata ──► suspicious signals
project files ──────────────────────────────┴─► secret rules ──► masked secrets
                                                     │
                              policy + PR-mode filter ◄┘ ──► terminal / JSON / SBOM / SARIF / HTML / Markdown
```

| Module | Role |
|---|---|
| `parsers/` | One parser per file format. Each returns `Dependency(name, version, ecosystem, direct, ...)`. |
| `discover.py` | Walks the project once (skips `node_modules`, `.venv` and excluded paths) and merges duplicate dependencies. |
| `osv.py`, `net.py`, `cache.py` | OSV batch queries with paging and retries. Advisory details are re-fetched only when OSV's `modified` time changes. |
| `reachability.py` | Indexes imports and attribute uses. Maps package names to import names (installed metadata, a table, then a guess). Reads function names from the advisory text. |
| `scoring.py` | Its own CVSS 3.1 calculator (GitHub's severity label is preferred when present), the score and its explanation. |
| `suspicious.py`, `secret_scan.py` | Name similarity against bundled top-5000 lists. Registry metadata. Secret rules with entropy and placeholder filters. |
| `reports.py`, `policy.py`, `prmode.py` | Output formats, policy evaluation, base-commit comparison. |

Only one runtime dependency: [`packaging`](https://pypi.org/project/packaging/).

## Evaluation

I ran it on hand-labelled test projects and compared it with pip-audit 2.10.1. Version 0.1.0's evaluation
found three weaknesses. Version 0.2.0 fixes them, and was tested on a project added *after* the fixes. The
full write-up, including what the numbers can't show, is in **[EVALUATION.md](EVALUATION.md)**.

| | Result |
|---|---|
| Vulnerabilities (ground truth: OSV) | 385 / 385 found, 0 extra. pip-audit found the same on the formats it can read, but can't read `poetry.lock` or npm lockfiles without installing, and showed most advisories twice. |
| Reachability: is the package used? | Unseen project: 5 of 6 kept (miss: an optional-extra dependency). Original projects: 9 of 11, up from 8 (Flask 0.12.2 has no dependency list on PyPI). |
| Reachability: is the named function called? | Wrong dismissals 11 → 3 on the original projects, 0 on the unseen one. The cost: more unreachable findings kept as "unknown" (18 on the original projects). |
| Suspicious packages | 6 / 6 planted names found, 1 false alarm (`elasticsearch8`). |
| Secrets | 10 / 10 found, 0 false alarms (was 1 in 0.1.0). |

## Limitations

- **Reachability is static and Python-only.** It sees imports and direct calls in your own code. It can't see
  calls made inside libraries (except a small table of dispatching calls like Pillow's `Image.open`), dynamic
  dispatch, or anything in npm projects. "not_found" means "not seen", which
  is why it lowers a score instead of hiding the finding.
- **Function names come from advisory text.** OSV's PyPI records rarely list affected functions, so the names
  are read from the summary and details, which can be noisy.
- **Unpinned requirements are not looked up** (`requests>=2`), because the installed version is unknown. They
  are listed as "not checked" (`unpinned = true` makes them fail).
- **The typosquat check compares against the top 1000 names.** A squat of a less popular package won't be
  flagged.
- **The secret scanner uses patterns**, so it misses formats it doesn't know, and it scans files, not git history.
- **PR mode compares findings, not code paths.** A finding counts as new if the base commit doesn't have it, or
  if it only breaks the policy now (for example, the PR starts calling a vulnerable function). Packages that were
  not checked are always shown, because they describe how complete the scan is.

## Development

```sh
pip install -e ".[dev]"
pytest -q                 # 190 tests, offline (SCG_LIVE=1 adds a live OSV test)
ruff check . && ruff format --check .
pip install -e ".[eval]" && python eval/run_eval.py   # evaluation, needs network
```

All test data is fake. Test secrets are built by joining strings, so the repository never contains a full
token-shaped value. The evaluation's typosquats are names only, and nothing scanned is ever installed.

## License

MIT
