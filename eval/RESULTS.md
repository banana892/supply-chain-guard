# Evaluation results (generated)

Generated 2026-12-27 12:10 UTC by `eval/run_eval.py`. Supply Chain Guard 0.1.0, pip-audit 2.10.1, Python 3.15.3. Vulnerability data comes from OSV at run time, so numbers change as advisories are published.

## 1. Vulnerability detection

Ground truth: every advisory OSV returns for the packages listed by hand in each project, aliases merged.

| Project | Advisories | scg found | scg missed | scg extra | pip-audit (own input) found / missed | pip-audit (flattened list) found / missed |
|---|---|---|---|---|---|---|
| flask-app | 115 | 115 | 0 | 0 | 115 / 0 | 115 / 0 |
| npm-web | 19 | 19 | 0 | 0 | cannot read this format | n/a (npm) |
| poetry-service | 68 | 68 | 0 | 0 | cannot read this format | 68 / 0 |
| secrets-squats | 9 | 9 | 0 | 0 | 9 / 0 | 9 / 0 |
| tricky-reach | 95 | 95 | 0 | 0 | 95 / 0 | 95 / 0 |

| Totals | Precision | Recall | Duplicates reported |
|---|---|---|---|
| scg, all ecosystems | 1.00 | 1.00 | 0 |
| scg, Python only | 1.00 | 1.00 | 0 |
| pip-audit on each project's own files (Python advisories) | 1.00 | 1.00 | 179 |
| pip-audit on a flattened, fully pinned list | 1.00 | 1.00 | 223 |


## 2. Reachability (Python)

### 2a. Is the package used at all? (one row per package with findings)

Truth is a hand label: used by the app's own code, directly or through another package. "Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.

| | Truth: used | Truth: unused |
|---|---|---|
| Kept in view | 8 (correct) | 3 (noise) |
| Dismissed | 3 (**missed**) | 1 (correct) |

Recall on used packages: 0.73.

| Project | Package | Truth | Tool | Findings |
|---|---|---|---|---|
| flask-app | flask | used | imported | 4 |
| flask-app | jinja2 | used | not imported | 6 |
| flask-app | pillow | unused | not imported | 73 |
| flask-app | pyyaml | used | imported | 2 |
| flask-app | requests | used | imported | 5 |
| flask-app | urllib3 | used | not imported | 13 |
| flask-app | werkzeug | used | not imported | 12 |
| poetry-service | cryptography | used | imported | 14 |
| poetry-service | django | used | imported | 44 |
| poetry-service | sqlparse | unused | unknown | 10 |
| tricky-reach | lxml | unused | unknown | 4 |
| tricky-reach | pillow | used | imported | 73 |
| tricky-reach | python-jose | used | imported | 3 |
| tricky-reach | pyyaml | unused | unknown | 2 |
| tricky-reach | urllib3 | used | unknown | 13 |

### 2b. Imported, but the advisory's function was not seen being called

The tool dismissed 61 findings this way. Each was judged by hand from the advisory summary (one annotator, labels in each project's expected.toml):

- correctly dismissed (not reachable): 41
- **wrongly dismissed (reachable through the library's own code)**: 11
- unclear (depends on settings not in the project): 9
- not labelled yet (new advisories since the labels were written): 0

Share of clear-cut dismissals that were right: 0.79. Wrong ones: cryptography GHSA-rhm9-p9w5-fwm7, django GHSA-76g2-x83x-73r7, pillow GHSA-4558-3h8r-v8xp, pillow GHSA-5x8w-8jj5-q52h, pillow GHSA-62p4-gmf7-7g93, pillow GHSA-9v9v-9qvf-h2hj, pillow GHSA-q45j-58j2-45rg, pillow GHSA-w889-685w-c8fh, pillow GHSA-wqgw-9xfh-qf2g, pillow GHSA-xgh8-jp6q-p5x8, requests GHSA-gc5v-m9x4-r6x2.

## 3. Suspicious packages

Scored: typosquat and not-on-registry signals of medium or high severity, against the names planted on purpose.

Planted found 6, missed 0, false alarms 1, legitimate packages left alone 31. Precision 0.86, recall 1.00.

- **npm-web**: false alarms none; missed none; other signals (not scored) ['lodahs: install_script (medium)']
- **secrets-squats**: false alarms ['elasticsearch8']; missed none; other signals (not scored) none

## 4. Secrets

Planted found 7, missed 0, false alarms on decoys 1. Precision 0.88, recall 1.00.

- **secrets-squats**: false alarms ['config/settings.py:10']; missed none

## 5. Run time (cold cache, includes network)

| Project | scg | pip-audit (own input) |
|---|---|---|
| flask-app | 19.09 s | 6.12 s |
| npm-web | 4.16 s | n/a |
| poetry-service | 12.08 s | n/a |
| secrets-squats | 5.15 s | 7.86 s |
| tricky-reach | 2.96 s | 4.59 s |
