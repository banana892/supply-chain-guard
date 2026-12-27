# Evaluation results (generated)

Generated 2026-12-27 17:44 UTC by `eval/run_eval.py`. Supply Chain Guard 0.4.0, pip-audit 2.10.1, Python 3.15.3. Vulnerability data comes from OSV at run time, so numbers change as advisories are published.

## 1. Vulnerability detection

Ground truth: every advisory OSV returns for the packages listed by hand in each project, aliases merged.

| Project | Advisories | scg found | scg missed | scg extra | pip-audit (own input) found / missed | pip-audit (flattened list) found / missed |
|---|---|---|---|---|---|---|
| fastapi-upload | 79 | 79 | 0 | 0 | 79 / 0 | 79 / 0 |
| flask-app | 115 | 115 | 0 | 0 | 115 / 0 | 115 / 0 |
| js-tools | 38 | 38 | 0 | 0 | cannot read this format | n/a (npm) |
| npm-web | 19 | 19 | 0 | 0 | cannot read this format | n/a (npm) |
| poetry-service | 68 | 68 | 0 | 0 | cannot read this format | 68 / 0 |
| requests-client | 36 | 36 | 0 | 0 | 36 / 0 | 36 / 0 |
| secrets-squats | 9 | 9 | 0 | 0 | 9 / 0 | 9 / 0 |
| tricky-reach | 95 | 95 | 0 | 0 | 95 / 0 | 95 / 0 |

| Totals | Precision | Recall | Duplicates reported |
|---|---|---|---|
| scg, all ecosystems | 1.00 | 1.00 | 0 |
| scg, Python only | 1.00 | 1.00 | 0 |
| pip-audit on each project's own files (Python advisories) | 1.00 | 1.00 | 261 |
| pip-audit on a flattened, fully pinned list | 1.00 | 1.00 | 305 |


## 2. Earlier projects (the 0.4.0 fixes were designed while looking at these: optimistic)

Projects: fastapi-upload, flask-app, npm-web, poetry-service, requests-client, secrets-squats, tricky-reach.

### Reachability: is the package used at all? (one row per package with findings)

Truth is a hand label: used by the app's own code, directly or through another package. "Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.

| | Truth: used | Truth: unused |
|---|---|---|
| Kept in view | 25 (correct) | 7 (noise) |
| Dismissed | 0 (**missed**) | 1 (correct) |

Recall on used packages: 1.00.

| Project | Package | Truth | Tool | Findings |
|---|---|---|---|---|
| fastapi-upload | fastapi | used | imported | 2 |
| fastapi-upload | h11 | used | unknown | 1 |
| fastapi-upload | pillow | used | imported | 56 |
| fastapi-upload | pydantic | used | unknown | 2 |
| fastapi-upload | python-multipart | used | unknown | 9 |
| fastapi-upload | starlette | used | unknown | 9 |
| flask-app | flask | used | imported | 4 |
| flask-app | jinja2 | used | unknown | 6 |
| flask-app | pillow | unused | not imported | 73 |
| flask-app | pyyaml | used | imported | 2 |
| flask-app | requests | used | imported | 5 |
| flask-app | urllib3 | used | unknown | 13 |
| flask-app | werkzeug | used | unknown | 12 |
| npm-web | body-parser | used | unknown | 3 |
| npm-web | express | used | imported | 2 |
| npm-web | lodahs | unused | imported | 2 |
| npm-web | lodash | used | imported | 5 |
| npm-web | minimist | unused | unknown | 4 |
| npm-web | qs | used | unknown | 3 |
| poetry-service | cryptography | used | imported | 14 |
| poetry-service | django | used | imported | 44 |
| poetry-service | sqlparse | unused | unknown | 10 |
| requests-client | certifi | used | unknown | 4 |
| requests-client | cryptography | unused | unknown | 13 |
| requests-client | idna | used | unknown | 2 |
| requests-client | pyopenssl | unused | unknown | 1 |
| requests-client | requests | used | imported | 4 |
| requests-client | urllib3 | used | unknown | 12 |
| tricky-reach | lxml | unused | unknown | 4 |
| tricky-reach | pillow | used | imported | 73 |
| tricky-reach | python-jose | used | imported | 3 |
| tricky-reach | pyyaml | unused | unknown | 2 |
| tricky-reach | urllib3 | used | unknown | 13 |

### Reachability: advisories that name a function (hand-labelled per advisory)

92 findings. Each was judged by hand from the advisory summary (one annotator, labels in each project's expected.toml):

| | Truth: reachable | Truth: not reachable |
|---|---|---|
| Kept in view (reachable or unknown) | 21 (correct) | 34 (noise) |
| Dismissed (not_found) | 0 (**wrong**) | 26 (correct) |

Unclear: 11. Not labelled yet (new advisories): 0. Wrongly dismissed: none.

### Suspicious packages

Scored: typosquat and not-on-registry signals of medium or high severity, against names planted on purpose.

Planted found 6, missed 0, false alarms 0, legitimate packages left alone 48. Precision 1.00, recall 1.00.

- **npm-web**: false alarms none; missed none; other signals (not scored) ['lodahs: install_script (medium)']
- **requests-client**: false alarms none; missed none; other signals (not scored) ['elasticsearch7: typosquat (low)']
- **secrets-squats**: false alarms none; missed none; other signals (not scored) ['elasticsearch8: typosquat (low)']

### Secrets

Planted found 12, missed 0, false alarms on decoys 1. Precision 0.92, recall 1.00.

- **requests-client**: false alarms ['app/settings.py:6']; missed none

## 3. Projects added for 0.4.0 (after its fixes, labels written first: the fair test)

Projects: js-tools.

### Reachability: is the package used at all? (one row per package with findings)

Truth is a hand label: used by the app's own code, directly or through another package. "Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.

| | Truth: used | Truth: unused |
|---|---|---|
| Kept in view | 4 (correct) | 0 (noise) |
| Dismissed | 0 (**missed**) | 1 (correct) |

Recall on used packages: 1.00.

| Project | Package | Truth | Tool | Findings |
|---|---|---|---|---|
| js-tools | axios | used | imported | 26 |
| js-tools | follow-redirects | used | unknown | 5 |
| js-tools | lodash | used | imported | 4 |
| js-tools | minimist | used | imported | 1 |
| js-tools | moment | unused | not imported | 2 |

### Reachability: advisories that name a function (hand-labelled per advisory)

19 findings. Each was judged by hand from the advisory summary (one annotator, labels in each project's expected.toml):

| | Truth: reachable | Truth: not reachable |
|---|---|---|
| Kept in view (reachable or unknown) | 1 (correct) | 2 (noise) |
| Dismissed (not_found) | 1 (**wrong**) | 3 (correct) |

Unclear: 0. Not labelled yet (new advisories): 12. Wrongly dismissed: minimist GHSA-xvch-5gv4-984h.

### Suspicious packages

Scored: typosquat and not-on-registry signals of medium or high severity, against names planted on purpose.

Planted found 0, missed 0, false alarms 1, legitimate packages left alone 5. Precision 0.00, recall n/a.

- **js-tools**: false alarms ['jest-fake-helper']; missed none; other signals (not scored) none

### Secrets

Planted found 0, missed 0, false alarms on decoys 0. Precision n/a, recall n/a.


## 4. Run time (cold cache, includes network)

| Project | scg | pip-audit (own input) |
|---|---|---|
| fastapi-upload | 15.63 s | 6.46 s |
| flask-app | 27.31 s | 7.34 s |
| js-tools | 5.15 s | n/a |
| npm-web | 2.93 s | n/a |
| poetry-service | 11.92 s | n/a |
| requests-client | 4.08 s | 5.15 s |
| secrets-squats | 6.74 s | 6.75 s |
| tricky-reach | 4.32 s | 5.29 s |
