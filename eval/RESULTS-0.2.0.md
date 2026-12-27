# Evaluation results (generated)

Generated 2026-12-27 14:07 UTC by `eval/run_eval.py`. Supply Chain Guard 0.2.0, pip-audit 2.10.1, Python 3.15.3. Vulnerability data comes from OSV at run time, so numbers change as advisories are published.

## 1. Vulnerability detection

Ground truth: every advisory OSV returns for the packages listed by hand in each project, aliases merged.

| Project | Advisories | scg found | scg missed | scg extra | pip-audit (own input) found / missed | pip-audit (flattened list) found / missed |
|---|---|---|---|---|---|---|
| fastapi-upload | 79 | 79 | 0 | 0 | 79 / 0 | 79 / 0 |
| flask-app | 115 | 115 | 0 | 0 | 115 / 0 | 115 / 0 |
| npm-web | 19 | 19 | 0 | 0 | cannot read this format | n/a (npm) |
| poetry-service | 68 | 68 | 0 | 0 | cannot read this format | 68 / 0 |
| secrets-squats | 9 | 9 | 0 | 0 | 9 / 0 | 9 / 0 |
| tricky-reach | 95 | 95 | 0 | 0 | 95 / 0 | 95 / 0 |

| Totals | Precision | Recall | Duplicates reported |
|---|---|---|---|
| scg, all ecosystems | 1.00 | 1.00 | 0 |
| scg, Python only | 1.00 | 1.00 | 0 |
| pip-audit on each project's own files (Python advisories) | 1.00 | 1.00 | 232 |
| pip-audit on a flattened, fully pinned list | 1.00 | 1.00 | 276 |


## 2. Original projects (the 0.2.0 fixes were designed while looking at these: optimistic)

Projects: flask-app, npm-web, poetry-service, secrets-squats, tricky-reach.

### Reachability: is the package used at all? (one row per package with findings)

Truth is a hand label: used by the app's own code, directly or through another package. "Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.

| | Truth: used | Truth: unused |
|---|---|---|
| Kept in view | 9 (correct) | 3 (noise) |
| Dismissed | 2 (**missed**) | 1 (correct) |

Recall on used packages: 0.82.

| Project | Package | Truth | Tool | Findings |
|---|---|---|---|---|
| flask-app | flask | used | imported | 4 |
| flask-app | jinja2 | used | not imported | 6 |
| flask-app | pillow | unused | not imported | 73 |
| flask-app | pyyaml | used | imported | 2 |
| flask-app | requests | used | imported | 5 |
| flask-app | urllib3 | used | unknown | 13 |
| flask-app | werkzeug | used | not imported | 12 |
| poetry-service | cryptography | used | imported | 14 |
| poetry-service | django | used | imported | 44 |
| poetry-service | sqlparse | unused | unknown | 10 |
| tricky-reach | lxml | unused | unknown | 4 |
| tricky-reach | pillow | used | imported | 73 |
| tricky-reach | python-jose | used | imported | 3 |
| tricky-reach | pyyaml | unused | unknown | 2 |
| tricky-reach | urllib3 | used | unknown | 13 |

### Reachability: imported, but the advisory's function was not seen being called

61 findings. Each was judged by hand from the advisory summary (one annotator, labels in each project's expected.toml):

| | Truth: reachable | Truth: not reachable |
|---|---|---|
| Kept in view (unknown) | 8 (correct) | 18 (noise) |
| Dismissed (not_found) | 3 (**wrong**) | 23 (correct) |

Unclear: 9. Not labelled yet (new advisories): 0. Wrongly dismissed: cryptography GHSA-rhm9-p9w5-fwm7, django GHSA-76g2-x83x-73r7, requests GHSA-gc5v-m9x4-r6x2.

### Suspicious packages

Scored: typosquat and not-on-registry signals of medium or high severity, against names planted on purpose.

Planted found 6, missed 0, false alarms 1, legitimate packages left alone 31. Precision 0.86, recall 1.00.

- **npm-web**: false alarms none; missed none; other signals (not scored) ['lodahs: install_script (medium)']
- **secrets-squats**: false alarms ['elasticsearch8']; missed none; other signals (not scored) none

### Secrets

Planted found 7, missed 0, false alarms on decoys 0. Precision 1.00, recall 1.00.


## 3. Unseen projects (added after the fixes, labels written first: the fair test)

Projects: fastapi-upload.

### Reachability: is the package used at all? (one row per package with findings)

Truth is a hand label: used by the app's own code, directly or through another package. "Kept" = the tool said imported or unknown; "dismissed" = not_found because no import was seen.

| | Truth: used | Truth: unused |
|---|---|---|
| Kept in view | 5 (correct) | 0 (noise) |
| Dismissed | 1 (**missed**) | 0 (correct) |

Recall on used packages: 0.83.

| Project | Package | Truth | Tool | Findings |
|---|---|---|---|---|
| fastapi-upload | fastapi | used | imported | 2 |
| fastapi-upload | h11 | used | unknown | 1 |
| fastapi-upload | pillow | used | imported | 56 |
| fastapi-upload | pydantic | used | unknown | 2 |
| fastapi-upload | python-multipart | used | not imported | 9 |
| fastapi-upload | starlette | used | unknown | 9 |

### Reachability: imported, but the advisory's function was not seen being called

19 findings. Each was judged by hand from the advisory summary (one annotator, labels in each project's expected.toml):

| | Truth: reachable | Truth: not reachable |
|---|---|---|
| Kept in view (unknown) | 6 (correct) | 11 (noise) |
| Dismissed (not_found) | 0 (**wrong**) | 0 (correct) |

Unclear: 2. Not labelled yet (new advisories): 0. Wrongly dismissed: none.

### Suspicious packages

Scored: typosquat and not-on-registry signals of medium or high severity, against names planted on purpose.

Planted found 0, missed 0, false alarms 0, legitimate packages left alone 8. Precision n/a, recall n/a.


### Secrets

Planted found 3, missed 0, false alarms on decoys 0. Precision 1.00, recall 1.00.


## 4. Run time (cold cache, includes network)

| Project | scg | pip-audit (own input) |
|---|---|---|
| fastapi-upload | 28.54 s | 6.84 s |
| flask-app | 24.44 s | 6.99 s |
| npm-web | 5.7 s | n/a |
| poetry-service | 21.17 s | n/a |
| secrets-squats | 9.96 s | 6.9 s |
| tricky-reach | 10.16 s | 5.02 s |
