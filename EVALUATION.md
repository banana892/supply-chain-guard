# Evaluation

Run on 2026-12-27 with Supply Chain Guard 0.1.0 and pip-audit 2.10.1 (Python 3.15.3).
The full generated numbers are in [eval/RESULTS.md](eval/RESULTS.md) and
[eval/results/results.json](eval/results/results.json). To reproduce (needs network):

```sh
pip install -e ".[dev,eval]"
python eval/run_eval.py
```

## Read this first: what these numbers can and cannot show

- **Small and hand-made.** Five projects, 39 packages, 306 advisories. I wrote the projects myself and I also
  wrote the tool, so they may be easier for it than real code. Treat the numbers as a sanity check, not a benchmark.
- **The vulnerability ground truth is OSV itself.** Both tools read OSV, so "recall 1.00" means "it found
  everything OSV knows for the packages it read". It does not mean "found every real vulnerability".
  This part of the evaluation mainly tests parsing and lookup.
- **Reachability labels are my own judgement**, one annotator, made from advisory summaries. Unclear cases are
  counted separately and left out of the score.
- **Safe fixtures only.** The projects are text files that are never installed or run. The typosquats are
  names only. The secrets are random fake values, generated at run time from `{{FAKE:...}}` markers, so the
  repository never contains a token-shaped string. Running pip-audit used `--no-deps --disable-pip`, which
  reads the pinned list without installing anything.

## The projects

| Project | What it tests |
|---|---|
| flask-app | requirements.txt; an unsafe `yaml.full_load` call; dependencies used only through Flask |
| poetry-service | pyproject.toml plus poetry.lock; indirect packages exist only in the lockfile |
| npm-web | package-lock.json v3 with nested and hoisted copies; a fake typosquat (`lodahs`) with an install script |
| tricky-reach | aliased import with a different import name (`from PIL import Image as Img`); a plugin loader using `importlib`; a package used only in tests |
| secrets-squats | 5 planted suspicious names among 7 legitimate ones; 7 fake secrets; about a dozen look-alike decoys |

## Results

### Vulnerability detection

| Tool | Input it can read here | Advisories found | Missed | Extra | Duplicate rows shown |
|---|---|---|---|---|---|
| Supply Chain Guard | all 5 projects (306 advisories) | 306 | 0 | 0 | 0 |
| pip-audit, on each project's own files | 3 of 5 (219 Python advisories) | 219 | 0 | 0 | 179 |
| pip-audit, on a hand-flattened pinned list | 4 of 5 (287 Python advisories) | 287 | 0 | 0 | 223 |

What actually differs:
1. **Input formats.** pip-audit cannot read `poetry.lock` or `package-lock.json` without installing (and npm is
   out of scope for it). Supply Chain Guard read every project as-is.
2. **Duplicate rows.** pip-audit 2.10.1 printed most advisories twice, with the same ID both times (checked by
   hand on `pyyaml==5.3`: PYSEC-2020-96 and PYSEC-2021-142 each appear twice). Supply Chain Guard merges GHSA,
   PYSEC and CVE aliases into one row.
3. **Speed.** pip-audit was faster on the large project: 6 s against 19 s on a cold cache for flask-app.
   Supply Chain Guard also fetches each advisory's full record for scoring. A warm cache makes it under a second.

On the advisories both tools could read, detection was identical.

### Reachability (Python)

**Is the package used at all?** (15 packages with findings)

| | Really used | Really unused |
|---|---|---|
| Kept in view (imported or unknown) | 8 | 3 |
| Dismissed (no import seen) | **3** | 1 |

The 3 misses are werkzeug, jinja2 and urllib3 in flask-app. The app never imports them, but Flask and
requests use them on every request. A pinned requirements.txt lists everything as a direct dependency, so the
tool cannot tell that another package pulls them in. In poetry-service, where the lockfile does show this, the
same situation produced "unknown" (correct).

The plugin loader worked as designed: urllib3, loaded through `importlib`, got "unknown", not "not found".
The cost is two "unknown" labels for packages that really are unused (lxml, and pyyaml used only in tests).

**Imported, but the advisory's function was not seen being called** (61 findings)

| Hand judgement | Findings |
|---|---|
| Correctly dismissed | 41 |
| **Wrongly dismissed: the library reaches the function itself** | **11** |
| Unclear (depends on Django settings the project does not have) | 9 |

So 79% of the clear-cut dismissals were right. Most of the wrong ones are Pillow file-format bugs: the app
calls `Image.open(path)`, and Pillow picks the TIFF, EPS, FPX or other decoder from the file's contents. The
advisory names the decoder, which the app never calls directly. The tool's message already says "the library
may still call it internally", and this evaluation shows that happens often.

**Effect on the build.** Every dismissed finding is still listed, but at a lower priority. Of the 42 findings
wrongly dismissed (31 from the missed packages, 11 at function level), 39 ended up at P3, 2 at P2 and 1 at P4.
The default policy fails only on P2 and above, so 40 of them would not fail the build on their own.

### Suspicious packages

All 6 planted names were flagged (`reqeusts`, `urlib3`, `numpyy`, `python-flask`, `acme-billing-internal`,
`lodahs`). There was one false alarm: `elasticsearch8`, a real package, flagged as a digit-suffix variant of
`elasticsearch`. Precision 0.86, recall 1.00. With only 6 planted names, a single miss would move recall to 0.83.

### Secrets

All 7 fake secrets were found. There was one false alarm, on a decoy line in `settings.py` whose quoted value is just an upper-case variable name (`GITHUB_TOKEN_VALUE`):
an all-caps name like this is a variable name, not a value, but the generic rule's entropy check let it through.
Precision 0.88, recall 1.00. Every reported secret was masked.

## What I would change next

1. **Find out which packages others depend on, for requirements.txt.** Read each package's `requires_dist`
   from the PyPI JSON API (cached), so packages that other packages use get "unknown", not "not found". That
   fixes the werkzeug, jinja2 and urllib3 misses.
2. **Treat file-format entry points as reaching every decoder.** If the code calls `Image.open`-style
   functions, a decoder advisory should not be dismissed. This needs a small per-library table.
3. **Skip all-caps identifier values in the generic secret rule.**
4. **Until then**, a team that does not trust `not_found` can set `min_priority = "P3"` under `[fail_on]` in
   its policy file, so these findings fail the build too.

I have not made these changes. They came from this evaluation, so measuring them on the same projects would
give optimistic numbers. They would need new projects to test fairly.
