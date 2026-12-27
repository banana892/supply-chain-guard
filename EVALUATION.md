# Evaluation

Two rounds, both run on 2026-12-27 with pip-audit 2.10.1 (Python 3.15.3):

1. **0.1.0**: the first evaluation, which found three weaknesses (sections below "The projects").
2. **0.2.0**: fixes for them, tested on the original projects *and* on a new project the fixes had never
   seen ([jump to it](#version-020-fixing-the-weaknesses)).

Generated numbers: [eval/RESULTS.md](eval/RESULTS.md) (0.2.0) and [eval/RESULTS-0.1.0.md](eval/RESULTS-0.1.0.md),
with raw data in [eval/results/](eval/results/). To reproduce (needs network):

```sh
pip install -e ".[dev,eval]"
python eval/run_eval.py
```

## Read this first: what these numbers can and cannot show

- **Small and hand-made.** Five projects (six from 0.2.0), 39 packages (47), 306 advisories (385). I wrote the projects myself and I also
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
| fastapi-upload (0.2.0) | Added after the fixes, as a fair test: framework packages used only through FastAPI/uvicorn, Pillow opened from uploads, new secret decoys |

## Results (0.1.0)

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

## Version 0.2.0: fixing the weaknesses

### What changed

1. **Packages used through other packages.** The tool now reads each pinned package's dependency list
   from PyPI (cached for good, since a release's metadata never changes). A package your code never imports,
   but which another of your dependencies requires, is labelled **unknown** ("not imported by your code, but
   fastapi requires it"), not **not_found**.
2. **Functions that dispatch internally.** If your code calls a function that runs code chosen by its input
   (so far only Pillow's `Image.open`, which picks a decoder from the file), function-level findings for that
   package become **unknown** instead of **not_found**. I first tried to pick out decoder advisories from their
   text, but on the 28 labelled Pillow advisories that matched 8 of 8 reachable ones and also 14 of 18
   unreachable ones, so I dropped it. The rule that shipped makes no guess.
3. **Secrets.** The generic rule skips values that look like variable names (`GITHUB_TOKEN_VALUE`).

### Fair test first: a project added after the fixes

`fastapi-upload` is a FastAPI service that opens uploaded images with Pillow and saves them as PNG, plus new
secret decoys. I wrote its labels, including the misses I expected, before running the fixed tool.

| Check | Result |
|---|---|
| Used packages kept in view | 5 of 6. starlette and pydantic (required by FastAPI) and h11 (required by uvicorn) correctly got "unknown". **python-multipart was missed, as predicted**: FastAPI lists it only as an optional extra, and extras are ignored. |
| Pillow advisories, function level (17 clear-cut) | All 6 reachable ones kept, 0 wrongly dismissed. **The cost: all 11 unreachable ones were kept too**, so the tool dismissed nothing for Pillow. |
| Secrets | 3 of 3 found, 0 false alarms on 8 decoys (2 of them variable-name values). |
| Suspicious packages | 0 false alarms on 8 legitimate packages. |

This is one small project. It shows the fixes work on code they weren't tuned on, but it can't give
reliable rates.

### Original projects (optimistic, because the fixes were designed while looking at them)

| | 0.1.0 | 0.2.0 |
|---|---|---|
| Used packages kept in view | 8 of 11 | 9 of 11 |
| Function level: reachable findings wrongly dismissed | 11 | 3 |
| Function level: unreachable findings correctly dismissed | 41 | 23 |
| Function level: unreachable findings kept as noise | 0 | 18 |
| Secret false alarms | 1 | 0 |
| Suspicious-package false alarms | 1 (`elasticsearch8`) | 1 (not addressed) |

Two misses remain:
- **werkzeug and jinja2 in flask-app.** Flask 0.12.2 has no dependency list on PyPI at all (old releases
  often don't), so fix 1 can't see that Flask needs them. The scan now says so in a note, without guessing.
  PyPI reports "no list" the same way for packages that really have no dependencies (Pillow, PyYAML), so
  the tool can't tell the two cases apart.
- **3 function-level dismissals** (Django header parsing, Fernet using `Cipher.update`, requests'
  `extract_zipped_paths`). These are internal calls in libraries that aren't in the dispatch table.

### What it means for the build (default policy: fail on P2 and above)

| | 0.1.0 | 0.2.0 |
|---|---|---|
| Really-used findings that would **not** fail the build (original projects) | 40 | 21 |
| Unreachable findings that **would** fail the build (original projects) | 4 | 22 |

The tool now leans further toward "keep it in view". That matches its main rule that "not seen" must never
look safe, and the price is more findings to triage. In the unseen project, 10 of 27 really-used findings
that weren't labelled reachable still sit below P2.

### Cost

On a cold cache the scan is slower, because it makes one extra PyPI request per pinned package. flask-app
took 24 s, against 19 s for 0.1.0 (network timing varies between runs). With a warm cache the extra time
is close to zero.

### Next, if I continue

- Read dependency lists from installed metadata (`.venv`) when PyPI has none.
- Add more dispatch entries (for example XML parsers), each backed by an evaluation case.
- Fix the `elasticsearch8` digit-suffix false alarm (allow a digit suffix when the name is itself popular).
