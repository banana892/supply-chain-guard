# Evaluation

Four rounds, all run on 2026-12-27 with pip-audit 2.10.1 (Python 3.15.3). Each round after the first
fixes what the previous one found, and adds a new project (labels written first) as the fair test:

1. **0.1.0**: the first evaluation, which found three weaknesses (sections below "The projects").
2. **0.2.0**: fixes for them ([jump](#version-020-fixing-the-weaknesses)), fair test: `fastapi-upload`.
3. **0.3.0**: fixes for what 0.2.0 still missed ([jump](#version-030-fixing-what-020-still-missed)),
   fair test: `requests-client`.
4. **0.4.0**: JavaScript/TypeScript reachability ([jump](#version-040-javascript-reachability)), fair test: `js-tools`.

Generated numbers: [eval/RESULTS.md](eval/RESULTS.md) (0.4.0), [eval/RESULTS-0.3.0.md](eval/RESULTS-0.3.0.md), [eval/RESULTS-0.2.0.md](eval/RESULTS-0.2.0.md)
and [eval/RESULTS-0.1.0.md](eval/RESULTS-0.1.0.md), with raw data in [eval/results/](eval/results/).
To reproduce (needs network):

```sh
pip install -e ".[dev,eval]"
python eval/run_eval.py
```

## Read this first: what these numbers can and cannot show

- **Small and hand-made.** Five projects at first, eight by 0.4.0 (61 packages, 459 advisories). I wrote the projects myself and I also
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
| requests-client (0.3.0) | Added after the 0.3.0 fixes: requests through a Session, a legitimate digit-suffix package (`elasticsearch7`), TLS packages installed but unused |
| js-tools (0.4.0) | Added with JS reachability, labels written first: TypeScript and ES modules, a subpath import (`lodash/template`), destructured `require`, an unused direct dependency, a package used only by tests |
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

## Version 0.3.0: fixing what 0.2.0 still missed

### What changed

1. **Dependency lists for old releases.** When PyPI's JSON API has no list (Flask 0.12.2), the tool reads
   the wheel's own METADATA file, which PyPI serves separately (PEP 658). It checks the file against the
   sha256 in PyPI's index and never downloads the package itself. This found Werkzeug and Jinja2.
2. **Optional extras.** A package another dependency lists only under an extra (FastAPI's `all` includes
   python-multipart) now counts as "depends on it". It is installed, so most likely for that extra.
3. **Known internal calls.** The Pillow table became a small table of hand-checked behaviour: Fernet runs
   `Cipher.update`, every `requests` call goes through the session's proxy and certificate helpers, and
   importing `django.http` means Django parses headers and cookies. An advisory naming one of those
   functions is labelled **reachable**, with the path explained.
4. **Established digit-suffix names.** A name like `elasticsearch8` that has been public for over a year is
   lowered from medium to low. Malicious copies are usually removed within days. Ordinary typos keep their
   severity, however old they are.

### Fair test: `requests-client`, added after these fixes

I wrote the labels and the expected results first, then ran the tool.

| Check | Expected | Result |
|---|---|---|
| Used packages kept in view (4 with findings) | all | 4 of 4: urllib3, idna and certifi got "unknown" through requests |
| pyopenssl and cryptography, installed but unused | noise (the extras rule keeps them) | **both kept as unknown: noise**, as predicted |
| `extract_zipped_paths` advisory | reachable through requests | reachable through the internal-call table |
| `.netrc` credentials advisory | a miss (not in the table) | reachable: the advisory names no function, so importing is enough. My prediction was wrong |
| `Session` + `verify=False` advisory | not reachable (never sets verify=False) | **labelled reachable: wrong**. The code uses `Session`, which the advisory names. Using a name is not the same as using it in the vulnerable way |
| elasticsearch7 | not flagged medium or high | low, as intended |
| Secrets | 2 found, no false alarms | 2 found, **1 false alarm**: a variable named like a token whose value is just the header name `X-Request-Token` |

### Earlier projects (optimistic, because the fixes were designed while looking at them)

| | 0.1.0 | 0.2.0 | 0.3.0 |
|---|---|---|---|
| Used packages kept in view | 8 of 11 | 9 of 11 | 17 of 17 (adds fastapi-upload) |
| Function level: reachable findings wrongly dismissed | 11 | 3 | 0 |
| Function level: unreachable findings correctly dismissed | 41 | 23 | 22 |
| Suspicious-package false alarms | 1 | 1 | 0 |
| Secret false alarms | 1 | 0 | 0 |

The scoring was also corrected in this round: every hand-labelled advisory is scored now, whatever the tool
said. Before, only dismissed and "unknown" findings were scored, so a wrong "reachable" was never counted.
That is how the `Session` mistake above showed up.

### What it means for the build (default policy: fail on P2 and above)

On the six earlier projects:

| | 0.2.0 | 0.3.0 |
|---|---|---|
| Really-used findings that would **not** fail the build | 31 | 5 |
| Unused or unreachable findings that **would** fail the build | 57 | 58 |

In the fair test, all 18 really-used findings were P1 or P2. The cost was 10 noise findings (pyopenssl and
cryptography) that would fail the build.

### Still open

- **Extras can mislead.** An installed package that no code path uses (pyopenssl) is kept in view because
  another package lists it as an extra.
- **Name matches don't check how a function is used.** `Session` is used, but not with `verify=False`.
- **Header-like values in the generic secret rule** (`X-Request-Token`).
- **The internal-call table is small** and hand-made. A real call graph through library code would replace it.

## Version 0.4.0: JavaScript reachability

### What changed

1. **JS/TS files are indexed** (`.js .mjs .cjs .jsx .ts .tsx` and friends; tests, `.d.ts` and minified files
   skipped). There is no JS parser in Python's standard library, so a tokenizer removes comments and strings,
   then `import`, `export … from`, `require()` and `import()` are matched as patterns, along with called and
   accessed names. Aliases (`{ template: tpl }`, `{ Router as R }`) and subpath imports (`lodash/template`
   uses `template`) are followed. `require(variable)` makes the result "unknown", as `importlib` does in Python.
2. **Advisory names for JS** ignore the language's own objects: an example calling `Date.now()` no longer
   makes `now` the function to look for. `_.template` counts as naming lodash.
3. **Malware is never demoted.** `lodahs` was labelled not_found (P3/P4) on the first run, because nothing
   imports it. Malicious code runs at install time, so malware advisories are now always "reachable (install)".
   This applies to Python too.

### Fair test: `js-tools`, added with these changes

Labels and expected results were written first, then the tool was run.

| Check | Expected | Result |
|---|---|---|
| Used packages kept in view (4 with findings) | all | 4 of 4: lodash, minimist and axios imported, follow-redirects unknown through axios |
| moment, declared but never imported (mentioned only in a comment) | not_found | not_found |
| lodash `template` command injection | reachable | reachable, but only because the advisory names no function and lodash is imported |
| lodash `template` imports-key injection | not reachable (no `options.imports` passed) | **labelled reachable: wrong**. `template` is called, just not in the vulnerable way: the same weakness as `Session`/`verify=False` |
| lodash ReDoS (`trim`, `toNumber`) | not reachable | reachable (import level): **noise**. The names are backticked prose, which can only raise a finding |
| minimist prototype pollution (`setKey`) | a miss (internal call) | **not_found: wrong**, as predicted. Still P2, so it fails the build on severity alone |
| Suspicious packages | none | **1 false alarm, caused by my fixture**: the test-only package `jest-fake-helper` is a name I made up, and the tool correctly says it does not exist on npm. That is the dependency-confusion signal working, but the label said nothing was planted, so it counts |

Function level: 1 reachable advisory found, 1 missed, 3 correctly dismissed, 2 kept as noise. 12 axios and
follow-redirects advisories are not labelled, because I couldn't judge them from the advisory text with
confidence, so they are not scored.

### Earlier projects

The Python projects' numbers are the same as in 0.3.0, so the JavaScript changes did not move anything there.
`npm-web` was labelled for the first time in this round, after seeing the tool's output, so it is optimistic:
qs (used by express on every query string) is kept as unknown; `_.pick` is called with fixed keys, so the
pollution advisory is labelled reachable by name but is not exploitable (wrong); the `res.redirect` and other
lodash advisories are correctly dismissed.

### Still open

- **Name matches don't check how a function is used**, in Python or JS (`template` without `imports`).
- ~~**No internal-call table for npm yet.**~~ Fixed after the release, see below.
- **npm lockfiles' own dependency lists are not read**, so an unused direct npm dependency is labelled
  not_found even if another package might use it. Python uses PyPI's lists and says "unknown" there.
- **Pattern matching, not parsing.** Regex literals containing quotes and code inside template strings can
  confuse the tokenizer.

### Fixed after 0.4.0 (unreleased)

- **minimist's `setKey`:** the internal-call table now has its first npm entry. minimist's only export is the
  parser, and it stores every argument through `setKey`, so importing minimist reaches it. On `js-tools`
  the advisory is now labelled reachable (P1 instead of P2). This was fixed after seeing the fair-test
  result, so it no longer counts as a fair test: the 0.4.0 numbers above stay as they were, and the next
  release needs a new project to test it.
