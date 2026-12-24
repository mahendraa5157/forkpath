# Benchmark

Reproduce with `uv sync --group bench && uv run python benchmark/run.py`. Raw output, including
every individual miss and false alarm, is in `benchmark/results.json`. Tools: forkpath 0.1.0,
zizmor 1.33.1 (offline, regular persona), actionlint 1.7.12 (its untrusted-input rule only).

**TP** correct alarm, **FP** false alarm, **FN** missed.

## Summary against the targets set beforehand

| # | Target | Result | Met? |
|---|---|---|---|
| S1 | Held-out injection: precision >= 0.85, recall >= 0.70 | 0.96 / 0.82 on the blind run | Yes |
| S2 | Held-out checkout: precision >= 0.75, recall >= 0.70 | 0.96 / 0.92 with 2026 guards off | Yes, see note |
| S3 | Own corpus: precision >= 0.95, recall >= 0.90 | first run 0.93 / 0.87; now 0.94 / 0.97 | **No** (precision just short) |
| S4 | SARIF validates against the OASIS schema | validated in tests and on a sample of public files | Yes |
| S5 | Hostile input: no crash, each under 5 s | 1,054 public YAML files, 0 crashes, slowest 0.04 s; plus fuzzing | Yes |
| S6 | 200 workflows under 10 s | 0.43 s | Yes |
| S7 | Coverage >= 90% | 94% with branches | Yes |

S2 note: CodeQL's labels predate the June 2026 fork guard in `actions/checkout`. With default
settings forkpath rates guarded checkouts low on purpose, and recall against those old labels
falls to 0.33 (held-out) and 0.41 (development).

## External data: CodeQL's test suite

Labels were written by CodeQL's authors, not by this project. A prediction is correct when it is
in the same workflow step as a label. Files were split by hash; only the development half was
read while building.

### Code injection, held-out half

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| **forkpath, blind run** (`results-first-run.json`) | 89 | 4 | 20 | 0.96 | 0.82 | 0.88 |
| forkpath, after fixes (no longer blind) | 98 | 2 | 11 | 0.98 | 0.90 | 0.94 |
| zizmor | 108 | 11 | 1 | 0.91 | **0.99** | **0.95** |
| zizmor, high confidence only | 80 | 3 | 29 | 0.96 | 0.73 | 0.83 |
| actionlint | 44 | 0 | 65 | **1.00** | 0.40 | 0.57 |

**zizmor found more injections than forkpath on held-out data and had the best F1.** forkpath
had fewer false alarms. The honest blind number is the first row. The second row exists because
the misses exposed real bugs, which were then fixed.

### Code injection, development half (tuned on, so optimistic)

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| forkpath | 106 | 2 | 6 | 0.98 | 0.95 | 0.96 |
| zizmor | 112 | 47 | 0 | 0.70 | 1.00 | 0.83 |
| zizmor, high confidence only | 65 | 24 | 47 | 0.73 | 0.58 | 0.65 |
| actionlint | 37 | 4 | 75 | 0.90 | 0.33 | 0.48 |

### Untrusted checkout (forkpath only; the others have no equivalent per-step rule)

| Setting | Half | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| `--platform ghes` (guards off) | development | 17 | 1 | 10 | 0.94 | 0.63 |
| `--platform ghes` (guards off) | held-out | 22 | 1 | 2 | 0.96 | 0.92 |
| default | development | 11 | 0 | 16 | 1.00 | 0.41 |
| default | held-out | 8 | 0 | 16 | 1.00 | 0.33 |

Development misses with guards off were checked by hand: jobs behind a label or permission
check (forkpath reports them as gated, not counted here) and references to event fields that are
always empty.

## Own corpus: can an outsider exploit this repository?

55 small synthetic repositories, 30 exploitable. For forkpath, "yes" means an outsider attack
path. The other tools do not claim to answer this question, so their rows show how much triage is
left to the reader, **not** how accurate those tools are.

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| forkpath, first run | 26 | 2 | 4 | 0.93 | 0.87 |
| forkpath, now | 29 | 2 | 1 | 0.94 | 0.97 |
| zizmor, any finding | 29 | 21 | 1 | 0.58 | 0.97 |
| zizmor, high severity | 26 | 20 | 4 | 0.56 | 0.87 |
| zizmor, high severity without `unpinned-uses` | 25 | 18 | 5 | 0.58 | 0.83 |
| actionlint | 8 | 8 | 22 | 0.50 | 0.27 |

Still wrong: `hard-python-output` (missed: inline Python moves the data) and two false alarms
where a custom script or Python filter makes the job safe.

## What the blind run taught

| Bug | Fix |
|---|---|
| `.number` read with jq from an attacker's *file* was treated as a number | Files are never narrowed by field name |
| `$GITHUB_EVENT_PATH` was ignored | Its fields are now a source |
| `VAR=""` inside an `if` branch cleaned the variable everywhere | Branch assignments merge |
| API data was ignored on scheduled runs | Reported, rated low |
| `dorny/paths-filter` with shell quoting and `*_count` outputs raised alarms | Modelled |

## Threats to validity

- The own corpus was written and labelled by the author of the tool. Treat it as a regression
  suite, not as proof. After the first run, `eval`, `bash -c` and `git apply` support was added,
  so its current score is not blind either.
- The split is by file, and CodeQL's files share styles, so held-out data is not independent of
  development data in the way real repositories would be.
- CodeQL's tests are not a sample of real workflows. Real-world precision is **not measured**.
- zizmor rejects 4 of the 101 injection workflows as invalid; the comparison uses the 97 all
  tools load. zizmor's online audits were off.
- poutine, octoscan, Gato-X and CodeQL itself were not run.
