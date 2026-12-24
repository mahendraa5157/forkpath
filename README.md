# forkpath

[![CI](https://github.com/mahendraa5157/forkpath/actions/workflows/ci.yml/badge.svg)](https://github.com/mahendraa5157/forkpath/actions/workflows/ci.yml)

**Finds attack paths, not just findings, in GitHub Actions workflows.**

Most scanners list problems line by line. forkpath asks the question behind them: *can a stranger
with a GitHub account reach something valuable here, and how?* It follows untrusted data across
steps, jobs, artifacts and workflow files, checks whether `if:` conditions really stop an
outsider, and reports the whole chain with a fix.

Defensive and offline: it reads files, runs nothing from them and makes no network requests.
Status: alpha.

## Quick start

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/). Not on PyPI yet; run it from a checkout:

```
uv sync
uv run forkpath path/to/repository
uv run forkpath examples/vulnerable        # a deliberately vulnerable demo
```

| Option | Meaning |
|---|---|
| `-f text\|json\|sarif\|mermaid` | Output format; `-o FILE` writes to a file |
| `--fail-on LEVEL` | Exit 1 at or above this severity (default `high`) |
| `--min-severity LEVEL` | Hide lower results in text and Mermaid (default `medium`) |
| `--default-token read\|write` | Your repository's default token permission |
| `--platform ghes` | Do not assume github.com's 2026 protections |
| `--no-ignore` | Disregard ignore comments; use this when scanning untrusted pull requests |

Exit codes: 0 clean, 1 results found, 2 error or incomplete scan. To silence a reviewed finding,
add `# forkpath: ignore[FP007]` to its line.

## Real sample output

Three workflows, none alarming alone. This is the first result of
`uv run forkpath examples/vulnerable`:

```text
[1] CRITICAL  Outsider can steal secrets NPM_TOKEN
    FP100, high confidence, via workflow_run
    1. An outsider opens a pull request; 'CI' runs their code, with no secrets.
       at .github/workflows/ci.yml:1
    2. 'Comment on result' then starts (workflow_run), fully trusted.
       at .github/workflows/comment.yml:2
    3. Their data enters: artifact from another workflow run.
       at .github/workflows/comment.yml:14
    4. It travels on: written to $GITHUB_OUTPUT.
       at .github/workflows/comment.yml:20
    5. Their code runs: ${{ steps.pr.outputs.number }}
       at .github/workflows/comment.yml:21
    6. actions: write lets it start 'Release'.
       at .github/workflows/comment.yml:11
    7. Its input lands in a script: ${{ inputs.version }}
       at .github/workflows/release.yml:14
    8. Job 'publish' in .github/workflows/release.yml can now: steal secrets NPM_TOKEN; push code, tags and releases (contents: write).
       at .github/workflows/release.yml:10
    Fix: Pass the value through the environment and quote it:
           env:
             PR_NUMBER: ${{ steps.pr.outputs.number }}
           run: ... "$PR_NUMBER" ...
         In actions/github-script, read process.env.PR_NUMBER.
```

SARIF output carries the same chain as a `codeFlow`, so compatible viewers can step through it.

## Architecture

```mermaid
flowchart LR
  F["Workflow and action files"] --> Y["Safe YAML tree<br/>size, depth and alias limits"]
  Y --> M["Typed model"]
  M --> E["Data-flow engine<br/>env, outputs, needs, artifacts, reusable workflows"]
  K["Knowledge tables<br/>untrusted fields, action behaviour, platform guards"] --> E
  S["Scenario evaluator<br/>would this if: stop an outsider?"] --> E
  E --> R["Rules and fixes"]
  M --> R
  R --> P["Attack-path search<br/>entry, code execution, pivots, impact"]
  C["Job capabilities<br/>token, secrets, runner, cache"] --> P
  R --> O["Text, JSON, SARIF, Mermaid"]
  P --> O
```

More in [docs/DESIGN.md](docs/DESIGN.md); choices are explained in
[docs/DECISIONS.md](docs/DECISIONS.md).

## What it checks

| ID | Rule | Finds |
|---|---|---|
| FP001 | code-injection | Untrusted text is pasted into a script |
| FP002 | untrusted-checkout | Pull request code in a privileged workflow |
| FP003 | untrusted-artifact | Artifact from an untrusted run is executed |
| FP004 | env-file-injection | Untrusted data reaches GITHUB_ENV or GITHUB_PATH |
| FP005 | caller-input-injection | A workflow or action input is pasted into a script |
| FP006 | broad-token | The workflow token has more access than declared needs |
| FP007 | unpinned-action | Third-party action referenced by a movable tag |
| FP008 | compromised-action | Action release with a published compromise |
| FP009 | broad-secrets | All secrets are handed over at once |
| FP010 | exposed-self-hosted-runner | Fork code can run on a self-hosted runner |
| FP011 | always-true-condition | The condition is a non-empty string, so always true |
| FP012 | spoofable-bot-check | github.actor does not prove who wrote the change |
| FP013 | writable-cache | Untrusted trigger may write the shared cache |
| FP014 | credentials-in-artifact | The checkout token may be uploaded |
| FP100 | outsider-attack-path | An outsider can reach something valuable |
| FP101 | supply-chain-path | A hijacked action tag can reach something valuable |

It models GitHub's 2026 changes: which `actions/checkout` releases refuse fork code, read-only
caches for low-trust events, and the default block on `pull_request_target`.

## Benchmark

Held-out half of CodeQL's own labelled tests, code injection, 97 files in total that all tools load:

| Tool | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| forkpath (blind run) | 0.96 | 0.82 | 0.88 | 4 |
| forkpath (after fixing bugs it exposed; not blind) | 0.98 | 0.90 | 0.94 | 2 |
| zizmor 1.33.1 | 0.91 | **0.99** | **0.95** | 11 |
| actionlint 1.7.12 | **1.00** | 0.40 | 0.57 | 0 |

zizmor finds more injections. forkpath's strength is the next question: on 55 small repositories
labelled "can an outsider exploit this?", it scored 0.94 precision and 0.97 recall. I wrote and
labelled that corpus myself, and its precision target (0.95) was narrowly missed. Method, all
tables and caveats: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Compared with zizmor and actionlint

| | forkpath | zizmor | actionlint |
|---|---|---|---|
| Main question | What can an outsider reach? | Is this workflow written securely? | Is this workflow correct? |
| Breadth of security rules | Small (14 + 2 path types) | Large | A few |
| Links findings across files | Yes | No | No |
| Judges `if:` conditions as an attacker | Yes | Limited | No |
| Auto-fix | Suggestions only | Yes | No |
| Maturity | Alpha | Mature | Mature |

Use all three. forkpath does not replace the others.

## Limitations

- **A clean result is not proof of safety.** Shell and JavaScript are read by pattern, not
  interpreted. Data moved by Python, by helper scripts or by unknown third-party actions is lost.
- It cannot see repository settings: default token, environment reviewers, event policies, branch
  protection. These are printed as assumptions.
- Remote reusable workflows and actions are not fetched.
- Custom authorisation scripts are recognised only in common forms; others cause false alarms.
- Platform facts and action tables are dated 23 December 2026 and will age (`knowledge.py`).
- Real-world precision has not been measured, only labelled test data.

## Development

```
uv sync --group bench
uv run pytest --cov
uv run ruff check . && uv run mypy
uv run python benchmark/run.py
```

MIT licensed. Interview-style notes on the design: [docs/INTERVIEW.md](docs/INTERVIEW.md).
