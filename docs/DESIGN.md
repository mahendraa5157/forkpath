# forkpath design

Status: written before implementation. The success criteria below were fixed
before any benchmark was run; results are in `docs/BENCHMARK.md`, including the
criteria that were missed.

## 1. Problem

GitHub Actions scanners report *findings*: an unpinned action here, an
expression in a shell script there. A maintainer with 80 findings has to work
out which ones an outsider can actually reach, and what they would get. That
question usually spans several lines, jobs or files:

> A stranger opens a pull request -> `ci.yml` uploads an artifact -> `comment.yml`
> runs on `workflow_run`, reads a PR number from that artifact into a shell
> script -> the job holds `contents: write` and a publishing token.

No single line of that is alarming. forkpath models the chain, reports it as one
**attack path**, and points to the cheapest link to cut.

A second problem is that platform behaviour changed in 2026, so older rules of
thumb mis-rate risk:

| Change (github.com) | Effect on analysis |
|---|---|
| 18 Jun 2026: `actions/checkout` v7 refuses fork PR code on `pull_request_target` and PR-driven `workflow_run`; backported 20 Jul to v2-v6 | A floating `@v4` is now protected. A pin to an older SHA or patch release is **not**. `issue_comment` and `git fetch` are not covered |
| 26 Jun 2026: default-branch cache is read-only for low-trust triggers | Classic cache poisoning needs an explicit `cache-mode: write` |
| 2 Dec 2026: `pull_request_target` blocked by default in public repos without an event policy | Cannot be seen from the repository, so it is stated as an assumption on the path |

Sources: the GitHub changelog posts of
[18 June](https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/),
[26 June](https://github.blog/changelog/2026-06-26-read-only-actions-cache-for-untrusted-triggers/),
[10 September](https://github.blog/changelog/2026-09-10-control-github-actions-cache-access-with-cache-mode) and
[2 November](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2).
The guarded checkout releases (2.8.0, 3.7.0, 4.4.0, 5.1.0, 6.1.0, 7.0.0) were
read from the `actions/checkout` tags, not guessed.

## 2. Users

- **Maintainers** of public repositories: "can a stranger hurt us, and what do I change first?"
- **AppSec engineers** triaging many repositories: ranked paths, SARIF for code scanning.
- **Reviewers** of a workflow change: a CI gate with a clear exit code.

Non-users: people looking for a syntax linter (use actionlint) or an offensive
tool. forkpath has no network code, generates no payloads and never contacts a repository.

## 3. Threat model

### 3.1 The CI/CD attacker being modelled

- **Outsider**: has a GitHub account and no write access. Can fork, open pull
  requests, issues and discussions, and comment. Chooses all titles, bodies,
  branch names, file names and file contents in the fork.
- **Upstream publisher**: controls (or has compromised) a third-party action
  referenced by a mutable tag.

Out of scope: malicious maintainers, GitHub platform compromise, runner escapes,
compromised package registries.

Assets: repository contents, secrets, package/release publishing rights, cloud
identities reached through OIDC, self-hosted runners.

### 3.2 Threats against forkpath itself

The scanner is run on untrusted repositories, often in CI, so its input is hostile.

| Threat | Mitigation |
|---|---|
| Code execution through YAML tags or expressions | Only the YAML *event* stream is read, no objects are constructed. Expressions are parsed, never run. No `eval`, `exec` or subprocess |
| Alias bombs, deep nesting, huge files | Limits on file size, file count, depth, event count and *expanded* node count; the tree builder is iterative |
| Quadratic or catastrophic regexes | Script size and line-length limits; no nested quantifiers; timing tests |
| Symlinks or `uses: ./../../x` escaping the root | Paths are resolved and must stay in the scan root; symlinks are not followed |
| Terminal escape, Markdown, Mermaid or log injection | Every untrusted string goes through one sanitiser per output format |
| Attacker adds an ignore comment in their pull request | Suppressed results are counted, exported to SARIF as suppressed, and `--no-ignore` disables suppression |
| An unparseable file hides a problem | Scan is marked incomplete and exits 2 (fail closed) |
| Secrets leaking into reports | Only secret *names* are reported |

## 4. Architecture

```
files -> yamltree -> model -> engine/walker -> facts ----+
                                |                        +-> paths -> report (text, JSON, SARIF, Mermaid)
                     scenario (if: evaluator) -> gates --+
                     rules (configuration) -> findings --+
```

| Module | Responsibility |
|---|---|
| `yamltree` | Safe YAML to a tree with line numbers |
| `expressions` | `${{ }}` extraction and a parser to a small AST |
| `loader`, `model` | Find files, build typed workflows, jobs, steps |
| `knowledge` | Data tables: untrusted contexts, action behaviour, platform guards |
| `scenario` | Evaluates `if:` in three-valued logic *as an outsider*, collecting gates |
| `scripts` | Conservative reading of shell: assignments, `$GITHUB_OUTPUT`, code execution |
| `engine` | Runs all workflows to a fixed point; callers, reusable workflows, job reachability |
| `walker`, `facts`, `taint` | One job, step by step: env, outputs, matrix, composite actions, artifacts |
| `capabilities` | What a job holds: token scopes, secret names, runner, caches |
| `rules` | Configuration checks: permissions, pins, secrets, runners |
| `paths` | Builds the attack graph and enumerates shortest paths to impact |
| `report` | Text, JSON, SARIF, Mermaid |

### Key ideas

1. **Attacker-scenario evaluation.** For each event an outsider can cause,
   `if:` is evaluated with symbolic attacker values (fork repository, outsider
   association, attacker login). *Definitely false* means the job is
   unreachable. *Unknown* keeps it reachable. A label or permission check is
   recorded as a gate, lowering the rating instead of hiding the path.
2. **Findings are links, paths are the product.** Impact comes from what the
   *same job* holds: token scopes, secret names, runner type, OIDC.
3. **Pivots.** Code execution in one job can reach another through artifacts,
   a writable cache, or dispatching a workflow with unsafe inputs. The last turns
   a finding that is harmless alone into a real link.
4. **Explain assumptions.** What cannot be seen in the files (default token
   permission, environment protection, event policy) is printed on the path.

## 5. Existing tools and how this differs

| Tool | Strength | Relationship |
|---|---|---|
| [zizmor](https://docs.zizmor.sh/) 1.33.1 | The best general GitHub Actions security linter: about 40 audits, auto-fix, online checks, SARIF | Much broader rule set. Reports findings one at a time; its documented limits say it analyses definitions only. forkpath trades breadth for reachability and chaining |
| [actionlint](https://github.com/rhysd/actionlint) 1.7.12 | Correctness: syntax, types, shellcheck, plus direct script injection from known contexts | Different goal. Run it as well |
| [poutine](https://github.com/boostsecurityio/poutine), [octoscan](https://github.com/synacktiv/octoscan) | Build-pipeline security scanners, conservative findings | Not benchmarked here |
| [Gato-X](https://pypi.org/p/gato-x) | Reachability across many repositories through the API | Also has attack features; needs a token. forkpath is offline and defensive only |
| CodeQL for Actions | Real taint tracking | Heavier; needs a CodeQL database. Its MIT-licensed test suite is our external benchmark |

forkpath is not a zizmor replacement. The recommended setup is all three.

## 6. Milestones

1. Safe YAML tree, expression parser, workflow model
2. Scenario evaluator, taint engine, rules with suggested fixes
3. Attack-path engine
4. CLI, text/JSON/SARIF/Mermaid output, CI
5. Benchmark against zizmor and actionlint
6. Self-review, hardening, documentation

## 7. Success criteria

| # | Criterion | Target |
|---|---|---|
| S1 | Held-out external code injection, per line | precision >= 0.85, recall >= 0.70 |
| S2 | Held-out external untrusted checkout, per line | precision >= 0.75, recall >= 0.70 |
| S3 | Own corpus: is a repository exploitable by an outsider? | precision >= 0.95, recall >= 0.90 |
| S4 | SARIF validates against the OASIS 2.1.0 schema | all outputs |
| S5 | Hostile inputs | no crash, each under 5 s |
| S6 | Speed | 200 workflows under 10 s on 2 cores |
| S7 | Branch-aware test coverage | >= 90% |

External data is split by hash into development and held-out halves *before*
tuning. Only the development half may be read while building.
