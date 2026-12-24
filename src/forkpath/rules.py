"""Turn data-flow facts and plain configuration into findings with a concrete fix."""

from __future__ import annotations

import re
from collections.abc import Iterator

from forkpath import capabilities, knowledge
from forkpath.expressions import contexts, find, parse
from forkpath.findings import Finding, Severity
from forkpath.jobflow import (
    ARTIFACT,
    CHECKOUT,
    DISPATCH,
    ENV_FILE,
    EVALUATED,
    INJECTION,
    Engine,
    Fact,
)
from forkpath.model import Job, Loc, Repo, Step, Workflow
from forkpath.scenario import Gate, is_always_true_string
from forkpath.yamltree import Node, Scalar, scalar_text, scalars

_RULE_FOR = {
    INJECTION: "FP001",
    CHECKOUT: "FP002",
    ARTIFACT: "FP003",
    ENV_FILE: "FP004",
    DISPATCH: "FP005",
}
_IGNORE = re.compile(r"#\s*forkpath:\s*ignore\[([A-Z0-9, ]{1,200})\]")


def check(engine: Engine) -> list[Finding]:
    """All findings, one per place *and job*; see ``summarise`` for reporting."""
    findings = [_from_fact(fact) for fact in engine.facts]
    for workflow in engine.repo.workflows.values():
        for job in workflow.jobs.values():
            findings += _job_rules(engine, workflow, job)
        findings += _token_rule(workflow)
    for action in engine.repo.actions.values():
        findings += _pins(action.steps)
    for finding in findings:
        finding.suppressed = _is_ignored(engine.repo, finding)
    return sorted(findings, key=lambda f: (-f.severity, f.loc, f.rule))


# -- data-flow findings -----------------------------------------------------------------------


def _from_fact(fact: Fact) -> Finding:
    gates = easiest_gates(fact)
    return Finding(
        rule=_RULE_FOR[fact.kind],
        severity=_severity(fact, gates),
        loc=fact.loc,
        message=_message(fact),
        fix=_fix(fact),
        job=fact.job,
        gates=gates,
        hops=fact.taints[0].hops if fact.taints else (),
        notes=[*fact.notes, *_reach_notes(fact, gates)],
        fact=fact,
    )


def easiest_gates(fact: Fact, events: frozenset[str] | None = None) -> list[Gate]:
    options = [g for e, g in fact.live.items() if events is None or e in events]
    if not options:
        return []
    easiest = min(options, key=lambda gates: (sum(g.kind.holds for g in gates), len(gates)))
    return sorted(easiest, key=lambda g: (g.kind.value, g.text))


def _severity(fact: Fact, gates: list[Gate]) -> Severity:
    privileged = {e for e in fact.live if e in knowledge.PRIVILEGED}
    if fact.kind == DISPATCH or not privileged:
        return Severity.LOW
    base = Severity.HIGH if fact.runs_at else Severity.MEDIUM
    return base.lowered() if any(g.kind.holds for g in gates) else base


def _message(fact: Fact) -> str:
    sources = ", ".join(t.source for t in fact.taints)
    if fact.detail == EVALUATED:
        return f"A shell variable holding attacker-chosen text ({sources}) is executed as code."
    if fact.kind == INJECTION:
        return f"{fact.detail} puts attacker-chosen text ({sources}) into a script."
    if fact.kind == DISPATCH:
        return f"{fact.detail} puts a caller's input into a script."
    if fact.kind == CHECKOUT:
        then = f", then runs it: {fact.runs}" if fact.runs_at else "; no step runs it yet"
        return f"Checks out pull request code ({sources}){then}."
    if fact.kind == ARTIFACT:
        return f"Runs files from an untrusted artifact: {fact.runs}."
    return f"Writes attacker-chosen text ({sources}) to {fact.detail}, which later steps load."


def _reach_notes(fact: Fact, gates: list[Gate]) -> list[str]:
    notes = [f"Gate: {g.text}." for g in gates]
    if fact.guarded:
        notes.append("Blocked today by the fork guard in this actions/checkout release.")
    elif not fact.live and fact.kind != DISPATCH and not fact.notes:
        notes.append("No route for an outsider was found; kept as a hardening item.")
    elif fact.live and not set(fact.live) & knowledge.PRIVILEGED:
        notes.append("Fork runs of this event have a read-only token and no secrets.")
    return notes


def variable_name(expression: str) -> str:
    """A readable environment variable name for an expression."""
    spans = find(expression)
    names = [c.path for c in contexts(spans[0].expr)] if spans else []
    words = [w for w in (names[0] if names else ()) if w not in ("github", "event", "outputs", "*")]
    name = re.sub(r"[^A-Z0-9]+", "_", "_".join(words[-2:]).upper()).strip("_")
    return name if name and not name[0].isdigit() else "UNTRUSTED_VALUE"


def _fix(fact: Fact) -> str:
    if fact.detail == EVALUATED:
        return (
            "Do not build commands from untrusted text. Call the program directly and pass the\n"
            "value as one quoted argument:\n  printf '%s\\n' \"$VALUE\""
        )
    if fact.kind in (INJECTION, DISPATCH):
        name = variable_name(fact.detail)
        return (
            "Pass the value through the environment and quote it:\n"
            f"  env:\n    {name}: {fact.detail}\n"
            f'  run: ... "${name}" ...\n'
            f"In actions/github-script, read process.env.{name}."
        )
    if fact.kind == CHECKOUT:
        return (
            "Build pull request code in a `pull_request` workflow, which has no secrets.\n"
            "If a privileged step is needed, move it to a separate workflow_run workflow\n"
            "that treats the artifact as data and never runs it."
        )
    if fact.kind == ARTIFACT:
        return (
            "Download into an empty directory and treat the files as data:\n"
            "  with:\n    path: ${{ runner.temp }}/artifact\n"
            "Do not run, source or build anything from it."
        )
    return (
        "Do not write untrusted text to $GITHUB_ENV or $GITHUB_PATH.\n"
        "Check it against a strict pattern first, for example:\n"
        '  [[ "$VALUE" =~ ^[0-9]+$ ]] || exit 1'
    )


# -- configuration findings -------------------------------------------------------------------


def _job_rules(engine: Engine, workflow: Workflow, job: Job) -> Iterator[Finding]:
    key = (workflow.path, job.id)
    for finding in (
        *_pins(job.steps),
        *_called_workflow(job),
        *_secrets(job),
        *_runner(engine, workflow, job),
        *_conditions(job),
        *_cache(workflow, job),
        *_credentials(job),
    ):
        finding.job = key
        yield finding


def _pins(steps: list[Step]) -> Iterator[Finding]:
    for step in steps:
        if step.uses:
            yield from _pin(step.uses, Loc(step.loc.path, step.uses.line, step.uses.col))


def _called_workflow(job: Job) -> Iterator[Finding]:
    if job.uses:
        yield from _pin(job.uses, Loc(job.loc.path, job.uses.line, job.uses.col))


def _pin(uses: Scalar, loc: Loc) -> Iterator[Finding]:
    name, _, ref = uses.value.partition("@")
    advisory = knowledge.COMPROMISED.get(name.strip().lower())
    if advisory and ref.strip() in advisory[1]:
        yield Finding(
            "FP008",
            Severity.CRITICAL,
            loc,
            f"{uses.value} is a commit named in {advisory[0]}.",
            "Remove this reference, rotate every secret the job could read, and check past runs.",
        )
    elif capabilities.mutable_third_party(uses.value.strip()):
        yield Finding(
            "FP007",
            Severity.LOW,
            loc,
            f"{uses.value} can be repointed by its owner, or by whoever takes over the account.",
            f"Pin the full commit and keep the version as a comment:\n  uses: {name}@<40-character "
            f"commit SHA> # {ref or 'version'}",
        )


def _secrets(job: Job) -> Iterator[Finding]:
    if isinstance(job.secrets, Scalar) and job.secrets.value == "inherit":
        yield Finding(
            "FP009",
            Severity.LOW,
            Loc(job.loc.path, job.secrets.line),
            "The called workflow receives every secret this repository can use.",
            "Name each secret under `secrets:` instead of `inherit`.",
        )
    for scalar in scalars(job.node):
        if "secrets" not in scalar.value.lower():
            continue
        for span in find(scalar.value):
            if any(c.path == ("secrets",) for c in contexts(span.expr)):
                yield Finding(
                    "FP009",
                    Severity.MEDIUM,
                    Loc(job.loc.path, scalar.line_of(span.start)),
                    "The whole `secrets` object is exposed to one step.",
                    "Reference only the secrets the step needs, by name.",
                )


def _runner(engine: Engine, workflow: Workflow, job: Job) -> Iterator[Finding]:
    if not capabilities.is_self_hosted(job):
        return
    if engine.reach(workflow, job, "pull_request") is None:
        return
    yield Finding(
        "FP010",
        Severity.HIGH,
        job.loc,
        "A fork's pull request can run its own code on this self-hosted runner.",
        "Use GitHub-hosted runners for pull requests, or ephemeral runners in an isolated network.",
        notes=["Whether first-time contributors need approval is a repository setting."],
    )


def _conditions(job: Job) -> Iterator[Finding]:
    owners: list[tuple[Loc, Scalar | None]] = [(job.loc, job.if_)]
    owners += [(s.loc, s.if_) for s in job.steps]
    for loc, node in owners:
        if node is None:
            continue
        at = Loc(loc.path, node.line)
        if is_always_true_string(node.value):
            yield Finding(
                "FP011",
                Severity.MEDIUM,
                at,
                "Text around ${{ }} turns this condition into a string, which is always true.",
                "Put the whole condition in one expression and drop the ${{ }} markers.",
            )
        if _trusts_actor(node.value):
            yield Finding(
                "FP012",
                Severity.LOW,
                at,
                "github.actor is whoever acted last, not the author, so a bot check can be passed.",
                "Compare github.event.pull_request.user.login instead.",
            )


def _trusts_actor(text: str) -> bool:
    if "[bot]" not in text.lower():
        return False
    exprs = [s.expr for s in find(text)] or [parse(text)]
    actors = {("github", "actor"), ("github", "triggering_actor")}
    return any(c.path in actors for e in exprs for c in contexts(e))


def _cache(workflow: Workflow, job: Job) -> Iterator[Finding]:
    risky = set(workflow.events) & knowledge.PRIVILEGED
    if risky and capabilities.cache_mode(workflow, job) in ("write", "write-only"):
        yield Finding(
            "FP013",
            Severity.MEDIUM,
            job.loc,
            f"cache-mode lets {', '.join(sorted(risky))} write the cache other workflows restore.",
            "Set `cache-mode: read` or `none` for workflows that outsiders can start.",
        )


def _credentials(job: Job) -> Iterator[Finding]:
    stored = False
    for step in job.steps:
        if step.action == knowledge.CHECKOUT:
            keep = step.input("persist-credentials")
            version = knowledge.version_of(step.ref)
            old = version is None or version[0] < 6  # v6 stores the token outside the workspace
            stored = old and not (keep and keep.value.lower() == "false")
        elif step.action == "actions/upload-artifact" and stored:
            path, hidden = step.input("path"), step.input("include-hidden-files")
            whole = path is not None and _is_workspace(path.value)
            old = (knowledge.version_of(step.ref) or (4,))[0] < 4
            if whole and (old or (hidden is not None and hidden.value.lower() == "true")):
                yield Finding(
                    "FP014",
                    Severity.MEDIUM,
                    step.loc,
                    "Uploads the whole workspace, including .git/config with the job's token.",
                    "Set `persist-credentials: false` on checkout and upload only build output.",
                )


def _is_workspace(path: str) -> bool:
    options = {line.strip().rstrip("/") for line in path.splitlines()}
    return bool(options & {".", "*", "**", "./*", "${{ github.workspace }}"})


def _token_rule(workflow: Workflow) -> Iterator[Finding]:
    fix = (
        "Add at the top of the workflow, then raise single jobs as needed:\n"
        "  permissions:\n    contents: read"
    )
    undeclared = [j for j in workflow.jobs.values() if j.permissions is None and not j.uses]
    if workflow.permissions is None and undeclared and set(workflow.events) != {"workflow_call"}:
        message = "No `permissions:` block, so the token has whatever the repository default gives."
        yield Finding("FP006", Severity.LOW, workflow.loc, message, fix)
    nodes: list[tuple[Node | None, str | None]] = [(workflow.permissions, None)]
    nodes += [(j.permissions, j.id) for j in workflow.jobs.values()]
    for node, job in nodes:
        if isinstance(node, Scalar) and scalar_text(node) == "write-all":
            loc = Loc(workflow.path, node.line)
            key = (workflow.path, job) if job else None
            yield Finding(
                "FP006", Severity.MEDIUM, loc, "`write-all` grants every scope.", fix, job=key
            )


# -- shared -----------------------------------------------------------------------------------


def summarise(findings: list[Finding]) -> list[Finding]:
    """The same line reached from several jobs is one finding; keep the most serious."""
    best: dict[tuple[str, Loc, str], Finding] = {}
    for finding in findings:
        key = (finding.rule, finding.loc, finding.message)
        if key not in best or finding.severity > best[key].severity:
            best[key] = finding
    return list(best.values())


def _is_ignored(repo: Repo, finding: Finding) -> bool:
    """``# forkpath: ignore[FP007]`` on the same line, or alone on the line above."""
    lines, index = repo.lines(finding.loc.path), finding.loc.line - 1
    candidates = lines[index : index + 1]
    if 0 < index <= len(lines) and lines[index - 1].lstrip().startswith("#"):
        candidates.append(lines[index - 1])
    return any(
        finding.rule in {r.strip() for r in match[1].split(",")}
        for line in candidates
        if (match := _IGNORE.search(line[:4000]))
    )
