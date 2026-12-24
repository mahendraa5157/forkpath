"""Follow untrusted data through workflows and record where it becomes dangerous.

One ``Engine`` run covers a whole repository. Workflows are re-analysed until inputs, outputs
and callers stop changing, so data crossing files (reusable workflows, composite actions) is
seen in full. Results are ``Fact`` objects; rating them is the job of ``rules`` and ``paths``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from forkpath import knowledge, limits, scripts, taint
from forkpath.expressions import Expr, find, flows, without_json
from forkpath.knowledge import OUTSIDER, PRIVILEGED, Kind
from forkpath.model import Action, Diagnostic, Job, Loc, Repo, Step, Workflow
from forkpath.scenario import NO_GATES, Gate, GateKind, Gates, Scenario, ignores_needs
from forkpath.taint import Taint, Taints
from forkpath.yamltree import Map, Node, Scalar, Seq, items, scalar_text, scalars

type JobKey = tuple[str, str]
type Live = dict[str, Gates]  # event -> gates an outsider must pass

INJECTION = "injection"
DISPATCH = "dispatch-injection"
CHECKOUT = "checkout"
ARTIFACT = "artifact"
ENV_FILE = "env-file"
EVALUATED = "eval of a variable"

_SCRIPT = "actions/github-script"
_GUARDED_EVENTS = frozenset({"pull_request_target", "workflow_run"})
_ALL_TEXT = Kind.TEXT | Kind.MULTILINE
_PULL_REF = re.compile(r"\bpull/.{0,200}(?:head|merge)", re.S)
_LOADER_VARS = re.compile(
    r"LD_\w+|DYLD_\w+|NODE_OPTIONS|BASH_ENV|ENV|PATH|PYTHON\w*|PERL5\w*|RUBYOPT|GIT_\w+|JAVA_\w+",
    re.I,
)
_VERSION_COMMENT = re.compile(r"#\s*(?:tag=)?(v?\d+(?:\.\d+){0,2})\b")


@dataclass(frozen=True, slots=True)
class Settings:
    platform_guards: bool = True  # False for GitHub Enterprise Server
    default_token: str = "unknown"  # noqa: S105 - read, write or unknown


@dataclass(slots=True, eq=False)
class Fact:
    kind: str
    loc: Loc
    job: JobKey
    step: str
    taints: Taints
    live: Live
    detail: str
    runs_at: Loc | None = None  # where attacker code executes, once known
    runs: str = ""
    guarded: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Tree:
    """Attacker-controlled files somewhere in the workspace."""

    where: str
    taints: Taints
    live: Live
    fact: Fact
    is_artifact: bool


@dataclass(slots=True)
class StepOutputs:
    named: dict[str, Taints] = field(default_factory=dict)
    patterns: list[tuple[re.Pattern[str], Taints]] = field(default_factory=list)

    def get(self, name: str) -> Taints:
        if name == "*":
            return taint.merge(*self.named.values(), *(t for _, t in self.patterns))
        found = [t for p, t in self.patterns if p.search(name)]
        return taint.merge(self.named.get(name, ()), self.named.get("*", ()), *found)


@dataclass(slots=True)
class Scope:
    """Names visible to expressions at one point of one job."""

    events: frozenset[str]
    env: dict[str, Taints] = field(default_factory=dict)
    steps: dict[str, StepOutputs] = field(default_factory=dict)
    needs: dict[str, dict[str, Taints]] = field(default_factory=dict)
    inputs: dict[str, Taints] = field(default_factory=dict)
    matrix: dict[str, Taints] = field(default_factory=dict)

    def lookup(self, path: tuple[str, ...]) -> Taints:
        root, rest = path[0], path[1:]
        if root == "github":
            source = knowledge.github_source(path)
            if path[:3] == ("github", "event", "inputs") and "workflow_dispatch" not in self.events:
                return ()
            return (Taint(".".join(path), source.kind, source.events),) if source else ()
        if root == "steps" and len(rest) >= 3 and rest[1] == "outputs" and rest[0] in self.steps:
            return self.steps[rest[0]].get(rest[2])
        if root == "needs" and len(rest) >= 3 and rest[1] == "outputs":
            outputs = self.needs.get(rest[0], {})
            return taint.merge(outputs.get(rest[2], ()), outputs.get("*", ()))
        table = {"env": self.env, "inputs": self.inputs, "matrix": self.matrix}.get(root)
        if table is None or not rest:
            return ()
        if rest[0] == "*":
            return taint.merge(*table.values())
        found = table.get(rest[0], ())
        if root == "matrix" and not found:
            found = table.get("*", ())
        if root == "env" and not found:  # env lookups are case-insensitive on Windows runners
            found = next((v for k, v in table.items() if k.lower() == rest[0]), ())
        return found

    def resolve(self, text: str) -> Taints:
        """Taints whose text can end up in an interpolated string."""
        if "${{" not in text:
            return ()
        return taint.merge(*(self.expression(s.expr) for s in find(text)))

    def expression(self, expr: Expr) -> Taints:
        groups = []
        for ctx, suffix in flows(expr):
            # Known depth of a context value; anything longer is a property of a JSON object.
            depth = {"steps": 4, "needs": 4, "env": 2, "inputs": 2, "matrix": 2}.get(
                ctx.path[0], 99
            )
            path, extra = ctx.path[:depth], (*ctx.path[depth:], *suffix)
            groups.append(_project(self.lookup(path), extra))
        return taint.merge(*groups)

    def value(self, node: Node | None) -> Taints:
        return self.resolve(node.value) if isinstance(node, Scalar) else ()

    def with_env(self, env: Map | None) -> dict[str, Taints]:
        merged = dict(self.env)
        for key, value in env.entries if env else []:
            merged[key.value] = self.value(value)
        return merged


def _project(taints: Taints, fields: tuple[str, ...]) -> Taints:
    """Reading ``.head.sha`` from tainted JSON cannot yield shell syntax."""
    if not fields:
        return taints
    if "base" in fields[:-1] or not taints:
        return ()
    last = fields[-1]
    if last in knowledge.SAFE_FIELDS:
        return taint.limit(taints, Kind.REF) if last in knowledge.REF_FIELDS else ()
    return taints


class Engine:
    def __init__(self, repo: Repo, settings: Settings | None = None) -> None:
        self.repo = repo
        self.settings = settings or Settings()
        self.facts: list[Fact] = []
        self.call_entries: dict[str, Live] = {}
        self.call_inputs: dict[str, dict[str, Taints]] = {}
        self.call_outputs: dict[str, dict[str, Taints]] = {}
        self.job_outputs: dict[JobKey, dict[str, Taints]] = {}
        self.used_actions: set[str] = set()
        self.limited: dict[Loc, str] = {}
        self._reach: dict[tuple[str, str, str], Gates | None] = {}

    # -- whole repository -----------------------------------------------------------------

    def run(self) -> list[Fact]:
        settled = False
        for _ in range(limits.MAX_FIXPOINT_ROUNDS):
            before = self._snapshot()
            self.facts, self._reach = [], {}
            for workflow in self.repo.workflows.values():
                self._workflow(workflow)
            settled = self._snapshot() == before
            if settled:
                break
        if not settled:
            self.limited[Loc(".", 1)] = "workflows call each other too deeply; analysis cut short"
        for action in self.repo.actions.values():
            if action.path not in self.used_actions:
                self._orphan_action(action)
        self.repo.diagnostics += [
            Diagnostic(loc, message) for loc, message in sorted(self.limited.items())
        ]
        self.facts = _unique(self.facts)
        return self.facts

    def _snapshot(self) -> tuple[object, ...]:
        return (
            {k: dict(v) for k, v in self.call_entries.items()},
            {k: dict(v) for k, v in self.call_inputs.items()},
            {k: dict(v) for k, v in self.call_outputs.items()},
            {k: dict(v) for k, v in self.job_outputs.items()},
        )

    def entries(self, workflow: Workflow) -> Live:
        """Events that start this workflow, directly or through a caller."""
        live: Live = {}
        for event, config in workflow.events.items():
            if event == "workflow_call":
                continue
            if event == "workflow_run" and self.upstream(workflow) is None:
                live["workflow_run (trusted)"] = NO_GATES
                continue
            live[event] = _type_gates(config)
        for event, gates in self.call_entries.get(workflow.path, {}).items():
            live[event] = min(gates, live.get(event, gates), key=len)
        return live

    def upstream(
        self, workflow: Workflow, seen: frozenset[str] = frozenset()
    ) -> frozenset[str] | None:
        """Outsider events behind ``workflow_run``; empty = unknown; ``None`` = none exist."""
        config = workflow.events.get("workflow_run")
        names = [
            t for i in items(config.get("workflows") if config else None) if (t := scalar_text(i))
        ]
        events: set[str] = set()
        for name in names:
            matches = [w for w in self.repo.workflows.values() if w.name == name]
            if not matches:
                return frozenset()
            for match in matches:
                found = set(match.events) & OUTSIDER
                if "workflow_run" in found and (
                    match.path in seen
                    or self.upstream(match, seen | {workflow.path, match.path}) is None
                ):
                    found.discard("workflow_run")
                events |= found
        if not names:
            return frozenset()
        return frozenset(events) or None

    def scenario(self, workflow: Workflow, event: str) -> Scenario:
        upstream = self.upstream(workflow) if event == "workflow_run" else None
        return Scenario(event, upstream or frozenset())

    # -- jobs -----------------------------------------------------------------------------

    def reach(self, workflow: Workflow, job: Job, event: str) -> Gates | None:
        """Gates an outsider must pass to run ``job`` on ``event``; ``None`` if impossible."""
        key = (workflow.path, job.id, event)
        if key not in self._reach:
            self._reach[key] = None  # breaks `needs` cycles
            self._reach[key] = self._compute_reach(workflow, job, event)
        return self._reach[key]

    def _compute_reach(self, workflow: Workflow, job: Job, event: str) -> Gates | None:
        gates = self.entries(workflow).get(event)
        if gates is None:
            return None
        text = job.if_.value if job.if_ else ""
        truth = self.scenario(workflow, event).condition(text)
        if truth.known is False:
            return None
        gates |= truth.if_true
        if not ignores_needs(text):
            for name in job.needs:
                needed = workflow.jobs.get(name)
                inherited = self.reach(workflow, needed, event) if needed else NO_GATES
                if inherited is None:
                    return None
                gates |= inherited
                if needed and any(is_authorisation(s) for s in needed.steps):
                    gates |= {Gate(GateKind.PERMISSION, f"job '{name}' checks permissions")}
        if job.environment is not None:
            gates |= {Gate(GateKind.ENVIRONMENT, f"environment '{environment_name(job)}'")}
        return gates

    def _workflow(self, workflow: Workflow) -> None:
        events = self.entries(workflow)
        inputs = dict(self.call_inputs.get(workflow.path, {}))
        if "workflow_dispatch" in workflow.events:
            for name in _declared(workflow, "workflow_dispatch"):
                source = Taint(
                    f"inputs.{name}", _ALL_TEXT | Kind.REF, frozenset({"workflow_dispatch"})
                )
                inputs[name] = taint.merge(inputs.get(name, ()), (source,))
        visible = frozenset(events)
        if "workflow_call" in workflow.events and workflow.path not in self.call_entries:
            # Only callers outside this repository: the data may be untrusted, we cannot tell.
            visible |= OUTSIDER | {"workflow_dispatch"}
            for name in _declared(workflow, "workflow_call"):
                source = Taint(f"inputs.{name}", _ALL_TEXT, frozenset({"workflow_dispatch"}))
                inputs[name] = taint.merge(inputs.get(name, ()), (source,))
        for job in _in_order(workflow):
            scope = Scope(events=visible, inputs=inputs)
            scope.needs = {
                n.lower(): self.job_outputs.get((workflow.path, n), {}) for n in job.needs
            }
            scope.env = scope.with_env(workflow.env)
            scope.env = scope.with_env(job.env)
            scope.matrix = _matrix(job, scope)
            live = {e: g for e in events if (g := self.reach(workflow, job, e)) is not None}
            if job.uses:
                self._call(job, scope, live)
                continue
            walker = JobWalker(self, workflow, job, scope, live)
            walker.walk(job.steps)
            self.job_outputs[(workflow.path, job.id)] = {
                k.value.lower(): taint.via(scope.value(v), job.loc, f"output of job '{job.id}'")
                for k, v in (job.outputs.entries if job.outputs else [])
            }
        outputs = Scope(events=frozenset(events), needs=self._all_outputs(workflow))
        self.call_outputs[workflow.path] = {
            name: outputs.resolve(re.sub(r"\bjobs\.", "needs.", node.value))
            for name, node in workflow.call_outputs.items()
        }

    def _all_outputs(self, workflow: Workflow) -> dict[str, dict[str, Taints]]:
        return {j.lower(): self.job_outputs.get((workflow.path, j), {}) for j in workflow.jobs}

    def _call(self, job: Job, scope: Scope, live: Live) -> None:
        """A job that calls a reusable workflow in this repository."""
        callee = self.repo.workflow_at(job.uses.value) if job.uses else None
        if callee is None:
            return
        entries = self.call_entries.setdefault(callee.path, {})
        for event, gates in live.items():
            entries[event] = min(gates, entries.get(event, gates), key=len)
        inputs = self.call_inputs.setdefault(callee.path, {})
        for key, value in job.with_.entries if job.with_ else []:
            passed = taint.via(scope.value(value), Loc(job.loc.path, value.line), "passed as input")
            name = key.value.lower()
            inputs[name] = taint.merge(inputs.get(name, ()), passed)
        self.job_outputs[(job.loc.path, job.id)] = self.call_outputs.get(callee.path, {})

    def _orphan_action(self, action: Action) -> None:
        """A composite action nobody in the repository calls: its inputs are the caller's duty."""
        workflow = Workflow(action.path, action.path, {}, {}, Loc(action.path, 1))
        job = Job(id="(composite action)", loc=Loc(action.path, 1), steps=action.steps)
        unknown = frozenset({"workflow_dispatch"})
        names = {n for s in action.steps for n in _input_names(s)}
        inputs: dict[str, Taints] = {n: (Taint(f"inputs.{n}", _ALL_TEXT, unknown),) for n in names}
        scope = Scope(events=OUTSIDER | unknown, inputs=inputs)
        JobWalker(self, workflow, job, scope, {}, orphan=True).walk(action.steps)


class JobWalker:
    """Walks the steps of one job in order, tracking workspace contents and outputs."""

    def __init__(
        self,
        engine: Engine,
        workflow: Workflow,
        job: Job,
        scope: Scope,
        live: Live,
        orphan: bool = False,
    ) -> None:
        self.engine = engine
        self.workflow = workflow
        self.job = job
        self.scope = scope
        self.live = live
        self.orphan = orphan
        self.trees: dict[str, Tree] = {}
        self.authorised: Gates = NO_GATES
        self.depth = 0
        self.calls = 0

    def walk(self, steps: list[Step]) -> None:
        for step in steps:
            live = self._step_live(step)
            outputs = (
                self.scope.steps.setdefault(step.id, StepOutputs()) if step.id else StepOutputs()
            )
            env = self.scope.with_env(step.env)
            saved, self.scope.env = self.scope.env, env
            if step.run:
                saved = self._run(step, live, outputs, saved)
            elif step.uses:
                self._uses(step, live, outputs)
            self.scope.env = saved
            if is_authorisation(step):
                self.authorised |= {
                    Gate(GateKind.PERMISSION, f"step '{step.label}' checks permissions")
                }

    def _step_live(self, step: Step) -> Live:
        live: Live = {}
        text = step.if_.value if step.if_ else ""
        for event, gates in self.live.items():
            truth = self.engine.scenario(self.workflow, event).condition(text)
            if truth.known is not False:
                live[event] = gates | truth.if_true | self.authorised
        return live

    # -- recording ------------------------------------------------------------------------

    def _record(
        self, kind: str, loc: Loc, step: Step, taints: Taints, live: Live, detail: str
    ) -> Fact | None:
        """Keep the fact if the data can exist here at all; unreachable ones stay, rated low."""
        sources = frozenset[str]().union(*(t.events for t in taints))
        if not self.orphan and not sources & self.scope.events:
            return None
        attack = {e: g for e, g in live.items() if e in sources and e in OUTSIDER}
        fact = Fact(
            kind, loc, (self.workflow.path, self.job.id), step.label, taints, attack, detail
        )
        self.engine.facts.append(fact)
        return fact

    def _injection(self, step: Step, node: Scalar, live: Live) -> None:
        for span in find(node.value):
            expr = without_json(span.expr) if step.action == _SCRIPT else span.expr
            taints = taint.of_kind(self.scope.expression(expr), Kind.TEXT)
            taints = tuple(t for t in taints if self.orphan or t.events & self.scope.events)
            if not taints:
                continue
            trusted = all(t.events <= {"workflow_dispatch", "repository_dispatch"} for t in taints)
            loc = Loc(step.loc.path, node.line_of(span.start))
            text = " ".join(node.value[span.start : span.end].split())
            fact = self._record(DISPATCH if trusted else INJECTION, loc, step, taints, live, text)
            if fact:
                fact.runs_at, fact.runs = loc, text

    # -- run steps ------------------------------------------------------------------------

    def _run(
        self, step: Step, live: Live, outputs: StepOutputs, env: dict[str, Taints]
    ) -> dict[str, Taints]:
        node = step.run
        assert node is not None  # noqa: S101 - caller checked
        self._injection(step, node, live)
        around = scripts.Surroundings(
            self.scope.resolve, self.scope.env, self._readable(step, node.value), self._git_taint()
        )
        facts = scripts.read_shell(node.value, around)
        if facts.truncated:
            self.engine.limited[step.loc] = "script is too large to analyse fully"
        for line, taints in facts.evaluates:
            loc = Loc(step.loc.path, _script_line(node, line))
            if fact := self._record(INJECTION, loc, step, taints, live, EVALUATED):
                fact.runs_at, fact.runs = loc, "a variable is executed as code"
        env = dict(env)
        for write in facts.writes:
            loc = Loc(step.loc.path, _script_line(node, write.line))
            passed = taint.via(write.taints, loc, f"written to $GITHUB_{write.target}")
            if write.target == "OUTPUT":
                name = write.name.lower()
                outputs.named[name] = taint.merge(outputs.named.get(name, ()), passed)
            else:
                self._env_write(step, live, write, loc)
                if write.target == "ENV":
                    env[write.name] = passed
        for line, refs in facts.fetches:
            source = refs or (Taint("pull request code fetched with git/gh", Kind.REF, PRIVILEGED),)
            self._untrusted_checkout(
                step, live, Loc(step.loc.path, _script_line(node, line)), source, ""
            )
        if facts.artifact_line is not None:
            loc = Loc(step.loc.path, _script_line(node, facts.artifact_line))
            self._artifact(step, live, loc, "")
        self._apply_patches(facts, step)
        for line, command in facts.executes:
            self._executes(
                step, live, Loc(step.loc.path, _script_line(node, line)), command, node.value
            )
        return env

    def _apply_patches(self, facts: scripts.ScriptFacts, step: Step) -> None:
        """Applying an attacker's patch moves their content into the workspace root."""
        for _, line in facts.patches:
            for tree in list(self.trees.values()):
                if tree.where and _mentions_tree(tree.where, line, step):
                    self.trees["."] = Tree("", tree.taints, tree.live, tree.fact, tree.is_artifact)

    def _env_write(self, step: Step, live: Live, write: scripts.Write, loc: Loc) -> None:
        risky = (
            Kind.TEXT
            if write.target == "PATH" or _LOADER_VARS.fullmatch(write.name)
            else Kind.MULTILINE
        )
        taints = taint.of_kind(write.taints, risky | Kind.FILE)
        if not taints:
            return
        fact = self._record(ENV_FILE, loc, step, taints, live, f"$GITHUB_{write.target}")
        if fact:
            fact.runs_at, fact.runs = loc, f"later steps read the poisoned $GITHUB_{write.target}"

    def _readable(self, step: Step, text: str) -> Taints:
        found = [t.taints for t in self.trees.values() if _mentions_tree(t.where, text, step)]
        return taint.limit(taint.merge(*(_as_file_text(g) for g in found)), _ALL_TEXT | Kind.FILE)

    def _git_taint(self) -> Taints:
        """Commit messages and file names, when the checkout holds the attacker's commits."""
        live = self.scope.events & knowledge.FORK_LIMITED
        if any(not t.is_artifact for t in self.trees.values()):
            live |= PRIVILEGED & self.scope.events
        return (
            (Taint("file names and commit messages in the pull request", _ALL_TEXT, live),)
            if live
            else ()
        )

    # -- uses steps -----------------------------------------------------------------------

    def _uses(self, step: Step, live: Live, outputs: StepOutputs) -> None:
        action = step.action
        for name in knowledge.CODE_INPUTS.get(action, ()):
            if node := step.input(name):
                self._injection(step, node, live)
        self._outputs(step, action, outputs)
        if action == knowledge.CHECKOUT:
            self._checkout(step, live)
        elif action in knowledge.CROSS_RUN_DOWNLOADS or (
            action == "actions/download-artifact" and step.input("run-id")
        ):
            where = step.input("path")
            self._artifact(step, live, step.loc, where.value if where else "")
        elif action == _SCRIPT:
            script = step.input("script")
            if script and re.search(r"\bdownloadArtifact\b", script.value):
                self._artifact(step, live, step.loc, "")
        elif action.startswith(("./", ".github/")):
            self._local_action(step, live, outputs)
        bundler = step.input("bundler-cache")
        if action in knowledge.WORKSPACE_EXECUTORS or (bundler and bundler.value == "true"):
            self._executes(step, live, step.loc, step.uses.value if step.uses else action, "")

    def _outputs(self, step: Step, action: str, outputs: StepOutputs) -> None:
        known = knowledge.TAINTED_OUTPUTS.get(action)
        if known and not self._sanitised_output(step, action):
            source = Taint(f"output of {action}", known[1], OUTSIDER)
            outputs.patterns.append((known[0], taint.via((source,), step.loc, "action output")))
        if refs := knowledge.REF_OUTPUTS.get(action):
            outputs.patterns.append((refs, (Taint(f"output of {action}", Kind.REF, OUTSIDER),)))
        if names := knowledge.PASS_THROUGH.get(action):
            passed = taint.merge(*(self.scope.value(step.input(n)) for n in names))
            outputs.named["*"] = taint.via(passed, step.loc, f"copied by {action}")
        if action in knowledge.IMPLICIT_ISSUE_BODY and not outputs.named.get("*"):
            events = frozenset({"issues", "issue_comment"})
            outputs.named["*"] = (Taint("issue body read by the action", _ALL_TEXT, events),)
        if action in knowledge.FILE_READERS:
            path = step.input("path")
            outputs.named["*"] = self._readable(step, path.value if path else "")
        if action == _SCRIPT and (script := step.input("script")):
            for name, kind in scripts.js_outputs(script.value).items():
                source = Taint(scripts.API_TAINT.source, kind, scripts.API_TAINT.events)
                outputs.named[name] = taint.via((source,), step.loc, "returned by script")

    def _sanitised_output(self, step: Step, action: str) -> bool:
        """tj-actions/changed-files escapes names since v41 unless told not to."""
        if action != "tj-actions/changed-files":
            return False
        opt_out = step.input("safe_output")
        if opt_out and opt_out.value.lower() == "false":
            return False
        version = knowledge.version_of(step.ref)
        if version is None and step.uses:
            lines = self.engine.repo.lines(step.loc.path)
            line = lines[step.uses.line - 1] if step.uses.line <= len(lines) else ""
            comment = _VERSION_COMMENT.search(line)
            version = knowledge.version_of(comment[1]) if comment else None
        return version is None or version[0] >= 41

    def _checkout(self, step: Step, live: Live) -> None:
        ref, repository = step.input("ref"), step.input("repository")
        where = _tidy(p.value if (p := step.input("path")) else "")
        taints = taint.merge(self.scope.value(ref), self.scope.value(repository))
        taints = taint.of_kind(taints, Kind.REF)
        if ref and _PULL_REF.search(ref.value):
            taints = taint.merge(taints, (Taint("refs/pull/<number>", Kind.REF, PRIVILEGED),))
        taints = tuple(t for t in taints if t.events & self.scope.events)
        trusted_only = all(t.events <= {"workflow_dispatch"} for t in taints)
        if not taints or trusted_only:
            if not where:
                self.trees = {k: t for k, t in self.trees.items() if k.startswith(("/", "$"))}
            self.trees.pop(where, None)
            return
        self._untrusted_checkout(step, live, step.loc, taints, where, repository is not None)

    def _untrusted_checkout(
        self,
        step: Step,
        live: Live,
        loc: Loc,
        taints: Taints,
        where: str,
        has_repository: bool = True,
    ) -> None:
        if not self.scope.events & PRIVILEGED and not self.orphan:
            return
        privileged = {e: g for e, g in live.items() if e in PRIVILEGED}
        fact = self._record(
            CHECKOUT, loc, step, taints, privileged, ", ".join(t.source for t in taints)
        )
        if fact is None:
            return
        if not has_repository and all(_is_branch_name(t.source) for t in taints):
            fact.live = {}
            fact.notes.append(
                "A branch name without `repository:` resolves here, so a fork cannot use it."
            )
        if step.action == knowledge.CHECKOUT:
            self._apply_guard(step, fact)
        if fact.live or not live:
            self.trees[where] = Tree(where, taints, fact.live, fact, is_artifact=False)

    def _apply_guard(self, step: Step, fact: Fact) -> None:
        opt_out = step.input(knowledge.GUARD_OPT_OUT)
        opted_out = opt_out is not None and opt_out.value.lower() != "false"
        guarded = knowledge.checkout_is_guarded(step.ref)
        if not self.engine.settings.platform_guards or opted_out or guarded is False:
            return
        if guarded is None:
            if set(fact.live) & _GUARDED_EVENTS:
                fact.notes.append(
                    "The pinned checkout commit is not a known release with the fork guard."
                )
            return
        before = fact.live
        fact.live = {e: g for e, g in before.items() if e not in _GUARDED_EVENTS}
        fact.guarded = bool(before) and not fact.live

    def _artifact(self, step: Step, live: Live, loc: Loc, where: str) -> None:
        source = Taint("artifact from another workflow run", Kind.FILE | _ALL_TEXT, PRIVILEGED)
        live = {e: g for e, g in live.items() if e in PRIVILEGED}
        if not live:
            return
        taints = taint.via((source,), loc, "artifact downloaded")
        fact = Fact(
            ARTIFACT,
            loc,
            (self.workflow.path, self.job.id),
            step.label,
            taints,
            live,
            "artifact content",
        )
        self.trees[_tidy(where) or "."] = Tree(_tidy(where), taints, live, fact, is_artifact=True)

    def _local_action(self, step: Step, live: Live, outputs: StepOutputs) -> None:
        name = step.uses.value if step.uses else ""
        self._executes(step, live, step.loc, name, "", only_checkouts=True)
        action = self.engine.repo.action_at(name)
        if action is None or self.depth >= limits.MAX_CALL_DEPTH:
            return
        self.engine.used_actions.add(action.path)
        self.calls += 1
        if self.calls > limits.MAX_ACTION_CALLS_PER_JOB:
            message = "job calls too many composite actions; analysis cut short"
            self.engine.limited[self.job.loc] = message
            return
        inputs = {k: self.scope.value(v) for k, v in action.defaults.items()}
        for key, value in step.with_.entries if step.with_ else []:
            at = Loc(step.loc.path, value.line)
            inputs[key.value.lower()] = taint.via(self.scope.value(value), at, f"passed to {name}")
        outer, outer_live, outer_authorised = self.scope, self.live, self.authorised
        self.scope = Scope(outer.events, dict(outer.env), inputs=inputs)
        self.live, self.depth = live, self.depth + 1
        self.walk(action.steps)
        for output, node in action.outputs.items():
            outputs.named[output] = taint.via(self.scope.value(node), step.loc, f"output of {name}")
        self.scope, self.live, self.depth = outer, outer_live, self.depth - 1
        self.authorised = outer_authorised

    # -- execution of attacker files ------------------------------------------------------

    def _executes(
        self,
        step: Step,
        live: Live,
        loc: Loc,
        command: str,
        script: str,
        only_checkouts: bool = False,
    ) -> None:
        for tree in self.trees.values():
            shared = {e: g | live[e] for e, g in tree.live.items() if e in live}
            if not shared or tree.fact.runs_at or (only_checkouts and tree.is_artifact):
                continue
            if not _mentions_tree(tree.where, script, step):
                continue
            tree.fact.runs_at, tree.fact.runs, tree.fact.live = loc, command, shared
            if tree.is_artifact:
                self.engine.facts.append(tree.fact)


# -- helpers ----------------------------------------------------------------------------------


def _script_line(node: Scalar, index: int) -> int:
    return node.line + 1 + index if node.style in ("|", ">") else node.line


def _tidy(path: str) -> str:
    path = path.strip().removeprefix("./").rstrip("/")
    return "" if path == "." else path


def _mentions_tree(where: str, text: str, step: Step) -> bool:
    """Files in the workspace root are used by default; elsewhere they must be named."""
    if not where:
        return True
    leaf = where.rsplit("/", 1)[-1]
    return leaf in text or where in step.working_directory


def _as_file_text(taints: Taints) -> Taints:
    return tuple(
        t
        if t.kind & Kind.FILE
        else Taint("files from the checked-out pull request", _ALL_TEXT, t.events)
        for t in taints
    )


def _is_branch_name(source: str) -> bool:
    return source.endswith(("head_ref", ".head.ref", ".head_branch"))


def _type_gates(config: Map | None) -> Gates:
    types = {t for i in items(config.get("types") if config else None) if (t := scalar_text(i))}
    if types and types <= {"labeled", "unlabeled", "assigned", "review_requested", "milestoned"}:
        return frozenset({Gate(GateKind.LABEL, f"event type {'/'.join(sorted(types))}")})
    return NO_GATES


def _declared(workflow: Workflow, event: str) -> Iterable[str]:
    """Free-text inputs; choices, booleans and numbers cannot carry shell syntax."""
    config = workflow.events.get(event)
    declared = config.map("inputs") if config else None
    for key, value in declared.entries if declared else []:
        kind = value.text("type") if isinstance(value, Map) else None
        if kind in (None, "string"):
            yield key.value.lower()


def _input_names(step: Step) -> set[str]:
    found: set[str] = set()
    for node in (step.run, step.env, step.with_):
        for scalar in scalars(node):
            for span in find(scalar.value):
                found |= {
                    c.path[1]
                    for c, _ in flows(span.expr)
                    if c.path[0] == "inputs" and len(c.path) > 1
                }
    return found


def _matrix(job: Job, scope: Scope) -> dict[str, Taints]:
    node = job.strategy.get("matrix") if job.strategy else None
    if isinstance(node, Scalar):
        return {"*": scope.value(node)}
    found: dict[str, Taints] = {}
    for key, value in node.entries if isinstance(node, Map) else []:
        taints = taint.merge(*(scope.value(s) for s in scalars(value)))
        name = "*" if key.value == "include" and not isinstance(value, Seq) else key.value.lower()
        found[name] = taint.via(taints, Loc(job.loc.path, key.line), "matrix value")
    return found


def _in_order(workflow: Workflow) -> list[Job]:
    """Jobs with their needs first, so one pass usually suffices."""
    done: dict[str, Job] = {}
    waiting = dict(workflow.jobs)
    while waiting:
        ready = [i for i, j in waiting.items() if not any(n in waiting and n != i for n in j.needs)]
        for job_id in ready or list(waiting):
            done[job_id] = waiting.pop(job_id)
    return list(done.values())


def environment_name(job: Job) -> str:
    node = job.environment
    return (scalar_text(node) or (node.text("name") if isinstance(node, Map) else None)) or "?"


def is_authorisation(step: Step) -> bool:
    if step.action in knowledge.AUTHZ_ACTIONS:
        return True
    script = step.run or step.input("script")
    return bool(script and knowledge.AUTHZ_SCRIPT.search(script.value))


def _unique(facts: list[Fact]) -> list[Fact]:
    seen: dict[tuple[str, Loc, JobKey, str], Fact] = {}
    for fact in facts:
        seen.setdefault((fact.kind, fact.loc, fact.job, fact.detail), fact)
    return list(seen.values())
