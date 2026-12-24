"""Follow untrusted data through workflows and record where it becomes dangerous.

One ``Engine`` run covers a whole repository. Workflows are re-analysed until inputs, outputs
and callers stop changing, so data crossing files (reusable workflows, composite actions) is
seen in full. Results are ``Fact`` objects; rating them is the job of ``rules`` and ``paths``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from forkpath import limits, taint
from forkpath.expressions import find, flows
from forkpath.facts import (
    ALL_TEXT,
    Fact,
    JobKey,
    Live,
    Scope,
    Settings,
    environment_name,
    is_authorisation,
)
from forkpath.knowledge import OUTSIDER, Kind
from forkpath.model import Action, Diagnostic, Job, Loc, Repo, Step, Workflow
from forkpath.scenario import NO_GATES, Gate, GateKind, Gates, Scenario, ignores_needs
from forkpath.taint import Taint, Taints
from forkpath.walker import JobWalker
from forkpath.yamltree import Map, Scalar, Seq, items, scalar_text, scalars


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
                    f"inputs.{name}", ALL_TEXT | Kind.REF, frozenset({"workflow_dispatch"})
                )
                inputs[name] = taint.merge(inputs.get(name, ()), (source,))
        visible = frozenset(events)
        if "workflow_call" in workflow.events and workflow.path not in self.call_entries:
            # Only callers outside this repository: the data may be untrusted, we cannot tell.
            visible |= OUTSIDER | {"workflow_dispatch"}
            for name in _declared(workflow, "workflow_call"):
                source = Taint(f"inputs.{name}", ALL_TEXT, frozenset({"workflow_dispatch"}))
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
        inputs: dict[str, Taints] = {n: (Taint(f"inputs.{n}", ALL_TEXT, unknown),) for n in names}
        scope = Scope(events=OUTSIDER | unknown, inputs=inputs)
        JobWalker(self, workflow, job, scope, {}, orphan=True).walk(action.steps)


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


def _unique(facts: list[Fact]) -> list[Fact]:
    seen: dict[tuple[str, Loc, JobKey, str], Fact] = {}
    for fact in facts:
        seen.setdefault((fact.kind, fact.loc, fact.job, fact.detail), fact)
    return list(seen.values())
