"""Connect findings into attack paths: entry -> code execution -> pivots -> impact.

The graph has one node per job ("attacker code runs here"). Data-flow facts are the entries,
``capabilities.impacts`` are the goals, and pivots are the edges between jobs. A breadth-first
search gives the shortest route from each entry to each job.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from forkpath import capabilities, knowledge, limits
from forkpath.capabilities import Impact
from forkpath.engine import Engine
from forkpath.facts import ARTIFACT, DISPATCH, Fact, JobKey
from forkpath.findings import AttackPath, Finding, PathStep, Severity
from forkpath.model import Job, Loc, Workflow
from forkpath.rules import easiest_gates
from forkpath.scenario import Gate
from forkpath.yamltree import Node, items, scalar_text

_OPENINGS = {
    "pull_request": "opens a pull request from a fork",
    "pull_request_target": "opens a pull request from a fork",
    "pull_request_review": "reviews a pull request",
    "pull_request_review_comment": "comments on a pull request review",
    "issue_comment": "comments on an issue or pull request",
    "issues": "opens an issue",
    "discussion": "opens a discussion",
    "discussion_comment": "comments on a discussion",
    "commit_comment": "comments on a commit",
    "fork": "forks the repository",
    "watch": "stars the repository",
}


@dataclass(frozen=True, slots=True)
class _State:
    """Attacker code runs in ``job`` after a run started by ``event``."""

    job: JobKey
    event: str


class PathFinder:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.repo = engine.repo
        self.settings = engine.settings
        self.truncated = False
        self.dispatch = [f for f in engine.facts if f.kind == DISPATCH]
        self.callers = self._callers()

    def find(self, findings: list[Finding]) -> list[AttackPath]:
        paths: dict[tuple[str, ...], AttackPath] = {}
        for finding in findings:
            for path in self._from_finding(finding):
                key = (path.rule, path.title, *(f"{s.loc}{s.text}" for s in path.steps))
                paths.setdefault(key, path)
                if len(paths) >= limits.MAX_PATHS:
                    self.truncated = True
                    return _ranked(paths.values())
        for path in self._supply_chain(findings):
            paths.setdefault((path.rule, path.title), path)
        return _ranked(paths.values())

    # -- lookups --------------------------------------------------------------------------

    def _callers(self) -> dict[str, list[Node | None]]:
        """Token permissions each calling job hands to a reusable workflow."""
        found: dict[str, list[Node | None]] = {}
        for workflow in self.repo.workflows.values():
            for job in workflow.jobs.values():
                callee = self.repo.workflow_at(job.uses.value) if job.uses else None
                if callee:
                    declared = job.permissions is not None
                    passed = job.permissions if declared else workflow.permissions
                    found.setdefault(callee.path, []).append(passed)
        return found

    def _job(self, key: JobKey) -> tuple[Workflow, Job] | None:
        workflow = self.repo.workflows.get(key[0])
        job = workflow.jobs.get(key[1]) if workflow else None
        return (workflow, job) if workflow and job else None

    def _impacts(self, state: _State) -> list[Impact]:
        found = self._job(state.job)
        if found is None:
            return []
        workflow, job = found
        merged: dict[str, Impact] = {}
        for caller in self.callers.get(workflow.path, [None]):
            for impact in capabilities.impacts(workflow, job, state.event, self.settings, caller):
                merged.setdefault(impact.text, impact)
        return sorted(merged.values(), key=lambda i: -i.severity)

    def _rights(self, workflow: Workflow, job: Job) -> frozenset[str]:
        default = self.settings.default_token
        callers = self.callers.get(workflow.path, [None])
        granted = (capabilities.token(workflow, job, c, default).write for c in callers)
        return frozenset[str]().union(*granted)

    # -- outsider paths -------------------------------------------------------------------

    def _from_finding(self, finding: Finding) -> Iterator[AttackPath]:
        fact = finding.fact
        if finding.rule == "FP010" and finding.job:
            yield self._runner_path(finding, finding.job)
        if fact is None or fact.runs_at is None or fact.kind == DISPATCH:
            return
        groups: dict[tuple[str, ...], list[str]] = {}
        for event in sorted(fact.live):
            impacts = tuple(i.text for i in self._impacts(_State(fact.job, event)))
            groups.setdefault(impacts, []).append(event)
        for events in groups.values():
            event = min(
                events,
                key=lambda e: (sum(g.kind.holds for g in fact.live[e]), e == "workflow_run", e),
            )
            yield from self._search(finding, fact, event, events)

    def _search(
        self, finding: Finding, fact: Fact, event: str, events: list[str]
    ) -> Iterator[AttackPath]:
        """Breadth-first over pivots. A later job counts only if it adds a new impact."""
        start = _State(fact.job, event)
        opening = [*self._opening(fact, event), *self._travel(fact)]
        queue: deque[tuple[_State, list[PathStep], int]] = deque([(start, opening, 0)])
        seen = {start.job}
        reached: set[str] = set()
        while queue:
            state, steps, depth = queue.popleft()
            impacts = self._impacts(state)
            fresh = [i for i in impacts if i.text not in reached]
            if fresh and (depth == 0 or fresh[0].severity >= Severity.HIGH):
                yield self._path(finding, fact, event, events, steps, state, impacts)
                reached |= {i.text for i in impacts}
            if depth < limits.MAX_PATH_DEPTH:
                for target, step in self._pivots(state):
                    if target.job not in seen:
                        seen.add(target.job)
                        queue.append((target, [*steps, *step], depth + 1))

    def _opening(self, fact: Fact, event: str) -> Iterator[PathStep]:
        workflow = self.repo.workflows[fact.job[0]]
        if event != "workflow_run":
            yield PathStep(workflow.loc, f"An outsider {_OPENINGS.get(event, 'acts')} ({event}).")
            return
        upstream = self._upstream_workflow(workflow)
        if upstream:
            yield PathStep(
                upstream.loc,
                f"An outsider opens a pull request; '{upstream.name}' runs their code, "
                "with no secrets.",
            )
        else:
            yield PathStep(workflow.loc, "An outsider triggers the workflow this one waits for.")
        yield PathStep(
            workflow.loc, f"'{workflow.name}' then starts (workflow_run), fully trusted."
        )

    def _upstream_workflow(self, workflow: Workflow) -> Workflow | None:
        config = workflow.events.get("workflow_run")
        names = set(_texts(config.get("workflows") if config else None))
        return next(
            (
                w
                for w in self.repo.workflows.values()
                if w.name in names and set(w.events) & knowledge.OUTSIDER
            ),
            None,
        )

    def _travel(self, fact: Fact) -> Iterator[PathStep]:
        hops = fact.taints[0].hops if fact.taints else ()
        source = ", ".join(t.source for t in fact.taints)
        if fact.kind == ARTIFACT:
            yield PathStep(fact.loc, "Downloads an artifact whose content they control.")
        elif hops:
            yield PathStep(hops[0].loc, f"Their data enters: {source}.")
        # The first hop repeats the entry when both are on the same line.
        skip = 1 if hops and len(hops) > 1 and hops[0].text == "artifact downloaded" else 0
        for hop in hops[skip:] if fact.kind != ARTIFACT else ():
            yield PathStep(hop.loc, f"It travels on: {hop.text}.")
        if fact.kind == "checkout":
            yield PathStep(fact.loc, f"The job checks out their code ({source}).")
        if fact.runs_at:
            yield PathStep(fact.runs_at, f"Their code runs: {fact.runs}")

    def _pivots(self, state: _State) -> Iterator[tuple[_State, list[PathStep]]]:
        found = self._job(state.job)
        if found is None:
            return
        workflow, job = found
        if state.event not in knowledge.FORK_LIMITED:
            yield from self._dispatch_pivots(state, workflow, job)
        if capabilities.can_write_cache(workflow, job, state.event, self.settings):
            yield from self._cache_pivots(state, workflow, job)

    def _dispatch_pivots(
        self, state: _State, workflow: Workflow, job: Job
    ) -> Iterator[tuple[_State, list[PathStep]]]:
        """GITHUB_TOKEN may start workflow_dispatch and repository_dispatch runs."""
        rights = self._rights(workflow, job)
        for fact in self.dispatch:
            target = self.repo.workflows.get(fact.job[0])
            if target is None or fact.job == state.job or fact.runs_at is None:
                continue
            sources = frozenset[str]().union(*(t.events for t in fact.taints)) & set(target.events)
            for event, scope in (
                ("workflow_dispatch", "actions"),
                ("repository_dispatch", "contents"),
            ):
                if event in sources and scope in rights:
                    yield (
                        _State(fact.job, event),
                        [
                            PathStep(job.loc, f"{scope}: write lets it start '{target.name}'."),
                            PathStep(fact.runs_at, f"Its input lands in a script: {fact.runs}"),
                        ],
                    )

    def _cache_pivots(
        self, state: _State, workflow: Workflow, job: Job
    ) -> Iterator[tuple[_State, list[PathStep]]]:
        for target in self.repo.workflows.values():
            trusted = [
                e for e in target.events if e not in knowledge.OUTSIDER and e != "workflow_call"
            ]
            for other in target.jobs.values() if trusted else []:
                key = (target.path, other.id)
                if key != state.job and capabilities.restores_cache(target, other):
                    yield (
                        _State(key, trusted[0]),
                        [
                            PathStep(job.loc, "It poisons the default-branch cache."),
                            PathStep(
                                other.loc, f"'{target.name}' / {other.id} restores and uses it."
                            ),
                        ],
                    )

    # -- building results -----------------------------------------------------------------

    def _path(
        self,
        finding: Finding,
        fact: Fact,
        event: str,
        events: list[str],
        steps: list[PathStep],
        state: _State,
        impacts: list[Impact],
    ) -> AttackPath:
        gates = easiest_gates(fact, frozenset({event}))
        assumptions = self._assumptions(fact, event, impacts)
        severity = impacts[0].severity
        holding = any(g.kind.holds for g in gates)
        can = "; ".join(i.text for i in impacts)
        goal = f"Job '{state.job[1]}' in {state.job[0]} can now: {can}."
        return AttackPath(
            rule="FP100",
            severity=severity.lowered() if holding else severity,
            confidence="medium" if holding or impacts[0].assumed or fact.notes else "high",
            title=f"Outsider can {impacts[0].text}",
            steps=[*steps, PathStep(self._locate(state.job), goal)],
            impacts=[i.text for i in impacts],
            gates=gates,
            assumptions=assumptions,
            fix=finding.fix,
            events=events,
            suppressed=finding.suppressed,
        )

    def _locate(self, key: JobKey) -> Loc:
        found = self._job(key)
        return found[1].loc if found else Loc(key[0], 1)

    def _assumptions(self, fact: Fact, event: str, impacts: list[Impact]) -> list[str]:
        notes = list(fact.notes)
        if event == "pull_request_target" and self.settings.platform_guards:
            notes.append(
                "Public repositories without an event policy block pull_request_target by default "
                "since 2 December 2026. This path assumes a policy allows it."
            )
        workflow = self.repo.workflows[fact.job[0]]
        if event == "workflow_run" and self._upstream_workflow(workflow) is None:
            notes.append("The upstream workflow was not found; assumed to run on pull requests.")
        if any(i.assumed for i in impacts):
            notes.append("Token rights depend on the repository default, not visible here.")
        if any(g.kind.value == "environment" for g in easiest_gates(fact, frozenset({event}))):
            notes.append("Environment protection is not visible here; check that a rule is set.")
        return notes

    def _runner_path(self, finding: Finding, key: JobKey) -> AttackPath:
        workflow, job = self.repo.workflows[key[0]], self.repo.workflows[key[0]].jobs[key[1]]
        gates: list[Gate] = sorted(
            self.engine.reach(workflow, job, "pull_request") or [], key=lambda g: g.text
        )
        impact = "persist on a self-hosted runner and its network"
        return AttackPath(
            rule="FP100",
            severity=Severity.MEDIUM if any(g.kind.holds for g in gates) else Severity.HIGH,
            confidence="medium",
            title=f"Outsider can {impact}",
            steps=[
                PathStep(workflow.loc, "An outsider opens a pull request (pull_request)."),
                PathStep(job.loc, f"Job '{job.id}' runs their code on your own machine."),
                PathStep(job.loc, "Unless the runner is ephemeral, they can stay for later jobs."),
            ],
            impacts=[impact],
            gates=gates,
            assumptions=finding.notes,
            fix=finding.fix,
            events=["pull_request"],
            suppressed=finding.suppressed,
        )

    # -- supply chain ---------------------------------------------------------------------

    def _supply_chain(self, findings: list[Finding]) -> Iterator[AttackPath]:
        """One path per job that mixes movable tags with something worth stealing."""
        pins: dict[JobKey, list[Finding]] = {}
        for finding in findings:
            if finding.rule in ("FP007", "FP008") and finding.job:
                pins.setdefault(finding.job, []).append(finding)
        for key, group in pins.items():
            found = self._job(key)
            if found is None or found[1].uses:
                continue
            workflow, job = found
            event = next((e for e in workflow.events if e not in knowledge.FORK_LIMITED), None)
            impacts = [
                i for i in self._impacts(_State(key, event or "pull_request")) if not i.assumed
            ]
            if not impacts or impacts[0].severity < Severity.HIGH:
                continue
            can = "; ".join(i.text for i in impacts)
            bad = any(f.rule == "FP008" for f in group)
            yield AttackPath(
                rule="FP101",
                severity=Severity.CRITICAL if bad else Severity.MEDIUM,
                confidence="medium",
                title=f"A hijacked action in '{job.id}' ({workflow.path}) can {impacts[0].text}",
                steps=[
                    *(
                        PathStep(f.loc, "Whoever controls this tag swaps the code.")
                        for f in group[:10]
                    ),
                    PathStep(job.loc, f"It runs in this job and can: {can}."),
                ],
                impacts=[i.text for i in impacts],
                gates=[],
                assumptions=["Needs a compromise of the action's publisher first."],
                fix=group[0].fix,
                events=sorted(workflow.events),
                suppressed=all(f.suppressed for f in group),
            )


def _texts(node: Node | None) -> list[str]:
    return [t for i in items(node) if (t := scalar_text(i))]


def _ranked(paths: Iterable[AttackPath]) -> list[AttackPath]:
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(
        paths, key=lambda p: (-p.severity, order[p.confidence], p.rule, p.title, p.steps[0].loc)
    )
