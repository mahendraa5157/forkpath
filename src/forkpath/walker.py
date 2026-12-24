"""Walk one job step by step, tracking outputs, environment and workspace contents."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from forkpath import knowledge, limits, scripts, taint
from forkpath.expressions import find, without_json
from forkpath.facts import (
    ALL_TEXT,
    ARTIFACT,
    CHECKOUT,
    DISPATCH,
    ENV_FILE,
    EVALUATED,
    INJECTION,
    Fact,
    Live,
    Scope,
    StepOutputs,
    Tree,
    is_authorisation,
)
from forkpath.knowledge import OUTSIDER, PRIVILEGED, Kind
from forkpath.model import Job, Loc, Step, Workflow
from forkpath.scenario import NO_GATES, Gate, GateKind, Gates
from forkpath.taint import Taint, Taints
from forkpath.yamltree import Scalar

if TYPE_CHECKING:
    from forkpath.engine import Engine

_SCRIPT = "actions/github-script"

_GUARDED_EVENTS = frozenset({"pull_request_target", "workflow_run"})

_PULL_REF = re.compile(r"\bpull/.{0,200}(?:head|merge)", re.S)

_LOADER_VARS = re.compile(
    r"LD_\w+|DYLD_\w+|NODE_OPTIONS|BASH_ENV|ENV|PATH|PYTHON\w*|PERL5\w*|RUBYOPT|GIT_\w+|JAVA_\w+",
    re.I,
)

_VERSION_COMMENT = re.compile(r"#\s*(?:tag=)?(v?\d+(?:\.\d+){0,2})\b")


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
        return taint.limit(taint.merge(*(_as_file_text(g) for g in found)), ALL_TEXT | Kind.FILE)

    def _git_taint(self) -> Taints:
        """Commit messages and file names, when the checkout holds the attacker's commits."""
        live = self.scope.events & knowledge.FORK_LIMITED
        if any(not t.is_artifact for t in self.trees.values()):
            live |= PRIVILEGED & self.scope.events
        return (
            (Taint("file names and commit messages in the pull request", ALL_TEXT, live),)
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
            events = knowledge.ANY_EVENT if action in knowledge.API_ACTIONS else OUTSIDER
            source = Taint(f"output of {action}", known[1], events)
            outputs.patterns.append((known[0], taint.via((source,), step.loc, "action output")))
        if refs := knowledge.REF_OUTPUTS.get(action):
            outputs.patterns.append((refs, (Taint(f"output of {action}", Kind.REF, OUTSIDER),)))
        if names := knowledge.PASS_THROUGH.get(action):
            passed = taint.merge(*(self.scope.value(step.input(n)) for n in names))
            outputs.named["*"] = taint.via(passed, step.loc, f"copied by {action}")
        if action in knowledge.IMPLICIT_ISSUE_BODY and not outputs.named.get("*"):
            events = frozenset({"issues", "issue_comment"})
            outputs.named["*"] = (Taint("issue body read by the action", ALL_TEXT, events),)
        if action in knowledge.FILE_READERS:
            path = step.input("path")
            outputs.named["*"] = self._readable(step, path.value if path else "")
        if action == _SCRIPT and (script := step.input("script")):
            for name, kind in scripts.js_outputs(script.value).items():
                source = Taint(scripts.API_TAINT.source, kind, scripts.API_TAINT.events)
                outputs.named[name] = taint.via((source,), step.loc, "returned by script")

    def _sanitised_output(self, step: Step, action: str) -> bool:
        """dorny/paths-filter escapes for the shell on request; changed-files does since v41."""
        if action == "dorny/paths-filter":
            style = step.input("list-files")
            return style is None or style.value.lower() not in ("csv", "json")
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
        source = Taint("artifact from another workflow run", Kind.FILE | ALL_TEXT, PRIVILEGED)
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
        else Taint("files from the checked-out pull request", ALL_TEXT, t.events)
        for t in taints
    )


def _is_branch_name(source: str) -> bool:
    return source.endswith(("head_ref", ".head.ref", ".head_branch"))
