"""Data shared by the flow engine: facts, workspace trees and expression scopes."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from forkpath import knowledge, taint
from forkpath.expressions import Expr, find, flows
from forkpath.knowledge import Kind
from forkpath.model import Job, Loc, Step
from forkpath.scenario import Gates
from forkpath.taint import Taint, Taints
from forkpath.yamltree import Map, Node, Scalar, scalar_text

type JobKey = tuple[str, str]
type Live = dict[str, Gates]  # event -> gates an outsider must pass

INJECTION = "injection"
DISPATCH = "dispatch-injection"
CHECKOUT = "checkout"
ARTIFACT = "artifact"
ENV_FILE = "env-file"
EVALUATED = "eval of a variable"

ALL_TEXT = Kind.TEXT | Kind.MULTILINE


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
    """Reading ``.head.sha`` from GitHub's JSON cannot yield shell syntax; from a file it can."""
    if not fields:
        return taints
    files = taint.of_kind(taints, Kind.FILE)
    return taint.merge(files, _project_api(tuple(t for t in taints if t not in files), fields))


def _project_api(taints: Taints, fields: tuple[str, ...]) -> Taints:
    if "base" in fields[:-1] or not taints:
        return ()
    last = fields[-1]
    if last in knowledge.SAFE_FIELDS:
        return taint.limit(taints, Kind.REF) if last in knowledge.REF_FIELDS else ()
    return taints


def is_authorisation(step: Step) -> bool:
    if step.action in knowledge.AUTHZ_ACTIONS:
        return True
    script = step.run or step.input("script")
    return bool(script and knowledge.AUTHZ_SCRIPT.search(script.value))


def environment_name(job: Job) -> str:
    node = job.environment
    return (scalar_text(node) or (node.text("name") if isinstance(node, Map) else None)) or "?"
