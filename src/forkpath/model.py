"""Typed view of workflows and actions. Values stay as tree nodes so locations survive."""

from __future__ import annotations

from dataclasses import dataclass, field

from forkpath.yamltree import Map, Node, Scalar


@dataclass(frozen=True, slots=True, order=True)
class Loc:
    path: str
    line: int
    col: int = 1


@dataclass(slots=True, eq=False)
class Step:
    loc: Loc
    index: int
    id: str = ""
    name: str = ""
    uses: Scalar | None = None
    run: Scalar | None = None
    with_: Map | None = None
    env: Map | None = None
    if_: Scalar | None = None
    working_directory: str = ""

    @property
    def action(self) -> str:
        """Lower-cased ``owner/repo[/path]`` without the ref."""
        return self.uses.value.split("@", 1)[0].strip().lower() if self.uses else ""

    @property
    def ref(self) -> str:
        return self.uses.value.partition("@")[2].strip() if self.uses else ""

    def input(self, name: str) -> Scalar | None:
        """Action inputs are case-insensitive."""
        for key, value in self.with_.entries if self.with_ else []:
            if key.value.lower() == name and isinstance(value, Scalar):
                return value
        return None

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        if self.uses:
            return self.uses.value
        return f"step {self.index + 1}"


@dataclass(slots=True, eq=False)
class Job:
    id: str
    loc: Loc
    if_: Scalar | None = None
    needs: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    env: Map | None = None
    outputs: Map | None = None
    permissions: Node | None = None
    strategy: Map | None = None
    runs_on: Node | None = None
    environment: Node | None = None
    uses: Scalar | None = None
    with_: Map | None = None
    secrets: Node | None = None
    cache_mode: str | None = None
    node: Map | None = None


@dataclass(slots=True, eq=False)
class Workflow:
    path: str
    name: str
    events: dict[str, Map | None]
    jobs: dict[str, Job]
    loc: Loc
    env: Map | None = None
    permissions: Node | None = None
    call_outputs: dict[str, Scalar] = field(default_factory=dict)
    cache_mode: str | None = None
    lines: list[str] = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Action:
    path: str
    directory: str
    steps: list[Step]
    outputs: dict[str, Scalar]
    defaults: dict[str, Scalar]
    lines: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True, order=True)
class Diagnostic:
    """Something that stopped, or may have limited, the analysis of a file."""

    loc: Loc
    message: str
    fatal: bool = True


@dataclass(slots=True)
class Repo:
    workflows: dict[str, Workflow] = field(default_factory=dict)
    actions: dict[str, Action] = field(default_factory=dict)
    diagnostics: list[Diagnostic] = field(default_factory=list)

    def lines(self, path: str) -> list[str]:
        source = self.workflows.get(path) or self.actions.get(path)
        return source.lines if source else []

    def action_at(self, uses: str) -> Action | None:
        """Resolve ``./dir`` against the repository root. Lookup only, so it cannot escape."""
        directory = uses.split("@", 1)[0].removeprefix("./").strip("/")
        return next((a for a in self.actions.values() if a.directory == directory), None)

    def workflow_at(self, uses: str) -> Workflow | None:
        return self.workflows.get(uses.removeprefix("./")) if uses.startswith("./") else None
