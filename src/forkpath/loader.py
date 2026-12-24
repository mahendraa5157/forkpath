"""Find workflow and action files under a root and turn them into the model."""

from __future__ import annotations

import os
from pathlib import Path

from forkpath import limits, yamltree
from forkpath.model import Action, Diagnostic, Job, Loc, Repo, Step, Workflow
from forkpath.yamltree import Map, Node, Scalar, Seq, TreeError, items, scalar_text

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
_YAML = (".yml", ".yaml")


class LoadError(Exception):
    """The scan target itself is unusable."""


def load(target: Path) -> Repo:
    """Load a repository root or one workflow file."""
    repo = Repo()
    if target.is_symlink() and not target.exists():
        raise LoadError("target is a broken symlink")
    if target.is_file():
        _load_file(repo, target, _single_file_name(target), is_action=_is_action(target.name))
    elif target.is_dir():
        for path, is_action in _discover(repo, target):
            _load_file(repo, path, path.relative_to(target).as_posix(), is_action=is_action)
    else:
        raise LoadError("target does not exist")
    if not repo.workflows and not repo.actions and not repo.diagnostics:
        raise LoadError("no workflow or action files found")
    return repo


def _single_file_name(path: Path) -> str:
    parts = path.absolute().parts
    if len(parts) >= 3 and parts[-3:-1] == (".github", "workflows"):
        return "/".join(parts[-3:])
    return path.name


def _is_action(name: str) -> bool:
    return name.lower() in ("action.yml", "action.yaml")


def _discover(repo: Repo, root: Path) -> list[tuple[Path, bool]]:
    found: list[tuple[Path, bool]] = []
    workflows = root / ".github" / "workflows"
    seen = 0
    for folder, dirs, files in os.walk(root, followlinks=False):
        here = Path(folder)
        for name in dirs:
            linked = (here / name).is_symlink()
            if linked and (here, name) in ((root, ".github"), (root / ".github", "workflows")):
                loc = Loc((here / name).relative_to(root).as_posix(), 1)
                repo.diagnostics.append(Diagnostic(loc, "symlink not followed"))
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not (here / d).is_symlink())
        seen += len(files) + len(dirs)
        if seen > limits.MAX_DIR_ENTRIES:
            repo.diagnostics.append(Diagnostic(Loc(".", 1), "too many files; scan stopped early"))
            break
        for name in sorted(files):
            is_workflow = here == workflows and name.lower().endswith(_YAML)
            if not is_workflow and not _is_action(name):
                continue
            path = here / name
            if path.is_symlink():
                loc = Loc(path.relative_to(root).as_posix(), 1)
                repo.diagnostics.append(Diagnostic(loc, "symlink not followed"))
            else:
                found.append((path, not is_workflow))
    if len(found) > limits.MAX_FILES:
        repo.diagnostics.append(Diagnostic(Loc(".", 1), "too many workflow files; list truncated"))
    return found[: limits.MAX_FILES]


def _read(path: Path) -> str:
    if not path.is_file():
        raise TreeError("not a regular file")
    with path.open("rb") as handle:
        data = handle.read(limits.MAX_FILE_BYTES + 1)
    if len(data) > limits.MAX_FILE_BYTES:
        raise TreeError("file is too large")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TreeError("file is not valid UTF-8") from None


def _load_file(repo: Repo, path: Path, name: str, *, is_action: bool) -> None:
    try:
        text = _read(path)
        root, warnings = yamltree.parse(text)
        if not isinstance(root, Map):
            raise TreeError("top level is not a mapping", root.line)
        lines = text.splitlines()
        if is_action:
            repo.actions[name] = build_action(name, root, lines)
        else:
            repo.workflows[name] = build_workflow(name, root, lines)
    except TreeError as exc:
        repo.diagnostics.append(Diagnostic(Loc(name, exc.line), str(exc)))
    except OSError as exc:
        repo.diagnostics.append(Diagnostic(Loc(name, 1), exc.strerror or "cannot read file"))
    else:
        repo.diagnostics += [Diagnostic(Loc(name, n), m, fatal=False) for n, m in warnings]


def build_workflow(path: str, root: Map, lines: list[str]) -> Workflow:
    jobs = root.map("jobs")
    if jobs is None:
        raise TreeError("workflow has no jobs", root.line)
    on = root.get("on")
    call = on.map("workflow_call") if isinstance(on, Map) else None
    return Workflow(
        path=path,
        name=root.text("name") or path,
        events=_events(on),
        jobs={k.value: _job(path, k, v) for k, v in jobs.entries if isinstance(v, Map)},
        loc=Loc(path, root.line),
        env=root.map("env"),
        permissions=root.get("permissions"),
        call_outputs=_values(call.map("outputs") if call else None, "value"),
        cache_mode=root.text("cache-mode"),
        lines=lines,
    )


def build_action(path: str, root: Map, lines: list[str]) -> Action:
    runs = root.map("runs")
    return Action(
        path=path,
        directory=path.rpartition("/")[0],
        steps=_steps(path, runs.get("steps") if runs else None),
        outputs=_values(root.map("outputs"), "value"),
        defaults=_values(root.map("inputs"), "default"),
        lines=lines,
    )


def _events(on: Node | None) -> dict[str, Map | None]:
    if isinstance(on, Map):
        return {k.value: v if isinstance(v, Map) else None for k, v in on.entries}
    return {i.value: None for i in items(on) if isinstance(i, Scalar)}


def _values(node: Map | None, field: str) -> dict[str, Scalar]:
    """``{name: {field: scalar}}`` flattened to ``{name: scalar}``; names lower-cased."""
    result: dict[str, Scalar] = {}
    for key, value in node.entries if node else []:
        inner = value.get(field) if isinstance(value, Map) else None
        if isinstance(inner, Scalar):
            result[key.value.lower()] = inner
    return result


def _scalar(node: Node | None) -> Scalar | None:
    return node if isinstance(node, Scalar) else None


def _job(path: str, key: Scalar, node: Map) -> Job:
    return Job(
        id=key.value,
        loc=Loc(path, key.line, key.col),
        if_=_scalar(node.get("if")),
        needs=[t for i in items(node.get("needs")) if (t := scalar_text(i))],
        steps=_steps(path, node.get("steps")),
        env=node.map("env"),
        outputs=node.map("outputs"),
        permissions=node.get("permissions"),
        strategy=node.map("strategy"),
        runs_on=node.get("runs-on"),
        environment=node.get("environment"),
        uses=_scalar(node.get("uses")),
        with_=node.map("with"),
        secrets=node.get("secrets"),
        cache_mode=node.text("cache-mode"),
        node=node,
    )


def _steps(path: str, node: Node | None) -> list[Step]:
    """Steps in order. ``parallel:`` groups are flattened; the order inside is a guess."""
    steps: list[Step] = []
    pending = list(reversed(node.items)) if isinstance(node, Seq) else []
    while pending:
        item = pending.pop()
        if not isinstance(item, Map):
            continue
        if isinstance(group := item.get("parallel"), Seq):
            pending.extend(reversed(group.items))
            continue
        steps.append(
            Step(
                loc=Loc(path, item.line, item.col),
                index=len(steps),
                id=(item.text("id") or "").lower(),
                name=item.text("name") or "",
                uses=_scalar(item.get("uses")),
                run=_scalar(item.get("run")),
                with_=item.map("with"),
                env=item.map("env"),
                if_=_scalar(item.get("if")),
                working_directory=item.text("working-directory") or "",
            )
        )
    return steps
