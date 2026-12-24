from __future__ import annotations

import textwrap

from forkpath import yamltree
from forkpath.analysis import analyse
from forkpath.findings import Result
from forkpath.jobflow import Settings
from forkpath.loader import build_action, build_workflow
from forkpath.model import Repo
from forkpath.yamltree import Map


def repo_of(**files: str) -> Repo:
    """``ci="..."`` becomes .github/workflows/ci.yml; ``action_x`` becomes x/action.yml."""
    repo = Repo()
    for name, text in files.items():
        source = textwrap.dedent(text)
        root, _ = yamltree.parse(source)
        assert isinstance(root, Map)
        if name.startswith("action_"):
            path = f"{name.removeprefix('action_')}/action.yml"
            repo.actions[path] = build_action(path, root, source.splitlines())
        else:
            path = f".github/workflows/{name}.yml"
            repo.workflows[path] = build_workflow(path, root, source.splitlines())
    return repo


def check(settings: Settings | None = None, **files: str) -> Result:
    return analyse(repo_of(**files), settings)


def job(event: str, body: str, *, head: str = "permissions: {contents: write}") -> str:
    """One-job workflow; ``body`` holds job keys including ``steps``."""
    inner = textwrap.indent(textwrap.dedent(body).strip("\n"), "    ")
    return f"on: {event}\n{head}\njobs:\n  j:\n    runs-on: ubuntu-latest\n{inner}\n"


def steps(event: str, body: str, **kwargs: str) -> str:
    inner = textwrap.indent(textwrap.dedent(body).strip("\n"), "  ")
    return job(event, f"steps:\n{inner}", **kwargs)


def severities(result: Result, rule: str) -> list[str]:
    return [f.severity.label for f in result.findings if f.rule == rule]


def outsider(result: Result) -> list[str]:
    return [p.severity.label for p in result.paths if p.rule == "FP100"]
