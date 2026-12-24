"""The one call that ties loading, data flow, rules and paths together."""

from __future__ import annotations

from pathlib import Path

from forkpath import rules
from forkpath.engine import Engine
from forkpath.facts import Settings
from forkpath.findings import Result
from forkpath.loader import load
from forkpath.model import Repo
from forkpath.paths import PathFinder


def analyse(repo: Repo, settings: Settings | None = None, *, honour_ignores: bool = True) -> Result:
    engine = Engine(repo, settings)
    engine.run()
    findings = rules.check(engine)
    if not honour_ignores:
        for finding in findings:
            finding.suppressed = False
    finder = PathFinder(engine)
    paths = finder.find(findings)
    return Result(rules.summarise(findings), paths, finder.truncated)


def scan(target: Path, settings: Settings | None = None) -> tuple[Repo, Result]:
    repo = load(target)
    return repo, analyse(repo, settings)
