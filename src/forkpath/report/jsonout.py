"""Machine-readable JSON with a versioned shape."""

from __future__ import annotations

import json
from typing import Any

from forkpath import __version__
from forkpath.findings import RULES, Result
from forkpath.model import Loc, Repo
from forkpath.report.clean import block, visible


def _loc(loc: Loc) -> dict[str, Any]:
    return {"path": loc.path, "line": loc.line, "column": loc.col}


def as_dict(repo: Repo, result: Result) -> dict[str, Any]:
    return {
        "schema": 1,
        "tool": {"name": "forkpath", "version": __version__},
        "complete": not any(d.fatal for d in repo.diagnostics) and not result.truncated,
        "paths": [
            {
                "id": p.id,
                "rule": p.rule,
                "severity": p.severity.label,
                "confidence": p.confidence,
                "title": visible(p.title),
                "events": p.events,
                "steps": [{**_loc(s.loc), "text": visible(s.text)} for s in p.steps],
                "impacts": [visible(i) for i in p.impacts],
                "gates": [{"kind": g.kind.value, "text": visible(g.text)} for g in p.gates],
                "assumptions": [visible(a) for a in p.assumptions],
                "fix": "\n".join(block(p.fix)),
                "suppressed": p.suppressed,
            }
            for p in result.paths
        ],
        "findings": [
            {
                "rule": f.rule,
                "name": RULES[f.rule].name,
                "severity": f.severity.label,
                **_loc(f.loc),
                "job": f.job[1] if f.job else None,
                "message": visible(f.message),
                "gates": [{"kind": g.kind.value, "text": visible(g.text)} for g in f.gates],
                "holds": any(g.kind.holds for g in f.gates),
                "notes": [visible(n) for n in f.notes],
                "fix": "\n".join(block(f.fix)),
                "suppressed": f.suppressed,
            }
            for f in result.findings
        ],
        "diagnostics": [
            {**_loc(d.loc), "message": visible(d.message), "fatal": d.fatal}
            for d in repo.diagnostics
        ],
    }


def render(repo: Repo, result: Result) -> str:
    return json.dumps(as_dict(repo, result), indent=2, ensure_ascii=True) + "\n"
