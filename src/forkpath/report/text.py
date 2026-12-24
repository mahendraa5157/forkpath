"""Human-readable report: attack paths first, then the findings that matter."""

from __future__ import annotations

from collections import Counter

from forkpath.findings import RULES, AttackPath, Finding, Result, Severity
from forkpath.model import Loc, Repo
from forkpath.report.clean import block, visible

_COLOURS = {
    Severity.CRITICAL: "1;31",
    Severity.HIGH: "31",
    Severity.MEDIUM: "33",
    Severity.LOW: "36",
}


def render(repo: Repo, result: Result, minimum: Severity, *, colour: bool = False) -> str:
    out: list[str] = []
    paths = [p for p in result.paths if not p.suppressed and p.severity >= minimum]
    findings = [f for f in result.findings if not f.suppressed and f.severity >= minimum]
    if paths:
        out.append(f"ATTACK PATHS ({len(paths)})\n")
        for number, path in enumerate(paths, 1):
            out += _path(number, path, colour)
    if findings:
        out.append(f"FINDINGS ({len(findings)})\n")
        for finding in findings:
            out += _finding(finding, colour)
    out += _summary(repo, result, minimum)
    return "\n".join(out) + "\n"


def _tag(severity: Severity, colour: bool) -> str:
    text = severity.name
    return f"\033[{_COLOURS[severity]}m{text}\033[0m" if colour else text


def _at(loc: Loc) -> str:
    return f"{visible(loc.path)}:{loc.line}"


def _path(number: int, path: AttackPath, colour: bool) -> list[str]:
    out = [
        f"[{number}] {_tag(path.severity, colour)}  {visible(path.title)}",
        f"    {path.rule}, {path.confidence} confidence, via {visible(', '.join(path.events))}",
    ]
    for index, step in enumerate(path.steps, 1):
        out += [f"    {index}. {visible(step.text)}", f"       at {_at(step.loc)}"]
    out += [f"    Gate: {visible(g.text)}" for g in path.gates]
    out += [f"    Assumes: {visible(a)}" for a in path.assumptions]
    out += _fix(path.fix)
    return [*out, ""]


def _finding(finding: Finding, colour: bool) -> list[str]:
    rule = RULES[finding.rule]
    out = [
        f"{_tag(finding.severity, colour)}  {rule.id} {rule.name}  at {_at(finding.loc)}",
        f"    {visible(finding.message)}",
    ]
    out += [f"    Note: {visible(n)}" for n in finding.notes]
    out += _fix(finding.fix)
    return [*out, ""]


def _fix(text: str) -> list[str]:
    first, *rest = block(text)
    return [f"    Fix: {first}", *(f"         {line}" for line in rest)]


def _summary(repo: Repo, result: Result, minimum: Severity) -> list[str]:
    counts = Counter(f.severity for f in result.findings if not f.suppressed)
    text = ", ".join(f"{counts[s]} {s.label}" for s in sorted(Severity, reverse=True))
    active = sum(not p.suppressed for p in result.paths)
    out = [
        f"Scanned {len(repo.workflows)} workflows and {len(repo.actions)} actions: "
        f"{active} attack paths; findings: {text}."
    ]
    hidden = sum(n for s, n in counts.items() if s < minimum)
    if hidden:
        out.append(f"{hidden} findings below '{minimum.label}' are hidden; use --min-severity low.")
    if suppressed := sum(f.suppressed for f in result.findings):
        out.append(
            f"{suppressed} findings are suppressed by comments; use --no-ignore to see them."
        )
    if result.truncated:
        out.append("The path limit was reached; more paths exist.")
    out += [
        f"{'NOT ANALYSED' if d.fatal else 'Warning'}: {visible(d.message)} at {_at(d.loc)}"
        for d in repo.diagnostics
    ]
    return out
