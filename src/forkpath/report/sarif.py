"""SARIF 2.1.0. Attack paths become results with a ``codeFlow``, so viewers can step through."""

from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import quote

from forkpath import __version__
from forkpath.findings import RULES, AttackPath, Finding, Result, Severity
from forkpath.model import Diagnostic, Loc, Repo
from forkpath.report.clean import visible

SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
_SCORE = {"FP100": "9.0", "FP101": "6.0", "FP001": "8.0", "FP002": "8.0", "FP003": "8.0",
          "FP004": "8.0", "FP008": "9.5", "FP010": "8.0"}  # fmt: skip


def _message(text: str) -> dict[str, str]:
    """SARIF plain text still turns ``[a](b)`` into a link, so brackets are escaped."""
    safe = visible(text, 1000).replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return {"text": safe}


def _location(loc: Loc, text: str | None = None) -> dict[str, Any]:
    location: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(loc.path)},
            "region": {"startLine": max(loc.line, 1), "startColumn": max(loc.col, 1)},
        }
    }
    if text:
        location["message"] = _message(text)
    return location


def _rule(rule_id: str) -> dict[str, Any]:
    rule = RULES[rule_id]
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.summary},
        "properties": {
            "tags": ["security", f"external/cwe/{rule.cwe.lower()}"],
            "security-severity": _SCORE.get(rule.id, "4.0"),
        },
    }


def _result(
    rule: str, severity: Severity, text: str, loc: Loc, fingerprint: str, suppressed: bool
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": rule,
        "ruleIndex": list(RULES).index(rule),
        "level": _LEVEL[severity],
        "message": _message(text),
        "locations": [_location(loc)],
        "partialFingerprints": {"forkpath/v1": fingerprint},
        "properties": {"severity": severity.label},
    }
    if suppressed:
        result["suppressions"] = [{"kind": "inSource"}]
    return result


def _from_path(path: AttackPath) -> dict[str, Any]:
    entry = path.steps[-2] if len(path.steps) > 1 else path.steps[-1]
    conditions = [f"Gate: {g.text}." for g in path.gates]
    conditions += [f"Assumes: {a}" for a in path.assumptions]
    text = " ".join([f"{path.title}.", *conditions, f"Fix: {path.fix}"])
    result = _result(path.rule, path.severity, text, entry.loc, path.id, path.suppressed)
    flow = [{"location": _location(s.loc, s.text)} for s in path.steps]
    result["codeFlows"] = [{"threadFlows": [{"locations": flow}]}]
    result["properties"]["confidence"] = path.confidence
    return result


def _from_finding(finding: Finding) -> dict[str, Any]:
    raw = "\n".join([finding.rule, finding.loc.path, str(finding.job), finding.message])
    fingerprint = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
    text = " ".join([finding.message, *finding.notes, f"Fix: {finding.fix}"])
    result = _result(
        finding.rule, finding.severity, text, finding.loc, fingerprint, finding.suppressed
    )
    if finding.hops:
        result["relatedLocations"] = [_location(h.loc, h.text) for h in finding.hops]
    return result


def _notification(diagnostic: Diagnostic) -> dict[str, Any]:
    return {
        "level": "error" if diagnostic.fatal else "warning",
        "message": _message(diagnostic.message),
        "locations": [_location(diagnostic.loc)],
    }


def as_dict(repo: Repo, result: Result) -> dict[str, Any]:
    complete = not any(d.fatal for d in repo.diagnostics) and not result.truncated
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "forkpath",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": [_rule(r) for r in RULES],
                    }
                },
                "columnKind": "unicodeCodePoints",
                "invocations": [
                    {
                        "executionSuccessful": complete,
                        "toolExecutionNotifications": [_notification(d) for d in repo.diagnostics],
                    }
                ],
                "results": [_from_path(p) for p in result.paths]
                + [_from_finding(f) for f in result.findings],
            }
        ],
    }


def render(repo: Repo, result: Result) -> str:
    return json.dumps(as_dict(repo, result), indent=2, ensure_ascii=True) + "\n"
