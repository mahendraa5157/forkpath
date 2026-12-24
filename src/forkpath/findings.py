"""Result types shared by rules, paths and reports, and the rule catalogue."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum

from forkpath.jobflow import Fact, JobKey
from forkpath.model import Loc
from forkpath.scenario import Gate
from forkpath.taint import Hop


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    def lowered(self) -> Severity:
        return Severity(max(self - 1, Severity.LOW))


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    summary: str
    cwe: str


_CATALOGUE = [
    Rule("FP001", "code-injection", "Untrusted text is pasted into a script", "CWE-94"),
    Rule("FP002", "untrusted-checkout", "Pull request code in a privileged workflow", "CWE-829"),
    Rule("FP003", "untrusted-artifact", "Artifact from an untrusted run is executed", "CWE-829"),
    Rule(
        "FP004", "env-file-injection", "Untrusted data reaches GITHUB_ENV or GITHUB_PATH", "CWE-77"
    ),
    Rule(
        "FP005",
        "caller-input-injection",
        "A workflow or action input is pasted into a script",
        "CWE-94",
    ),
    Rule(
        "FP006", "broad-token", "The workflow token has more access than declared needs", "CWE-732"
    ),
    Rule("FP007", "unpinned-action", "Third-party action referenced by a movable tag", "CWE-829"),
    Rule("FP008", "compromised-action", "Action release with a published compromise", "CWE-506"),
    Rule("FP009", "broad-secrets", "All secrets are handed over at once", "CWE-522"),
    Rule(
        "FP010",
        "exposed-self-hosted-runner",
        "Fork code can run on a self-hosted runner",
        "CWE-653",
    ),
    Rule(
        "FP011",
        "always-true-condition",
        "The condition is a non-empty string, so always true",
        "CWE-571",
    ),
    Rule(
        "FP012",
        "spoofable-bot-check",
        "github.actor does not prove who wrote the change",
        "CWE-290",
    ),
    Rule("FP013", "writable-cache", "Untrusted trigger may write the shared cache", "CWE-349"),
    Rule("FP014", "credentials-in-artifact", "The checkout token may be uploaded", "CWE-522"),
    Rule("FP100", "outsider-attack-path", "An outsider can reach something valuable", "CWE-284"),
    Rule(
        "FP101",
        "supply-chain-path",
        "A hijacked action tag can reach something valuable",
        "CWE-829",
    ),
]
RULES: dict[str, Rule] = {rule.id: rule for rule in _CATALOGUE}


@dataclass(slots=True, eq=False)
class Finding:
    rule: str
    severity: Severity
    loc: Loc
    message: str
    fix: str
    job: JobKey | None = None
    gates: list[Gate] = field(default_factory=list)
    hops: tuple[Hop, ...] = ()
    notes: list[str] = field(default_factory=list)
    fact: Fact | None = None
    suppressed: bool = False


@dataclass(frozen=True, slots=True)
class PathStep:
    loc: Loc
    text: str


@dataclass(slots=True, eq=False)
class AttackPath:
    rule: str
    severity: Severity
    confidence: str
    title: str
    steps: list[PathStep]
    impacts: list[str]
    gates: list[Gate]
    assumptions: list[str]
    fix: str
    events: list[str]
    suppressed: bool = False

    @property
    def id(self) -> str:
        """Stable across line shifts, so results can be tracked between commits."""
        parts = [self.rule, self.title, *(f"{s.loc.path}:{s.text}" for s in self.steps)]
        return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:12]


@dataclass(slots=True)
class Result:
    findings: list[Finding] = field(default_factory=list)
    paths: list[AttackPath] = field(default_factory=list)
    truncated: bool = False
