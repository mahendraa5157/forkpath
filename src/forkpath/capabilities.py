"""What code running inside a job could use: token scopes, secrets, runner, caches."""

from __future__ import annotations

from dataclasses import dataclass

from forkpath import knowledge
from forkpath.expressions import contexts, find
from forkpath.findings import Severity
from forkpath.jobflow import Settings
from forkpath.model import Job, Workflow
from forkpath.yamltree import Map, Node, Scalar, items, scalar_text, scalars

_WRITE_IMPACT: dict[str, tuple[str, Severity]] = {
    "contents": ("push code, tags and releases (contents: write)", Severity.CRITICAL),
    "packages": ("publish packages (packages: write)", Severity.CRITICAL),
    "id-token": ("obtain cloud credentials through OIDC (id-token: write)", Severity.HIGH),
    "actions": ("start and cancel workflows (actions: write)", Severity.MEDIUM),
    "deployments": ("create deployments (deployments: write)", Severity.MEDIUM),
    "pages": ("change the GitHub Pages site (pages: write)", Severity.HIGH),
    "attestations": ("sign build attestations (attestations: write)", Severity.HIGH),
    "pull-requests": ("edit or approve pull requests (pull-requests: write)", Severity.MEDIUM),
    "issues": ("edit issues (issues: write)", Severity.MEDIUM),
}


@dataclass(frozen=True, slots=True)
class Impact:
    text: str
    severity: Severity
    assumed: bool = False


@dataclass(frozen=True, slots=True)
class Token:
    """Scopes granted; ``declared`` is false when the repository default applies."""

    write: frozenset[str]
    declared: bool
    everything: bool = False


def token(workflow: Workflow, job: Job, caller: Node | None = None, default: str = "") -> Token:
    node = job.permissions if job.permissions is not None else workflow.permissions
    if node is None:
        node = caller
    if node is None:
        if default == "write":
            return Token(frozenset(_WRITE_IMPACT) - {"id-token"}, declared=False)
        return Token(frozenset(), declared=False)
    if isinstance(node, Map):
        granted = {k.value for k, v in node.entries if scalar_text(v) == "write"}
        return Token(frozenset(granted), declared=True)
    if scalar_text(node) == "write-all":
        return Token(frozenset(_WRITE_IMPACT), declared=True, everything=True)
    return Token(frozenset(), declared=True)


def secret_names(workflow: Workflow, job: Job) -> list[str]:
    """Names (never values) of secrets the job references. ``*`` means all of them."""
    found: set[str] = set()
    for node in (job.node, workflow.env):
        for scalar in scalars(node):
            if "secrets" not in scalar.value.lower():
                continue
            for span in find(scalar.value):
                for ctx in contexts(span.expr):
                    if ctx.path[0] == "secrets":
                        found.add(ctx.path[1] if len(ctx.path) > 1 else "*")
    if scalar_text(job.secrets) == "inherit":
        found.add("*")
    found.discard("github_token")
    return sorted(n.upper() for n in found)


def is_self_hosted(job: Job) -> bool:
    node = job.runs_on
    labels = node.get("labels") if isinstance(node, Map) else node
    named = {i.value.lower() for i in items(labels) if isinstance(i, Scalar)}
    return "self-hosted" in named


def impacts(
    workflow: Workflow, job: Job, event: str, settings: Settings, caller: Node | None = None
) -> list[Impact]:
    """Everything valuable the job holds when ``event`` starts it, worst first."""
    found: list[Impact] = []
    if is_self_hosted(job):
        found.append(Impact("persist on a self-hosted runner and its network", Severity.HIGH))
    if event not in knowledge.FORK_LIMITED:
        names = secret_names(workflow, job)
        if names:
            text = "all secrets" if "*" in names else "secrets " + ", ".join(names[:8])
            found.append(Impact(f"steal {text}", Severity.CRITICAL))
        rights = token(workflow, job, caller, settings.default_token)
        found += [Impact(*_WRITE_IMPACT[s]) for s in sorted(rights.write) if s in _WRITE_IMPACT]
        if not rights.declared and settings.default_token == "unknown":  # noqa: S105
            text = "push code, if the repository's default token is read/write"
            found.append(Impact(text, Severity.MEDIUM, assumed=True))
    return sorted(found, key=lambda i: -i.severity)


def cache_mode(workflow: Workflow, job: Job) -> str:
    return (job.cache_mode or workflow.cache_mode or "").lower()


def can_write_cache(workflow: Workflow, job: Job, event: str, settings: Settings) -> bool:
    """Since June 2026 low-trust triggers only read the default-branch cache unless opted in."""
    if event not in knowledge.PRIVILEGED:
        return False
    mode = cache_mode(workflow, job)
    if not mode:
        return not settings.platform_guards
    return mode in ("write", "write-only")


def restores_cache(workflow: Workflow, job: Job) -> bool:
    if cache_mode(workflow, job) in ("none", "write-only"):
        return False
    for step in job.steps:
        if step.action in knowledge.CACHE_ACTIONS:
            return True
        if step.action.split("/")[-1].startswith("setup-"):
            for name in knowledge.SETUP_CACHE_INPUTS:
                node = step.input(name)
                if node and node.value.lower() not in ("", "false"):
                    return True
    return False


def mutable_third_party(uses: str) -> bool:
    """A remote reference outside GitHub's own organisations that its owner can repoint."""
    if uses.startswith(("./", "../", ".github/")):
        return False
    if uses.startswith("docker://"):
        return "@sha256:" not in uses
    owner = uses.split("/", 1)[0].lower()
    ref = uses.rpartition("@")[2] if "@" in uses else ""
    return owner not in ("actions", "github") and not knowledge.SHA.fullmatch(ref)
