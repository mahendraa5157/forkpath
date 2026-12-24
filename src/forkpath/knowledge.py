"""Facts about GitHub and popular actions, kept as data so they are easy to review.

``DATA_DATE`` states when they were last checked against the public documentation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Flag, auto

DATA_DATE = "2026-12-23"


class Kind(Flag):
    TEXT = auto()  # free text the attacker writes: can break out of a script
    MULTILINE = auto()  # may contain newlines: can add lines to $GITHUB_ENV
    REF = auto()  # names a commit or repository the attacker controls
    FILE = auto()  # content of attacker-supplied files


PR_EVENTS = frozenset({"pull_request", "pull_request_target"})
REVIEW_EVENTS = frozenset({"pull_request_review", "pull_request_review_comment"})
# Fork runs of these get a read-only token and no secrets.
FORK_LIMITED = frozenset({"pull_request"}) | REVIEW_EVENTS
# An account without write access can cause these, and they run with the base repository's rights.
PRIVILEGED = frozenset(
    {
        "pull_request_target",
        "issue_comment",
        "issues",
        "discussion",
        "discussion_comment",
        "commit_comment",
        "workflow_run",
        "fork",
        "watch",
    }
)
OUTSIDER = FORK_LIMITED | PRIVILEGED
# Data fetched through the API stays attacker-written even when a maintainer starts the run.
ANY_EVENT = OUTSIDER | {"push", "schedule", "workflow_dispatch", "repository_dispatch", "release"}

_EVENTS_FOR_OBJECT: dict[str, frozenset[str]] = {
    "issue": frozenset({"issues", "issue_comment"}),
    "pull_request": PR_EVENTS | REVIEW_EVENTS,
    "comment": frozenset(
        {"issue_comment", "discussion_comment", "commit_comment", "pull_request_review_comment"}
    ),
    "review": frozenset({"pull_request_review"}),
    "discussion": frozenset({"discussion", "discussion_comment"}),
    "workflow_run": frozenset({"workflow_run"}),
    "changes": frozenset({"issues", "discussion"}) | PR_EVENTS,
    "pages": frozenset({"gollum"}),
    "commits": frozenset({"push"}),
    "head_commit": frozenset({"push"}),
    "merge_group": frozenset({"merge_group"}),
    "client_payload": frozenset({"repository_dispatch"}),
    "inputs": frozenset({"workflow_dispatch"}),
}

_T, _M, _R = Kind.TEXT, Kind.TEXT | Kind.MULTILINE, Kind.REF
_IDENTITY = {"author.name": _T, "author.email": _T, "committer.name": _T, "committer.email": _T}
_HEAD = {
    "head.ref": _T | _R,
    "head.label": _T,
    "head.sha": _R,
    "head.repo.default_branch": _T,
    "head.repo.description": _T,
    "head.repo.homepage": _T,
    "head.repo.full_name": _R,
    "head.repo.clone_url": _R,
    "head.repo.html_url": _R,
    "head.repo.git_url": _R,
    "head.repo.ssh_url": _R,
}
_FIELDS: dict[str, dict[str, Kind]] = {
    "issue": {"title": _T, "body": _M},
    "pull_request": {"title": _T, "body": _M, "merge_commit_sha": _R, **_HEAD},
    "comment": {"body": _M},
    "review": {"body": _M},
    "discussion": {"title": _T, "body": _M},
    "changes": {"title.from": _T, "body.from": _M},
    "pages": {"*.page_name": _T, "*.title": _T},
    "commits": {"*.message": _M, **{f"*.{k}": v for k, v in _IDENTITY.items()}},
    "head_commit": {"message": _M, **_IDENTITY},
    "merge_group": {
        "head_commit.message": _M,
        **{f"head_commit.{k}": v for k, v in _IDENTITY.items()},
    },
    "workflow_run": {
        "head_branch": _T | _R,
        "head_sha": _R,
        "head_commit.id": _R,
        "display_title": _T,
        "head_commit.message": _M,
        **{f"head_commit.{k}": v for k, v in _IDENTITY.items()},
        "head_repository.description": _T,
        "head_repository.full_name": _R,
        "head_repository.html_url": _R,
        "pull_requests.*.head.ref": _T | _R,
        "pull_requests.*.head.sha": _R,
    },
    "client_payload": {"*": _M},
    "inputs": {"*": _M},
}


@dataclass(frozen=True, slots=True)
class Source:
    kind: Kind
    events: frozenset[str]


def _matches(path: tuple[str, ...], pattern: tuple[str, ...]) -> bool:
    """Equal, or ``path`` names an object that contains the field (``toJSON(github.event)``)."""
    return all("*" in (p, q) or p == q for p, q in zip(path, pattern, strict=False)) and len(
        path
    ) <= len(pattern)


def _patterns() -> list[tuple[tuple[str, ...], Kind, frozenset[str]]]:
    rows: list[tuple[tuple[str, ...], Kind, frozenset[str]]] = [
        (("github", "head_ref"), _T | _R, PR_EVENTS)
    ]
    for obj, fields in _FIELDS.items():
        for field, kind in fields.items():
            path = ("github", "event", obj, *field.split("."))
            rows.append((path, kind, _EVENTS_FOR_OBJECT[obj]))
    return rows


_PATTERNS = _patterns()


def github_source(path: tuple[str, ...]) -> Source | None:
    """Is this ``github.*`` lookup attacker-influenced, how, and on which events?"""
    if path[:3] in (("github", "event", "client_payload"), ("github", "event", "inputs")):
        path = path[:4]
    kind, events = Kind(0), frozenset[str]()
    for pattern, k, e in _PATTERNS:
        if _matches(path, pattern):
            whole_object = len(path) < len(pattern)
            kind |= (k | Kind.MULTILINE) if whole_object and Kind.TEXT in k else k
            events |= e
    return Source(kind, events) if kind else None


# --- Values read from GitHub API objects -------------------------------------------------------
# After `fromJSON(api_result)`, these fields cannot carry shell syntax.
SAFE_FIELDS = frozenset(
    "sha number id node_id mergeable merged draft state created_at updated_at url html_url "
    "login conclusion status type locked additions deletions changed_files".split()
)
REF_FIELDS = frozenset({"sha", "ref"})

# --- Actions whose input is code ---------------------------------------------------------------
CODE_INPUTS: dict[str, tuple[str, ...]] = {
    "actions/github-script": ("script",),
    "azure/cli": ("inlinescript",),
    "azure/powershell": ("inlinescript",),
    "appleboy/ssh-action": ("script",),
    "addnab/docker-run-action": ("run",),
    "nick-fields/retry": ("command",),
    "nick-invision/retry": ("command",),
    "cardinalby/js-eval-action": ("expression",),
    "jannekem/run-python-script-action": ("script",),
    "mikefarah/yq": ("cmd",),
    "reactivecircus/android-emulator-runner": ("script",),
    "cross-platform-actions/action": ("run",),
    "gradle/gradle-build-action": ("arguments",),
    "gautamkrishnar/keepalive-workflow": (),
}

# --- Actions with attacker-influenced outputs --------------------------------------------------
_FILES_OUT = re.compile(
    r"^(?!any_|only_)(?!.*_count$)(?:.*_files|files|all|added|modified|removed|renamed)", re.I
)
TAINTED_OUTPUTS: dict[str, tuple[re.Pattern[str], Kind]] = {
    "tj-actions/changed-files": (_FILES_OUT, _T),
    "tj-actions/verify-changed-files": (_FILES_OUT, _T),
    "jitterbit/get-changed-files": (_FILES_OUT, _T),
    "trilom/file-changes-action": (_FILES_OUT, _T),
    "dorny/paths-filter": (re.compile(r"_files$"), _T),
    "tj-actions/branch-names": (re.compile(r"^(current_branch|head_ref_branch)$"), _T | _R),
    "xt0rted/pull-request-comment-branch": (re.compile(r"^head_ref$"), _T | _R),
    "eficode/resolve-pr-refs": (re.compile(r"^head_ref$"), _T | _R),
    "alessbell/pull-request-comment-branch": (re.compile(r"^head_ref$"), _T | _R),
    "gotson/pull-request-comment-branch": (re.compile(r"^head_ref$"), _T | _R),
    "potiuk/get-workflow-origin": (
        re.compile(r"^(sourceheadbranch|pullrequestlabels)$"),
        _T | _R,
    ),
    "peter-evans/find-comment": (re.compile(r"^comment-body$"), _M),
    "xt0rted/slash-command-action": (re.compile(r"^command-arguments$"), _T),
    "octokit/request-action": (re.compile(r"^data$"), _M | _R),
    "octokit/graphql-action": (re.compile(r"^data$"), _M | _R),
}
# These read the API, so their data is attacker-written on every event, scheduled runs included.
API_ACTIONS = frozenset(
    {"octokit/request-action", "octokit/graphql-action", "peter-evans/find-comment"}
)
# Outputs that only name an attacker commit (safe in scripts, unsafe to check out and run).
REF_OUTPUTS: dict[str, re.Pattern[str]] = {
    "xt0rted/pull-request-comment-branch": re.compile(r"^head_sha$"),
    "eficode/resolve-pr-refs": re.compile(r"^head_sha$"),
    "alessbell/pull-request-comment-branch": re.compile(r"^head_sha$"),
    "gotson/pull-request-comment-branch": re.compile(r"^head_sha$"),
    "potiuk/get-workflow-origin": re.compile(r"^sourceheadsha$"),
    "github/branch-deploy": re.compile(r"^(ref|sha)$"),
    "github/command": re.compile(r"^(ref|sha)$"),
}
# Outputs echo an input: {action: inputs that flow to every output}.
PASS_THROUGH: dict[str, tuple[str, ...]] = {
    "frabert/replace-string-action": ("string", "replace-with"),
    "actions-ecosystem/action-regex-match": ("text",),
    "mad9000/actions-find-and-replace-string": ("source", "replace"),
    "ashley-taylor/regex-property-action": ("value",),
    "ashley-taylor/read-json-property-action": ("json",),
    "kaisugi/action-regex-match": ("text",),
    "haya14busa/action-cond": ("if_true", "if_false"),
    "zentered/issue-forms-body-parser": ("body",),
    "stefanbuck/github-issue-parser": ("issue-body",),
    "peter-murray/issue-body-parser-action": ("body",),
    "bluwy/substitute-string-action": ("_input-text",),
}
# Parse an issue body on their own when no input is given.
IMPLICIT_ISSUE_BODY = frozenset(
    {
        "stefanbuck/github-issue-parser",
        "zentered/issue-forms-body-parser",
        "peter-murray/issue-body-parser-action",
        "peter-murray/issue-forms-body-parser",
        "issue-ops/parser",
    }
)
# Outputs hold the content of a file named by an input.
FILE_READERS = frozenset(
    {
        "juliangruber/read-file-action",
        "andstor/file-reader-action",
        "jaywcjlove/github-action-read-file",
        "guibranco/github-file-reader-action-v2",
        "komorebitech/read-files-action",
    }
)
CROSS_RUN_DOWNLOADS = frozenset(
    {
        "dawidd6/action-download-artifact",
        "aochmann/actions-download-artifact",
        "ishworkh/docker-image-artifact-download",
        "ishworkh/container-image-artifact-download",
        "marcofaggian/action-download-multiple-artifacts",
        "levonet/action-download-last-artifact",
        "blablacar/action-download-last-artifact",
        "redhat-plumbers-in-action/download-artifact",
    }
)
# Actions that verify the caller. Their result handling cannot be proven, so: a gate, not a wall.
AUTHZ_ACTIONS = frozenset(
    {
        "actions-cool/check-user-permission",
        "prince-chrismc/check-actor-permissions-action",
        "lannonbr/repo-permission-check-action",
        "sushichop/action-repository-permission",
        "shogo82148/actions-check-permissions",
        "themoddinginquisition/actions-team-membership",
        "tspascoal/get-user-teams-membership",
        "im-open/is-actor-authorized",
        "skjnldsv/check-actor-permission",
        "octokit-plugins/check-permission",
    }
)
AUTHZ_SCRIPT = re.compile(
    r"collaborators/\S{1,200}/permission|getCollaboratorPermissionLevel|checkCollaborator"
    r"|checkMembershipForUser|getMembershipForUserInOrg|memberships/",
    re.I,
)
# Actions that build or run whatever is in the workspace.
WORKSPACE_EXECUTORS = frozenset(
    {
        "docker/build-push-action",
        "docker/bake-action",
        "pre-commit/action",
        "gradle/gradle-build-action",
        "goreleaser/goreleaser-action",
        "bahmutov/npm-install",
        "cypress-io/github-action",
        "borales/actions-yarn",
        "actions-rs/cargo",
        "pypa/cibuildwheel",
        "wagoid/commitlint-github-action",
        "pnpm/action-setup",
        "oxsecurity/megalinter",
        "super-linter/super-linter",
        "github/super-linter",
        "sonarsource/sonarcloud-github-action",
        "sonarsource/sonarqube-scan-action",
        "treosh/lighthouse-ci-action",
        "chromaui/action",
        "peaceiris/actions-mdbook",
        "jamesives/github-pages-deploy-action",
    }
)

# --- actions/checkout fork guard ---------------------------------------------------------------
CHECKOUT = "actions/checkout"
GUARD_OPT_OUT = "allow-unsafe-pr-checkout"
_FIRST_GUARDED = {2: (8, 0), 3: (7, 0), 4: (4, 0), 5: (1, 0), 6: (1, 0)}
_GUARDED_SHAS = {
    "0717577d45739eb3c851188b29f50ed6c0b2194e": "v2.8.0",
    "a37ce9120846195fa4ece8f58b268e6043cb2f26": "v3.7.0",
    "11d5960a326750d5838078e36cf38b85af677262": "v4.4.0",
    "fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09": "v5.1.0",
    "d23441a48e516b6c34aea4fa41551a30e30af803": "v6.1.0",
    "9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0": "v7.0.0",
    "3d3c42e5aac5ba805825da76410c181273ba90b1": "v7.0.1",
}
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_VERSION = re.compile(r"v?(\d{1,6})(?:\.(\d{1,6}))?(?:\.(\d{1,6}))?")


def version_of(ref: str) -> tuple[int, ...] | None:
    match = _VERSION.fullmatch(ref)
    return tuple(int(g) for g in match.groups() if g is not None) if match else None


def checkout_is_guarded(ref: str) -> bool | None:
    """Does this ``actions/checkout`` ref refuse fork PR code? ``None`` = unknown commit.

    Comments such as ``# v7`` are deliberately ignored: they are not verified by anything.
    """
    if SHA.fullmatch(ref):
        return True if ref in _GUARDED_SHAS else None
    version = version_of(ref)
    if version is None:
        return ref in ("main", "master")
    if version[0] >= 7:
        return True
    first = _FIRST_GUARDED.get(version[0])
    if first is None:
        return False
    return len(version) == 1 or (*version[1:], 0)[:2] >= first


# --- Known-bad releases ------------------------------------------------------------------------
# Tags of these actions were repointed at credential-stealing code; see the advisories.
COMPROMISED: dict[str, tuple[str, frozenset[str]]] = {
    "tj-actions/changed-files": (
        "CVE-2025-30066",
        frozenset({"0e58ed8671d6b60d0890c21b07f8835ace038e67"}),
    ),
    "reviewdog/action-setup": (
        "CVE-2025-30154",
        frozenset({"f0d342d24037bb11d26b9bd8496e0808ba32e9ec"}),
    ),
}

CACHE_ACTIONS = frozenset({"actions/cache", "actions/cache/restore", "swatinem/rust-cache"})
SETUP_CACHE_INPUTS = ("cache", "bundler-cache", "enable-cache", "cache-dependency-path")
