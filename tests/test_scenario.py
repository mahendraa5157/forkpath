from __future__ import annotations

import pytest

from forkpath.scenario import GateKind, Scenario, ignores_needs, is_always_true_string


@pytest.mark.parametrize(
    ("event", "text", "expected"),
    [
        # Fork checks stop outsiders, in either order and form.
        ("pull_request_target", "github.event.pull_request.head.repo.full_name == github.repository", False),
        ("pull_request_target", "github.repository == github.event.pull_request.head.repo.full_name", False),
        ("pull_request_target", "github.event.pull_request.head.repo.fork == false", False),
        ("pull_request_target", "!github.event.pull_request.head.repo.fork", False),
        ("pull_request_target", "github.event.pull_request.head.repo.fork", True),
        ("pull_request_target", "github.event.pull_request.head.repo.full_name != github.repository", True),
        ("workflow_run", "github.event.workflow_run.head_repository.full_name == github.repository", False),
        # Association checks.
        ("issue_comment", "github.event.comment.author_association == 'OWNER'", False),
        ("issue_comment", "contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)", False),
        ("issue_comment", "contains('OWNER,MEMBER', github.event.comment.author_association)", False),
        ("issue_comment", "github.event.comment.author_association != 'NONE'", None),
        # The issue author is not the commenter, so this proves nothing about the commenter.
        ("issue_comment", "github.event.issue.author_association == 'OWNER'", None),
        # pull_request is null on issue_comment, so this check silently passes.
        ("issue_comment", "github.event.pull_request.author_association != 'NONE'", True),
        # Event routing.
        ("issue_comment", "github.event_name == 'push'", False),
        ("issue_comment", "github.event_name == 'push' || github.event_name == 'issue_comment'", True),
        ("issue_comment", "startsWith(github.ref, 'refs/tags/')", False),
        ("pull_request", "github.ref == 'refs/heads/main'", False),
        ("issue_comment", "github.ref == 'refs/heads/main'", None),
        # Identity.
        ("issue_comment", "github.actor == 'maintainer'", False),
        ("issue_comment", "github.actor == github.repository_owner", False),
        ("pull_request_target", "github.event.pull_request.user.login == 'dependabot[bot]'", False),
        ("pull_request_target", "github.actor == 'dependabot[bot]'", None),
        ("issues", "github.repository == 'org/repo'", None),
        # Unknown and invalid input must never hide a job.
        ("issues", "vars.ENABLED == 'yes'", None),
        ("issues", "github.actor == \"maintainer\"", None),
        ("issues", "", True),
        ("issues", "always()", True),
    ],
)  # fmt: skip
def test_conditions_as_seen_by_an_outsider(event: str, text: str, expected: bool | None) -> None:
    assert Scenario(event).condition(text).known is expected


def kinds(event: str, text: str) -> set[GateKind]:
    return {g.kind for g in Scenario(event).condition(text).if_true}


def test_gates_are_collected() -> None:
    prt = "pull_request_target"
    assert kinds(prt, "contains(github.event.pull_request.labels.*.name, 'safe')") == {
        GateKind.LABEL
    }
    assert kinds(prt, "github.event.label.name == 'safe'") == {GateKind.LABEL}
    assert kinds(prt, "github.actor == 'dependabot[bot]'") == {GateKind.BOT}
    assert kinds(prt, "github.event.pull_request.merged == true") == {GateKind.PERMISSION}
    assert kinds(prt, "github.event.pull_request.merged") == {GateKind.PERMISSION}


def test_attacker_takes_the_easier_branch() -> None:
    text = "github.event.label.name == 'safe' || vars.X == 'y'"
    assert kinds("pull_request_target", text) == set()
    both = "github.event.label.name == 'safe' && vars.X == 'y'"
    assert kinds("pull_request_target", both) == {GateKind.LABEL}


def test_negated_label_is_not_a_gate() -> None:
    text = "!contains(github.event.issue.labels.*.name, 'wontfix')"
    assert kinds("issues", text) == set()


def test_workflow_run_upstream_event() -> None:
    scenario = Scenario("workflow_run", frozenset({"pull_request"}))
    assert scenario.condition("github.event.workflow_run.event == 'push'").known is False
    assert scenario.condition("github.event.workflow_run.event == 'pull_request'").known is None


def test_string_conditions_are_always_true() -> None:
    fork = "github.event.pull_request.head.repo.fork == false"
    assert is_always_true_string(f"${{{{ {fork} }}}} && true")
    assert is_always_true_string(f"${{{{ {fork} }}}}\n")
    assert not is_always_true_string(f"${{{{ {fork} }}}}")
    assert Scenario("pull_request_target").condition(f"${{{{ {fork} }}}}\n").known is True


def test_status_functions() -> None:
    assert ignores_needs("always() && x")
    assert ignores_needs("${{ !cancelled() }}")
    assert not ignores_needs("success()")
