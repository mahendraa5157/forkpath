from __future__ import annotations

import pytest
from helpers import check, job, repo_of, severities, steps

from forkpath.analysis import analyse
from forkpath.knowledge import checkout_is_guarded

SHA = "a" * 40


@pytest.mark.parametrize(
    ("uses", "count"),
    [
        ("vendor/tool@v1", 1),
        ("vendor/tool@main", 1),
        (f"vendor/tool@{SHA}", 0),
        ("actions/setup-node@v6", 0),
        ("./local", 0),
        ("docker://alpine:3", 1),
        (f"docker://alpine@sha256:{'b' * 64}", 0),
    ],
)
def test_pins(uses: str, count: int) -> None:
    assert len(severities(check(a=steps("push", f"- uses: {uses}")), "FP007")) == count


def test_supply_chain_path_needs_something_to_steal() -> None:
    risky = check(a=steps("push", "- uses: vendor/tool@v1"))
    assert [p.rule for p in risky.paths] == ["FP101"]
    harmless = steps("push", "- uses: vendor/tool@v1", head="permissions: {contents: read}")
    assert check(a=harmless).paths == []


def test_known_compromise() -> None:
    uses = "tj-actions/changed-files@0e58ed8671d6b60d0890c21b07f8835ace038e67"
    result = check(a=steps("push", f"- uses: {uses}"))
    assert severities(result, "FP008") == ["critical"]
    assert result.paths[0].severity.label == "critical"


def test_permissions() -> None:
    body = "- run: 'true'"
    assert severities(check(a=steps("push", body, head="name: x")), "FP006") == ["low"]
    assert severities(check(a=steps("push", body, head="permissions: write-all")), "FP006") == [
        "medium"
    ]
    assert severities(check(a=steps("push", body, head="permissions: {}")), "FP006") == []


def test_secrets() -> None:
    call = "on: push\npermissions: {}\njobs:\n  c:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"
    assert severities(check(a=call), "FP009") == ["low"]
    dump = "- run: 'true'\n  env: {S: '${{ toJSON(secrets) }}'}"
    assert severities(check(a=steps("push", dump)), "FP009") == ["medium"]


def test_self_hosted_runner() -> None:
    text = "on: EVENT\npermissions: {}\njobs:\n  j:\n    runs-on: [self-hosted, linux]\n    steps: [{run: make}]\n"
    exposed = check(a=text.replace("EVENT", "pull_request"))
    assert severities(exposed, "FP010") == ["high"]
    assert exposed.paths[0].events == ["pull_request"]
    assert severities(check(a=text.replace("EVENT", "push")), "FP010") == []


def test_conditions() -> None:
    fork = "github.event.pull_request.head.repo.fork == false"
    broken = job("pull_request_target", f"if: ${{{{ {fork} }}}} && true\nsteps: []")
    assert severities(check(a=broken), "FP011") == ["medium"]
    bot = job("pull_request_target", "if: github.actor == 'dependabot[bot]'\nsteps: []")
    assert severities(check(a=bot), "FP012") == ["low"]
    human = job("pull_request_target", "if: github.actor == 'me'\nsteps: []")
    assert severities(check(a=human), "FP012") == []


def test_cache_mode() -> None:
    text = "cache-mode: MODE\n" + steps("issues", "- run: 'true'")
    assert severities(check(a=text.replace("MODE", "write")), "FP013") == ["medium"]
    assert severities(check(a=text.replace("MODE", "read")), "FP013") == []


def test_credentials_in_artifact() -> None:
    body = "- uses: actions/checkout@v4\n- uses: actions/upload-artifact@UP\n  with:\n    path: .\n"
    hidden = "    include-hidden-files: true\n"
    assert severities(check(a=steps("push", body.replace("UP", "v3"))), "FP014") == ["medium"]
    assert severities(check(a=steps("push", body.replace("UP", "v4"))), "FP014") == []
    assert severities(check(a=steps("push", body.replace("UP", "v4") + hidden)), "FP014") == [
        "medium"
    ]


def test_ignore_comments() -> None:
    line = steps("push", "- uses: vendor/tool@v1 # forkpath: ignore[FP007]")
    above = steps("push", "# forkpath: ignore[FP001, FP007]\n- uses: vendor/tool@v1")
    other = steps("push", "- uses: vendor/tool@v1 # forkpath: ignore[FP001]")
    states = [
        next(f for f in check(a=t).findings if f.rule == "FP007").suppressed
        for t in (line, above, other)
    ]
    assert states == [True, True, False]
    assert all(p.suppressed for p in check(a=line).paths)
    strict = analyse(repo_of(a=line), honour_ignores=False)
    assert not any(f.suppressed for f in strict.findings)


@pytest.mark.parametrize(
    ("ref", "guarded"),
    [("v7", True), ("v8.1", True), ("main", True), ("v6.0.3", False), ("v6.1.0", True), ("6", True),
     ("v2.7.0", False), ("feature", False), ("", False), (SHA, None), ("v99999999999999", False)],
)  # fmt: skip
def test_checkout_versions(ref: str, guarded: bool | None) -> None:
    assert checkout_is_guarded(ref) is guarded
