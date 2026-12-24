"""Inputs built to crash, hang or fool the scanner."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from helpers import check, repo_of, steps
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from forkpath import limits, scripts
from forkpath.analysis import analyse
from forkpath.scripts import Surroundings, js_outputs, read_shell

N = 200_000


@pytest.mark.parametrize(
    "script",
    [
        "a" * N,
        "$" * N,
        "${{" * (N // 3),
        "echo " * (N // 5),
        "gh api " + "x " * (N // 2),
        "curl api.github.com " * 5000,
        "\n".join(["git fetch " + "pull/" * 700] * 200),
        "\n".join(['echo "a=$b" >> $GITHUB_OUTPUT'] * 5000),
        "npm " + "-x " * (N // 3),
        "sed " + "-e " * (N // 3) + "s",
        "jq " + "--a " * (N // 4),
        "--json " + "a," * (N // 2),
        "{\n" * 5000,
        "a<<" * (N // 3),
        "bash " + "-c " * (N // 3) + "x",
        "./" * (N // 2),
        "'" * N,
        "return " * (N // 7) + "github.rest.pulls.get",
        "return\n" * 20_000 + "github.rest.pulls.get",
        "setOutput('a'," * 10_000 + "context.payload",
        "while " + "read " * (N // 5),
        "docker " + "\\\n" * 5000,
    ],
)
def test_no_pathological_script(script: str) -> None:
    start = time.perf_counter()
    read_shell(script, Surroundings(lambda _: (), {}))
    js_outputs(script)
    assert time.perf_counter() - start < 5


@settings(max_examples=150, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(st.sampled_from([
    "echo", "$X", "${{ github.event.issue.body }}", ">>", "$GITHUB_OUTPUT", "$GITHUB_ENV", "a=", "<<EOF",
    "EOF", "{", "}", "\n", "|", "tee -a", "cat", "X=", "'", '"', "\\\n", "`", "$(", ")", "# c", "\x00",
]), max_size=40))  # fmt: skip
def test_script_reader_is_total(parts: list[str]) -> None:
    read_shell(" ".join(parts), Surroundings(lambda _: (scripts.API_TAINT,), {"X": ()}))


_names = st.sampled_from(["on", "jobs", "a", "steps", "run", "uses", "with", "if", "needs", "env",
                          "permissions", "strategy", "matrix", "runs-on", "outputs", "secrets"])  # fmt: skip
_leaf = st.sampled_from(["issues", "a", "", "${{ github.event.issue.title }}", "./a", "x/y@v1",
                         "inherit", "write-all", "always()", "${{ needs.a.outputs.b }}"])  # fmt: skip
_tree = st.recursive(
    _leaf, lambda c: st.lists(c, max_size=4) | st.dictionaries(_names, c, max_size=5), max_leaves=30
)


@settings(max_examples=300, suppress_health_check=[HealthCheck.too_slow])
@given(_tree, _tree, _tree)
def test_any_shape_is_survivable(on: object, jobs: object, action: object) -> None:
    import json

    check(
        a=json.dumps({"on": on, "jobs": {"a": jobs, "b": {"steps": [jobs], "needs": "a"}}}),
        action_a=json.dumps({"runs": {"steps": [action]}, "outputs": action}),
    )


def test_many_jobs_and_events_stay_fast() -> None:
    jobs = "".join(
        f"  j{i}:\n    needs: [{', '.join(f'j{k}' for k in range(max(0, i - 5), i))}]\n"
        "    runs-on: x\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n"
        for i in range(300)
    )
    start = time.perf_counter()
    result = check(
        a="on: [issues, issue_comment, discussion]\npermissions: {contents: write}\njobs:\n" + jobs
    )
    assert time.perf_counter() - start < 5
    assert len(result.findings) >= 300


def test_long_needs_chain_does_not_overflow() -> None:
    jobs = "".join(f"  j{i}: {{needs: j{i + 1}, steps: []}}\n" for i in range(3000))
    check(a="on: issues\njobs:\n" + jobs)


def test_composite_fan_out_is_bounded() -> None:
    """Each action calls the next ten times: 10^n visits without a limit."""
    files = {
        f"action_x{i}": "runs:\n  using: composite\n  steps:\n" + f"    - uses: ./x{i + 1}\n" * 10
        for i in range(12)
    }
    start = time.perf_counter()
    repo = repo_of(a=steps("issues", "- uses: ./x0"), **files)
    analyse(repo)
    assert time.perf_counter() - start < 5
    assert any("too many composite actions" in d.message for d in repo.diagnostics)


def test_padding_cannot_hide_a_script() -> None:
    """Content past the analysis limit makes the scan incomplete instead of clean."""
    body = "- run: |\n" + "    true\n" * (limits.MAX_SCRIPT_LINES + 1) + "    make"
    repo = repo_of(a=steps("issues", body))
    analyse(repo)
    assert [d.message for d in repo.diagnostics] == ["script is too large to analyse fully"]


def test_path_limit_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "MAX_PATHS", 2)
    body = "\n".join("- run: echo ${{ github.event.issue.title }}" for _ in range(5))
    result = check(a=steps("issues", body))
    assert result.truncated


def test_source_never_executes_anything() -> None:
    """A cheap guard against someone adding a dangerous call later."""
    banned = (
        "subprocess",
        "os.system",
        "eval(",
        "exec(",
        "pickle",
        "yaml.load(",
        "socket",
        "urllib.request",
    )
    for path in (Path(__file__).parent.parent / "src").rglob("*.py"):
        source = path.read_text()
        assert not [
            b
            for b in banned
            if b in source.replace("_eval(", "").replace(".eval(", "").replace("def eval(", "")
        ], path
