from __future__ import annotations

from pathlib import Path

import pytest
from conftest import MakeRepo

from forkpath import limits
from forkpath.loader import LoadError, load

MINIMAL = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"


def test_event_forms(make_repo: MakeRepo) -> None:
    job = "jobs: {a: {runs-on: x, steps: []}}\n"
    root = make_repo(
        {
            "a.yml": "on: push\n" + job,
            "b.yaml": "on: [push, pull_request]\n" + job,
            "c.yml": "on:\n  push:\n    branches: [main]\n  issues:\n" + job,
        }
    )
    repo = load(root)
    assert [list(w.events) for w in repo.workflows.values()] == [
        ["push"],
        ["push", "pull_request"],
        ["push", "issues"],
    ]


def test_actions_and_parallel_steps(make_repo: MakeRepo) -> None:
    root = make_repo(
        {
            "a.yml": """
                on: push
                jobs:
                  a:
                    runs-on: x
                    steps:
                      - parallel:
                          - run: one
                          - run: two
                      - run: three
                """,
            "tools/x/action.yml": "runs:\n  using: composite\n  steps:\n    - run: echo\n",
        }
    )
    repo = load(root)
    steps = repo.workflows[".github/workflows/a.yml"].jobs["a"].steps
    assert [s.run.value for s in steps if s.run] == ["one", "two", "three"]
    assert repo.action_at("./tools/x") is not None
    assert repo.action_at("./../../etc") is None


def test_single_file(make_repo: MakeRepo) -> None:
    root = make_repo({"a.yml": MINIMAL})
    assert list(load(root / ".github/workflows/a.yml").workflows) == [".github/workflows/a.yml"]


def test_symlinks_are_reported_not_followed(make_repo: MakeRepo, tmp_path: Path) -> None:
    root = make_repo({"a.yml": MINIMAL})
    (root / ".github/workflows/evil.yml").symlink_to("/etc/passwd")
    (root / "loop").symlink_to(root)
    repo = load(root)
    assert [d.message for d in repo.diagnostics] == ["symlink not followed"]


def test_symlinked_workflow_folder_is_not_a_clean_scan(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/workflows").symlink_to(tmp_path / "real")
    assert [d.fatal for d in load(tmp_path).diagnostics] == [True]


def test_bad_files_are_diagnosed(make_repo: MakeRepo, monkeypatch: pytest.MonkeyPatch) -> None:
    root = make_repo(
        {"bad.yml": "a: [", "nojobs.yml": "on: push\n", "list.yml": "- a\n", "ok.yml": MINIMAL}
    )
    (root / ".github/workflows/latin.yml").write_bytes(b"name: \xff\xfe\n")
    (root / ".github/workflows/big.yml").write_text("#" * 2000)
    monkeypatch.setattr(limits, "MAX_FILE_BYTES", 1000)
    repo = load(root)
    assert list(repo.workflows) == [".github/workflows/ok.yml"]
    assert len(repo.diagnostics) == 5
    assert all(d.fatal for d in repo.diagnostics)


def test_wrong_types_do_not_crash(make_repo: MakeRepo) -> None:
    root = make_repo(
        {
            "a.yml": """
                on: {push: [x]}
                permissions: [1]
                jobs:
                  a: text
                  b: {steps: {a: b}, needs: {x: y}, if: [1], runs-on: {group: g}}
                  c: {steps: [text, [x], {run: [1], uses: {a: 1}, with: x, env: [1]}]}
                """
        }
    )
    jobs = load(root).workflows[".github/workflows/a.yml"].jobs
    assert set(jobs) == {"b", "c"}


def test_unusable_targets(tmp_path: Path) -> None:
    with pytest.raises(LoadError, match="does not exist"):
        load(tmp_path / "missing")
    with pytest.raises(LoadError, match="no workflow"):
        load(tmp_path)
