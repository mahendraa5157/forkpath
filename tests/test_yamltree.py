from __future__ import annotations

import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from forkpath import limits, yamltree
from forkpath.yamltree import Map, Scalar, Seq, TreeError, parse


def as_map(text: str) -> Map:
    root, _ = parse(text)
    assert isinstance(root, Map)
    return root


def test_on_key_is_not_a_boolean() -> None:
    assert as_map("on: push\n").text("on") == "push"


def test_positions_and_block_scalar_lines() -> None:
    root = as_map("a: 1\nrun: |\n  one\n  two\n")
    run = root.get("run")
    assert isinstance(run, Scalar)
    assert (run.line, run.line_of(0), run.line_of(run.value.index("two"))) == (2, 3, 4)


def test_anchors_and_aliases_resolve() -> None:
    root = as_map("a: &x [1, 2]\nb: *x\n")
    assert isinstance(root.get("b"), Seq)
    assert [s.value for s in yamltree.scalars(root.get("b"))] == ["1", "2"]


def test_duplicate_keys_warn() -> None:
    _, warnings = parse("a: 1\na: 2\n")
    assert warnings == [(2, "duplicate mapping key")]


def test_python_tags_are_never_constructed() -> None:
    root = as_map("a: !!python/object/apply:os.system ['exit 1']\n")
    assert isinstance(root.get("a"), Seq)


def alias_bomb() -> str:
    rows = ["l0: &l0 [x,x,x,x,x,x,x,x,x,x]"]
    rows += [f"l{i}: &l{i} [{','.join([f'*l{i - 1}'] * 10)}]" for i in range(1, 12)]
    return "\n".join(rows)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (alias_bomb(), "too many nodes"),
        ("a: &a [*a]", "recursive alias"),
        ("a: *nope", "alias"),
        ("[" * 5000 + "]" * 5000, "nested too deeply|exceeded"),
        ("a: 1\n---\nb: 2\n", "multiple YAML documents"),
        ("", "empty document"),
        ("a: [1, 2", "expected"),
        ("? [x]\n: y\n", "mapping keys"),
        ("a: \x00", "."),
        ("a: !<", "."),
    ],
)
def test_hostile_documents_are_rejected_quickly(text: str, message: str) -> None:
    start = time.perf_counter()
    with pytest.raises(TreeError, match=message):
        parse(text)
    assert time.perf_counter() - start < 2


def test_event_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limits, "MAX_YAML_EVENTS", 10)
    with pytest.raises(TreeError, match="too many YAML events"):
        parse("[" + "1," * 50 + "]")


@given(st.text(max_size=300))
def test_parse_only_raises_tree_error(text: str) -> None:
    try:
        parse(text)
    except TreeError as exc:
        assert exc.line >= 1
