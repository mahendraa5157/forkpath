from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from forkpath.expressions import Access, Bad, Bin, Call, Ctx, Lit, Not, contexts, find, flows, parse


def flowing(text: str) -> set[str]:
    return {".".join((*c.path, *s)) for c, s in flows(parse(text))}


def test_index_and_property_forms_are_the_same_context() -> None:
    expected = Ctx(("github", "event", "issue", "title"))
    assert parse("github.event.issue.title") == expected
    assert parse("github['event']['issue'].TITLE") == expected
    assert parse("GitHub.Event['Issue'].title") == expected


def test_precedence_and_parentheses() -> None:
    node = parse("a || b && c == 'x'")
    assert isinstance(node, Bin)
    assert node.op == "||"
    assert isinstance(node.right, Bin)
    assert node.right.op == "&&"
    assert parse("(a)") == Ctx(("a",))


def test_literals() -> None:
    assert parse("'it''s'") == Lit("it's")
    assert parse("0x1F") == Lit(31.0)
    assert parse("true") == Lit(True)
    assert parse("!!a") == Not(Not(Ctx(("a",))))
    assert parse("!!!a") == Not(Ctx(("a",)))


def test_property_on_call_result() -> None:
    node = parse("fromJSON(steps.pr.outputs.result).head.ref")
    assert isinstance(node, Access)
    assert flowing("fromJSON(steps.pr.outputs.result).head.ref") == {
        "steps.pr.outputs.result.head.ref"
    }


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("github.head_ref || github.ref", {"github.head_ref", "github.ref"}),
        ("github.head_ref && 'x' || 'y'", set()),
        ("github.head_ref == 'main'", set()),
        ("contains(github.head_ref, 'x')", set()),
        ("format('{0}', github.head_ref)", {"github.head_ref"}),
        ("toJSON(github.event)", {"github.event"}),
        ("!github.head_ref", set()),
    ],
)
def test_flows_ignore_boolean_results(text: str, expected: set[str]) -> None:
    assert flowing(text) == expected


@pytest.mark.parametrize("text", ["", "a ==", 'a == "x"', "(a", "a b", "f(,", "a..b", "$", "a["])
def test_invalid_expressions_become_bad(text: str) -> None:
    assert isinstance(parse(text), Bad)


def test_depth_limits() -> None:
    assert isinstance(parse("(" * 5000 + "a" + ")" * 5000), Bad)
    assert isinstance(parse("f()" + ".a" * 500), Bad)
    assert isinstance(parse("a" * 30_000), Bad)
    assert parse("!" * 9_999 + "a") == Not(Ctx(("a",)))


def test_find_handles_quotes_and_unterminated() -> None:
    spans = find("x ${{ format('}}{0}', a) }} y ${{ b }} ${{ nope")
    assert [isinstance(s.expr, Call) for s in spans] == [True, False]
    assert spans[1].expr == Ctx(("b",))
    assert len(find("${{ 'oops }} x")) == 1


def test_contexts_sees_everything() -> None:
    names = {str(c) for c in contexts(parse("!a.b && f(c) == d || f(e).g"))}
    assert names == {"a.b", "c", "d", "e"}


@given(st.text(max_size=200))
def test_parser_is_total(text: str) -> None:
    list(flows(parse(text)))
    for span in find("${{" + text + "}}"):
        assert 0 <= span.start < span.end
