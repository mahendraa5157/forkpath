"""Find and parse GitHub ``${{ }}`` expressions. Nothing here evaluates anything."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from forkpath import limits


@dataclass(frozen=True, slots=True)
class Lit:
    value: str | float | bool | None


@dataclass(frozen=True, slots=True)
class Ctx:
    """A context lookup such as ``github.event.issue.title``, lower-cased."""

    path: tuple[str, ...]

    def __str__(self) -> str:
        return ".".join(self.path)


@dataclass(frozen=True, slots=True)
class Access:
    """A property read on a computed value: ``fromJSON(x).head.ref``."""

    base: Expr
    key: str


@dataclass(frozen=True, slots=True)
class Call:
    name: str
    args: tuple[Expr, ...]


@dataclass(frozen=True, slots=True)
class Not:
    operand: Expr


@dataclass(frozen=True, slots=True)
class Bin:
    op: str
    left: Expr
    right: Expr


@dataclass(frozen=True, slots=True)
class Bad:
    """Text GitHub would reject (or that is too deep). Treated as unknown everywhere."""

    text: str


type Expr = Lit | Ctx | Access | Call | Not | Bin | Bad

_TOKEN = re.compile(
    r"\s*(?:(?P<str>'(?:[^']|'')*')"
    r"|(?P<num>-?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_-]*)"
    r"|(?P<op>&&|\|\||==|!=|<=|>=|[<>!()\[\].,*]))"
)
_PRECEDENCE = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, "<=": 4, ">": 4, ">=": 4}
_KEYWORDS: dict[str, bool | None] = {"true": True, "false": False, "null": None}


class _SyntaxError(Exception):
    pass


def _tokenise(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos, end = 0, len(text.rstrip())
    while pos < end:
        match = _TOKEN.match(text, pos)
        if not match or match.lastgroup is None:
            raise _SyntaxError
        tokens.append((match.lastgroup, match[match.lastgroup]))
        pos = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = 0

    def peek(self) -> str:
        if self.pos >= len(self.tokens) or self.tokens[self.pos][0] != "op":
            return ""
        return self.tokens[self.pos][1]

    def take(self, op: str) -> None:
        if self.peek() != op:
            raise _SyntaxError
        self.pos += 1

    def expression(self, min_prec: int = 1) -> Expr:
        self.depth += 1
        if self.depth > limits.MAX_EXPR_DEPTH:
            raise _SyntaxError
        left = self.unary()
        while (prec := _PRECEDENCE.get(op := self.peek(), 0)) >= min_prec:
            self.pos += 1
            left = Bin(op, left, self.expression(prec + 1))
        self.depth -= 1
        return left

    def unary(self) -> Expr:
        negations = 0
        while self.peek() == "!":
            self.pos += 1
            negations += 1
        node = self.postfix(self.primary())
        # `!!x` is only a truthiness cast, so at most two layers carry meaning.
        for _ in range(negations if negations < 2 else 2 - negations % 2):
            node = Not(node)
        return node

    def primary(self) -> Expr:
        if self.peek() == "(":
            self.pos += 1
            inner = self.expression()
            self.take(")")
            return inner
        if self.pos >= len(self.tokens):
            raise _SyntaxError
        kind, text = self.tokens[self.pos]
        self.pos += 1
        if kind == "str":
            return Lit(text[1:-1].replace("''", "'"))
        if kind == "num":
            return Lit(float(int(text, 16)) if "0x" in text else float(text))
        if kind != "name":
            raise _SyntaxError
        lowered = text.lower()
        if self.peek() == "(":
            return Call(lowered, self.arguments())
        return Lit(_KEYWORDS[lowered]) if lowered in _KEYWORDS else Ctx((lowered,))

    def arguments(self) -> tuple[Expr, ...]:
        self.take("(")
        args: list[Expr] = []
        while self.peek() != ")":
            args.append(self.expression())
            if self.peek() != ")":
                self.take(",")
        self.take(")")
        return tuple(args)

    def postfix(self, node: Expr) -> Expr:
        while (op := self.peek()) in (".", "["):
            self.pos += 1
            if op == "[":
                key = self.index_key()
                self.take("]")
            else:
                key = self.property_key()
            node = Ctx((*node.path, key)) if isinstance(node, Ctx) else _access(node, key)
        return node

    def index_key(self) -> str:
        if self.peek() == "*":
            self.pos += 1
            return "*"
        inner = self.expression()
        if isinstance(inner, Lit):
            value = inner.value
            return str(int(value)) if isinstance(value, float) else str(value).lower()
        return "*"  # dynamic index: could be anything

    def property_key(self) -> str:
        if self.peek() == "*":
            self.pos += 1
            return "*"
        if self.pos >= len(self.tokens) or self.tokens[self.pos][0] not in ("name", "num"):
            raise _SyntaxError
        self.pos += 1
        return self.tokens[self.pos - 1][1].lower()


def _access(node: Expr, key: str) -> Expr:
    depth, probe = 0, node
    while isinstance(probe, Access):
        depth, probe = depth + 1, probe.base
    if depth > limits.MAX_EXPR_DEPTH:
        raise _SyntaxError
    return Access(node, key)


@lru_cache(maxsize=4096)
def parse(text: str) -> Expr:
    """Parse expression text (without ``${{ }}``). Never raises; returns ``Bad`` instead."""
    if len(text) > limits.MAX_EXPR_CHARS:
        return Bad(text[:200])
    try:
        parser = _Parser(_tokenise(text))
        node = parser.expression()
    except _SyntaxError:
        return Bad(text)
    return node if parser.pos == len(parser.tokens) else Bad(text)


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    end: int
    expr: Expr


def find(text: str) -> list[Span]:
    """All ``${{ }}`` spans, honouring ``}}`` inside quoted strings."""
    spans: list[Span] = []
    pos = 0
    while len(spans) < limits.MAX_EXPRS_PER_STRING and (start := text.find("${{", pos)) >= 0:
        end = _closing(text, start + 3)
        if end < 0:
            break
        spans.append(Span(start, end + 2, parse(text[start + 3 : end])))
        pos = end + 2
    return spans


def _closing(text: str, pos: int) -> int:
    end = text.find("}}", pos)
    if end < 0 or "'" not in text[pos:end]:
        return end
    quoted = False
    for i in range(pos, min(len(text), pos + limits.MAX_EXPR_CHARS)):
        if text[i] == "'":
            quoted = not quoted
        elif not quoted and text.startswith("}}", i):
            return i
    return end  # unbalanced quote: fall back to the first terminator


_PASS_THROUGH = {"format", "join", "tojson", "fromjson", "case"}


def flows(expr: Expr, suffix: tuple[str, ...] = ()) -> Iterator[tuple[Ctx, tuple[str, ...]]]:
    """Contexts whose *text* can reach the result, with any property path read afterwards.

    Comparisons and predicates return booleans, so nothing flows through them. For ``a && b``
    only ``b`` matters: a falsy ``a`` contributes at most an empty value.
    """
    if isinstance(expr, Ctx):
        yield expr, suffix
    elif isinstance(expr, Access):
        yield from flows(expr.base, (expr.key, *suffix))
    elif isinstance(expr, Bin):
        if expr.op == "||":
            yield from flows(expr.left, suffix)
        if expr.op in ("||", "&&"):
            yield from flows(expr.right, suffix)
    elif isinstance(expr, Call) and expr.name in _PASS_THROUGH:
        for arg in expr.args:
            yield from flows(arg, suffix)


def without_json(expr: Expr) -> Expr:
    """Drop ``toJSON(...)`` results: JSON is a valid, inert literal inside JavaScript."""
    if isinstance(expr, Call):
        if expr.name == "tojson":
            return Lit("")
        return Call(expr.name, tuple(without_json(a) for a in expr.args))
    if isinstance(expr, Bin):
        return Bin(expr.op, without_json(expr.left), without_json(expr.right))
    return expr


def contexts(expr: Expr) -> Iterator[Ctx]:
    """Every context mentioned anywhere in the expression."""
    if isinstance(expr, Ctx):
        yield expr
    elif isinstance(expr, Access):
        yield from contexts(expr.base)
    elif isinstance(expr, Not):
        yield from contexts(expr.operand)
    elif isinstance(expr, Bin):
        yield from contexts(expr.left)
        yield from contexts(expr.right)
    elif isinstance(expr, Call):
        for arg in expr.args:
            yield from contexts(arg)
