"""Evaluate ``if:`` conditions as an outsider would experience them.

Values are abstract. Attacker facts (their login, fork, association) are symbols; anything not
visible in the repository is ``UNKNOWN``. The result says whether a condition can be true and
which *gates* (human or external checks) must be passed first.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from forkpath import knowledge
from forkpath.expressions import Bin, Call, Ctx, Expr, Lit, Not, find, parse


class GateKind(Enum):
    LABEL = "label"
    ENVIRONMENT = "environment"
    PERMISSION = "permission-check"
    BOT = "spoofable-bot-check"
    CONTRIBUTOR = "past-contributor"

    @property
    def holds(self) -> bool:
        """Whether passing the gate normally needs somebody with rights to act."""
        return self not in (GateKind.BOT, GateKind.CONTRIBUTOR)


@dataclass(frozen=True, slots=True)
class Gate:
    kind: GateKind
    text: str


type Gates = frozenset[Gate]
NO_GATES: Gates = frozenset()


class Sym(Enum):
    UNKNOWN = "unknown"
    OBJECT = "object"
    FORK_REPO = "fork repository"
    THIS_REPO = "this repository"
    ATTACKER = "attacker login"
    AUTHOR = "pull request author"
    OWNER = "repository owner"
    ASSOC = "outsider association"
    LABELS = "labels"
    PR_REF = "pull request ref"
    BRANCH_REF = "default branch ref"
    UPSTREAM = "upstream event"


type Value = str | float | bool | Sym | None


@dataclass(frozen=True, slots=True)
class Truth:
    """Can the expression be true / false, and through which gates?"""

    value: Value = Sym.UNKNOWN
    if_true: Gates = NO_GATES
    if_false: Gates = NO_GATES

    @property
    def known(self) -> bool | None:
        if isinstance(self.value, Sym):
            return None if self.value is Sym.UNKNOWN else True
        return bool(self.value)


UNKNOWN = Truth()
TRUE = Truth(True)
FALSE = Truth(False)

_OUTSIDER_ASSOC = ("none", "first_timer", "first_time_contributor", "mannequin")
_INSIDER_ASSOC = ("owner", "member", "collaborator")
_STATUS = {"always", "failure", "cancelled"}


@dataclass(frozen=True, slots=True)
class Scenario:
    """An outsider causes ``event``. ``upstream`` lists events behind a ``workflow_run``."""

    event: str
    upstream: frozenset[str] = frozenset()

    # -- context lookups ------------------------------------------------------------------

    def lookup(self, path: tuple[str, ...]) -> Value:
        if path[0] != "github" or len(path) < 2:
            return Sym.UNKNOWN
        if path[1] == "event" and len(path) > 2:
            return self._event(path[2:])
        simple: dict[str, Value] = {
            "event_name": self.event,
            "actor": Sym.ATTACKER,
            "triggering_actor": Sym.ATTACKER,
            "repository": Sym.THIS_REPO,
            "repository_owner": Sym.OWNER,
            "ref": Sym.PR_REF if self.event in knowledge.FORK_LIMITED else Sym.BRANCH_REF,
            "ref_type": "branch",
        }
        if path[1] == "head_ref" and self.event not in knowledge.PR_EVENTS:
            return ""
        return simple.get(path[1], Sym.UNKNOWN)

    def _event(self, path: tuple[str, ...]) -> Value:
        head, rest = path[0], path[1:]
        if head == "sender" and rest == ("login",):
            return Sym.ATTACKER
        if head == "repository":
            return {("full_name",): Sym.THIS_REPO, ("owner", "login"): Sym.OWNER}.get(
                rest, Sym.UNKNOWN
            )
        if head == "pull_request":
            return self._pull_request(rest)
        if head == "workflow_run":
            return self._workflow_run(rest)
        if head in ("issue", "comment", "review", "discussion"):
            return self._authored(head, rest)
        return Sym.UNKNOWN

    def _pull_request(self, rest: tuple[str, ...]) -> Value:
        if self.event not in knowledge.PR_EVENTS | knowledge.REVIEW_EVENTS:
            return None
        table: dict[tuple[str, ...], Value] = {
            (): Sym.OBJECT,
            ("head", "repo", "full_name"): Sym.FORK_REPO,
            ("head", "repo", "fork"): True,
            ("head", "repo", "owner", "login"): Sym.AUTHOR,
            ("head", "user", "login"): Sym.AUTHOR,
            ("base", "repo", "full_name"): Sym.THIS_REPO,
            ("base", "repo", "owner", "login"): Sym.OWNER,
            ("user", "login"): Sym.AUTHOR,
            ("author_association",): Sym.ASSOC,
        }
        if rest[:1] == ("labels",):
            return Sym.LABELS
        return table.get(rest, Sym.UNKNOWN)

    def _workflow_run(self, rest: tuple[str, ...]) -> Value:
        if self.event != "workflow_run":
            return None
        table: dict[tuple[str, ...], Value] = {
            (): Sym.OBJECT,
            ("event",): Sym.UPSTREAM,
            ("actor", "login"): Sym.ATTACKER,
            ("triggering_actor", "login"): Sym.ATTACKER,
            ("head_repository", "full_name"): Sym.FORK_REPO,
            ("head_repository", "fork"): True,
            ("head_repository", "owner", "login"): Sym.AUTHOR,
            ("repository", "full_name"): Sym.THIS_REPO,
        }
        return table.get(rest, Sym.UNKNOWN)

    def _authored(self, head: str, rest: tuple[str, ...]) -> Value:
        own = {
            "issue": {"issues"},
            "discussion": {"discussion"},
            "comment": {
                "issue_comment",
                "discussion_comment",
                "commit_comment",
                "pull_request_review_comment",
            },
            "review": {"pull_request_review"},
        }[head]
        if rest[:1] == ("labels",):
            return Sym.LABELS
        if self.event in own:
            if rest == ("author_association",):
                return Sym.ASSOC
            if rest == ("user", "login"):
                return Sym.AUTHOR
        # On issue_comment the *issue* may belong to somebody else, so nothing is certain.
        return Sym.UNKNOWN

    # -- evaluation -----------------------------------------------------------------------

    def condition(self, text: str) -> Truth:
        """Evaluate a whole ``if:`` value, including the always-true string mistake."""
        spans = find(text)
        if not spans:
            return self.eval(parse(text)) if text.strip() else TRUE
        if is_always_true_string(text):
            return TRUE
        return self.eval(spans[0].expr)

    def eval(self, expr: Expr) -> Truth:
        if isinstance(expr, Lit):
            return Truth(expr.value)
        if isinstance(expr, Ctx):
            return self._context(expr)
        if isinstance(expr, Not):
            inner = self.eval(expr.operand)
            value: Value = Sym.UNKNOWN if inner.known is None else not inner.known
            return Truth(value, inner.if_false, inner.if_true)
        if isinstance(expr, Bin):
            if expr.op == "&&":
                return self._and(self.eval(expr.left), self.eval(expr.right))
            if expr.op == "||":
                return self._or(self.eval(expr.left), self.eval(expr.right))
            if expr.op in ("==", "!="):
                result = self._compare(expr.left, expr.right)
                return result if expr.op == "==" else _negate(result)
            return UNKNOWN
        if isinstance(expr, Call):
            return self._call(expr)
        return UNKNOWN

    def _context(self, ctx: Ctx) -> Truth:
        if ctx.path == ("github", "event", "pull_request", "merged"):
            gate = Gate(GateKind.PERMISSION, "a maintainer merges the pull request")
            return Truth(if_true=frozenset({gate}))
        value = self.lookup(ctx.path)
        if value is Sym.LABELS:
            return Truth(if_true=_label("a label is set"))
        return Truth(value)

    @staticmethod
    def _and(a: Truth, b: Truth) -> Truth:
        if a.known is False or b.known is False:
            return FALSE
        # `a && b` yields b when a is true, so a known b keeps its value.
        value = b.value if a.known is True else Sym.UNKNOWN
        return Truth(value, a.if_true | b.if_true, _fewest(a.if_false, b.if_false))

    @staticmethod
    def _or(a: Truth, b: Truth) -> Truth:
        if a.known is False:
            return b
        if b.known is False or a.known is True:
            return a
        if b.known is True:
            return b
        return Truth(Sym.UNKNOWN, _fewest(a.if_true, b.if_true), a.if_false | b.if_false)

    def _compare(self, left: Expr, right: Expr) -> Truth:
        a, b = self.eval(left).value, self.eval(right).value
        for ctx, other in ((left, right), (right, left)):
            if isinstance(ctx, Ctx) and ctx.path[-3:] == ("event", "label", "name"):
                name = other.value if isinstance(other, Lit) else "?"
                return Truth(if_true=_label(f"label '{name}' is added"))
            if isinstance(other, Lit) and other.value is True:
                return self.eval(ctx)
        return self._equal(a, b)

    def _equal(self, a: Value, b: Value) -> Truth:
        if isinstance(b, Sym) and not isinstance(a, Sym):
            a, b = b, a
        if not isinstance(a, Sym):
            return Truth(_loose(a) == _loose(b))
        if a is Sym.UNKNOWN or b is Sym.UNKNOWN:
            return UNKNOWN
        if isinstance(b, Sym):
            return self._equal_symbols(a, b)
        return self._equal_literal(a, b)

    @staticmethod
    def _equal_symbols(a: Sym, b: Sym) -> Truth:
        if a is b:
            return TRUE
        people, owners = {Sym.ATTACKER, Sym.AUTHOR}, {Sym.OWNER}
        if {a, b} == people:
            return TRUE
        if {a, b} == {Sym.FORK_REPO, Sym.THIS_REPO} or (a in people and b in owners):
            return FALSE
        return FALSE if (b in people and a in owners) else UNKNOWN

    def _equal_literal(self, a: Sym, literal: str | float | bool | None) -> Truth:
        if not isinstance(literal, str):
            return Truth(False) if literal in (None, False) else UNKNOWN
        text = literal.lower()
        if a is Sym.ASSOC:
            return self._association(text)
        if a is Sym.ATTACKER:
            if text.endswith("[bot]"):
                gate = Gate(GateKind.BOT, f"actor is '{literal}'")
                return Truth(if_true=frozenset({gate}))
            return FALSE
        if a in (Sym.AUTHOR, Sym.FORK_REPO):
            return FALSE
        if a is Sym.UPSTREAM:
            return UNKNOWN if not self.upstream or text in self.upstream else FALSE
        if a is Sym.PR_REF:
            return Truth(False) if not text.startswith("refs/pull/") else UNKNOWN
        if a is Sym.BRANCH_REF:
            return UNKNOWN if text.startswith("refs/heads/") else FALSE
        return UNKNOWN  # e.g. github.repository == 'org/name': assume it is this repository

    @staticmethod
    def _association(text: str) -> Truth:
        if text in _INSIDER_ASSOC:
            return FALSE
        if text == "contributor":
            gate = Gate(GateKind.CONTRIBUTOR, "author has a merged commit already")
            return Truth(if_true=frozenset({gate}))
        return UNKNOWN

    def _call(self, call: Call) -> Truth:
        if call.name in ("always", "success"):
            return TRUE
        if call.name == "contains" and len(call.args) == 2:
            return self._contains(*call.args)
        if call.name in ("startswith", "endswith") and len(call.args) == 2:
            return self._affix(call)
        return UNKNOWN

    def _contains(self, haystack: Expr, needle: Expr) -> Truth:
        where, what = self.eval(haystack).value, self.eval(needle).value
        if isinstance(haystack, Ctx) and self.lookup(haystack.path) is Sym.LABELS:
            name = what if isinstance(what, str) else "?"
            return Truth(if_true=_label(f"label '{name}' is present"))
        choices = _literal_list(haystack)
        if choices is not None:
            results = [self._equal(what, c) for c in choices]
            if all(r.known is False for r in results):
                return FALSE
            return next((r for r in results if r.known is not False), UNKNOWN)
        if isinstance(where, str):
            if isinstance(what, str):
                return Truth(what.lower() in where.lower())
            if what is Sym.ASSOC:
                low = where.lower()
                if any(a in low for a in _OUTSIDER_ASSOC):
                    return UNKNOWN
                return self._association("contributor" if "contributor" in low else "owner")
            if what in (Sym.ATTACKER, Sym.AUTHOR) and "[bot]" not in where.lower():
                return FALSE
        if where is Sym.ATTACKER and isinstance(what, str) and "[bot]" in what.lower():
            return self._equal(where, what if what.lower().endswith("[bot]") else "x[bot]")
        return UNKNOWN

    def _affix(self, call: Call) -> Truth:
        subject, affix = self.eval(call.args[0]).value, self.eval(call.args[1]).value
        if not isinstance(affix, str):
            return UNKNOWN
        test: Callable[[str], bool]
        if call.name == "startswith":
            test = lambda s: s.startswith(affix.lower())  # noqa: E731
        else:
            test = lambda s: s.endswith(affix.lower())  # noqa: E731
        if isinstance(subject, str):
            return Truth(test(subject.lower()))
        if call.name == "startswith" and affix:
            prefix = {Sym.PR_REF: "refs/pull/", Sym.BRANCH_REF: "refs/heads/"}.get(
                subject if isinstance(subject, Sym) else Sym.UNKNOWN
            )
            if prefix and not (prefix.startswith(affix) or affix.startswith(prefix)):
                return FALSE
        return UNKNOWN


def is_always_true_string(text: str) -> bool:
    """``if: "${{ a }} && b"`` or a trailing newline makes a non-empty, hence true, string."""
    spans = find(text)
    return bool(spans) and (len(spans) > 1 or spans[0].start > 0 or spans[0].end < len(text))


def ignores_needs(text: str) -> bool:
    """Status functions let a job run although a job it needs was skipped or failed."""
    exprs = [s.expr for s in find(text)] or [parse(text)]
    return any(_mentions_status(e) for e in exprs)


def _mentions_status(expr: Expr) -> bool:
    if isinstance(expr, Call):
        return expr.name in _STATUS or any(_mentions_status(a) for a in expr.args)
    if isinstance(expr, Not):
        return _mentions_status(expr.operand)
    if isinstance(expr, Bin):
        return _mentions_status(expr.left) or _mentions_status(expr.right)
    return False


def _negate(t: Truth) -> Truth:
    return Truth(Sym.UNKNOWN if t.known is None else not t.known, t.if_false, t.if_true)


def _label(text: str) -> Gates:
    return frozenset({Gate(GateKind.LABEL, text)})


def _fewest(a: Gates, b: Gates) -> Gates:
    """The attacker picks the easier branch: fewer gates that really hold."""
    return min(a, b, key=lambda gates: (sum(g.kind.holds for g in gates), len(gates)))


def _loose(value: Value) -> str | float:
    """GitHub compares loosely: strings ignore case, null/false are 0."""
    if isinstance(value, bool) or value is None:
        return float(bool(value))
    if isinstance(value, str):
        return value.lower() if value else 0.0
    return value if isinstance(value, float) else -1.0


def _literal_list(expr: Expr) -> list[str] | None:
    """Items of ``fromJSON('["A", "B"]')``, read without a JSON parser's surprises."""
    if not (isinstance(expr, Call) and expr.name == "fromjson" and len(expr.args) == 1):
        return None
    arg = expr.args[0]
    if not (isinstance(arg, Lit) and isinstance(arg.value, str)):
        return None
    text = arg.value.strip()
    if not (text.startswith("[") and text.endswith("]")):
        return None
    return [item.strip().strip("\"'") for item in text[1:-1].split(",") if item.strip()]
