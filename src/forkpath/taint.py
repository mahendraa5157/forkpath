"""Taint values: where untrusted data came from, what it can do, and how it travelled."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from forkpath import limits
from forkpath.knowledge import Kind
from forkpath.model import Loc


@dataclass(frozen=True, slots=True)
class Hop:
    loc: Loc
    text: str


@dataclass(frozen=True, slots=True)
class Taint:
    source: str
    kind: Kind
    events: frozenset[str]
    hops: tuple[Hop, ...] = ()

    def via(self, hop: Hop) -> Taint:
        if len(self.hops) >= limits.MAX_HOPS or hop in self.hops:
            return self
        return replace(self, hops=(*self.hops, hop))


type Taints = tuple[Taint, ...]


def merge(*groups: Iterable[Taint]) -> Taints:
    """Union by source; kinds and events are combined, the first route is kept. Bounded."""
    found: dict[str, Taint] = {}
    for group in groups:
        for taint in group:
            old = found.get(taint.source)
            if old is None:
                if len(found) < limits.MAX_TAINTS:
                    found[taint.source] = taint
            elif taint.kind not in old.kind or not taint.events <= old.events:
                found[taint.source] = replace(
                    old, kind=old.kind | taint.kind, events=old.events | taint.events
                )
    return tuple(found.values())


def of_kind(taints: Taints, kind: Kind) -> Taints:
    return tuple(t for t in taints if t.kind & kind)


def limit(taints: Taints, kind: Kind) -> Taints:
    """Keep only the given abilities, dropping taints left with none."""
    return tuple(replace(t, kind=t.kind & kind) for t in taints if t.kind & kind)


def via(taints: Taints, loc: Loc, text: str) -> Taints:
    return tuple(t.via(Hop(loc, text)) for t in taints)
