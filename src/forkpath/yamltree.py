"""YAML to a position-aware tree, built iteratively from the event stream.

No Python objects are ever constructed from tags. Scalars stay strings, which also
avoids the YAML 1.1 surprise of ``on:`` becoming the boolean ``True``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

import yaml

from forkpath import limits

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class TreeError(ValueError):
    """The document is not usable; ``line`` is 1-based."""

    def __init__(self, message: str, line: int = 1) -> None:
        super().__init__(message)
        self.line = line


@dataclass(slots=True, eq=False)
class Scalar:
    value: str
    line: int
    col: int
    style: str = ""

    def line_of(self, offset: int) -> int:
        """Source line for a character offset inside the value (exact for ``|`` blocks)."""
        if self.style in ("|", ">"):
            return self.line + 1 + self.value.count("\n", 0, offset)
        return self.line


@dataclass(slots=True, eq=False)
class Seq:
    line: int
    col: int
    items: list[Node] = field(default_factory=list)


@dataclass(slots=True, eq=False)
class Map:
    line: int
    col: int
    entries: list[tuple[Scalar, Node]] = field(default_factory=list)

    def get(self, key: str) -> Node | None:
        return next((v for k, v in self.entries if k.value == key), None)

    def key(self, key: str) -> Scalar | None:
        return next((k for k, _ in self.entries if k.value == key), None)

    def text(self, key: str) -> str | None:
        return scalar_text(self.get(key))

    def map(self, key: str) -> Map | None:
        node = self.get(key)
        return node if isinstance(node, Map) else None


type Node = Scalar | Seq | Map


def scalar_text(node: Node | None) -> str | None:
    return node.value if isinstance(node, Scalar) else None


def items(node: Node | None) -> list[Node]:
    """A sequence's items, or a lone scalar as one item (GitHub accepts both in many places)."""
    if isinstance(node, Seq):
        return node.items
    return [node] if isinstance(node, Scalar) else []


def scalars(node: Node | None) -> Iterator[Scalar]:
    """Every scalar value below ``node``. Bounded because ``parse`` caps the expanded size."""
    stack: list[Node] = [node] if node is not None else []
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            yield current
        elif isinstance(current, Seq):
            stack.extend(reversed(current.items))
        else:
            stack.extend(v for _, v in reversed(current.entries))


@dataclass(slots=True)
class _Frame:
    node: Seq | Map
    anchor: str | None
    weight: int = 1
    key: Scalar | None = None


class _Builder:
    def __init__(self) -> None:
        self.stack: list[_Frame] = []
        self.anchors: dict[str, tuple[Node, int]] = {}
        self.open_anchors: set[str] = set()
        self.root: Node | None = None
        self.warnings: list[tuple[int, str]] = []

    def attach(self, node: Node, weight: int) -> None:
        if weight > limits.MAX_EXPANDED_NODES:
            raise TreeError("document expands to too many nodes (alias bomb?)", node.line)
        if not self.stack:
            self.root = node
            return
        frame = self.stack[-1]
        frame.weight += weight
        if frame.weight > limits.MAX_EXPANDED_NODES:
            raise TreeError("document expands to too many nodes (alias bomb?)", node.line)
        if isinstance(frame.node, Seq):
            frame.node.items.append(node)
        elif frame.key is None:
            if not isinstance(node, Scalar):
                raise TreeError("mapping keys must be plain values", node.line)
            frame.key = node
        else:
            frame.node.entries.append((frame.key, node))
            frame.key = None

    def open(self, node: Seq | Map, anchor: str | None) -> None:
        if len(self.stack) >= limits.MAX_YAML_DEPTH:
            raise TreeError("document is nested too deeply", node.line)
        if anchor:
            self.open_anchors.add(anchor)
        self.stack.append(_Frame(node, anchor))

    def close(self) -> None:
        frame = self.stack.pop()
        if isinstance(frame.node, Map):
            self._check_duplicates(frame.node)
        if frame.anchor:
            self.open_anchors.discard(frame.anchor)
            self.anchors[frame.anchor] = (frame.node, frame.weight)
        self.attach(frame.node, frame.weight)

    def _check_duplicates(self, node: Map) -> None:
        seen: set[str] = set()
        for key, _ in node.entries:
            if key.value in seen:
                self.warnings.append((key.line, "duplicate mapping key"))
            seen.add(key.value)

    def alias(self, name: str, line: int) -> None:
        if name in self.open_anchors:
            raise TreeError("recursive alias", line)
        if name not in self.anchors:
            raise TreeError("undefined alias", line)
        self.attach(*self.anchors[name])


def parse(text: str) -> tuple[Node, list[tuple[int, str]]]:
    """Parse one document. Returns the tree and non-fatal ``(line, message)`` warnings."""
    builder = _Builder()
    documents = 0
    try:
        for count, event in enumerate(yaml.parse(text, Loader=_LOADER)):
            if count > limits.MAX_YAML_EVENTS:
                raise TreeError("document has too many YAML events")
            mark = event.start_mark
            line, col = (mark.line + 1, mark.column + 1) if mark else (1, 1)
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
                if documents > 1:
                    raise TreeError("multiple YAML documents in one file", line)
            elif isinstance(event, yaml.ScalarEvent):
                scalar = Scalar(event.value, line, col, event.style or "")
                if event.anchor:
                    builder.anchors[event.anchor] = (scalar, 1)
                builder.attach(scalar, 1)
            elif isinstance(event, yaml.SequenceStartEvent):
                builder.open(Seq(line, col), event.anchor)
            elif isinstance(event, yaml.MappingStartEvent):
                builder.open(Map(line, col), event.anchor)
            elif isinstance(event, yaml.CollectionEndEvent):
                builder.close()
            elif isinstance(event, yaml.AliasEvent):
                builder.alias(event.anchor or "", line)
    except yaml.YAMLError as exc:
        where = getattr(exc, "problem_mark", None)
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise TreeError(str(problem), where.line + 1 if where else 1) from None
    except (RecursionError, ValueError) as exc:
        if isinstance(exc, TreeError):
            raise
        raise TreeError("invalid YAML") from None
    if builder.root is None:
        raise TreeError("empty document")
    return builder.root, builder.warnings
