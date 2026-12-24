"""Attack paths as a Mermaid flowchart. Labels are entity-encoded, so input cannot add syntax."""

from __future__ import annotations

import re

from forkpath.findings import Result, Severity
from forkpath.report.clean import visible

_UNSAFE = re.compile(r"[^A-Za-z0-9 .,:/()=_'-]")


def label(text: str) -> str:
    return _UNSAFE.sub(lambda m: f"#{ord(m[0])};", visible(text, 160))


def render(result: Result, minimum: Severity) -> str:
    lines = ["flowchart TD"]
    nodes: dict[str, str] = {}
    edges: dict[tuple[str, str], None] = {}

    def node(text: str, shape: str = '["{}"]') -> str:
        if text not in nodes:
            nodes[text] = f"n{len(nodes)}"
            lines.append(f"  {nodes[text]}{shape.format(label(text))}")
        return nodes[text]

    for path in result.paths:
        if path.suppressed or path.severity < minimum:
            continue
        previous = ""
        for index, step in enumerate(path.steps[:-1]):
            where = "" if index == 0 else f" ({step.loc.path.rsplit('/', 1)[-1]}:{step.loc.line})"
            current = node(step.text + where, '(["{}"])' if index == 0 else '["{}"]')
            if previous and previous != current:
                edges[(previous, current)] = None
            previous = current
        for impact in path.impacts:
            edges[(previous, node(impact, '{{{{"{}"}}}}'))] = None
    lines += [f"  {a} --> {b}" for a, b in edges]
    return "\n".join(lines) + "\n"
