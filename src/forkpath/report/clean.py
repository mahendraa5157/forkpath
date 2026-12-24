"""Neutralise untrusted text before it reaches a terminal, a log or a renderer."""

from __future__ import annotations

import unicodedata

_HIDDEN = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def visible(text: str, limit: int = 300) -> str:
    """One printable line: no control, bidi or zero-width characters, no runner commands."""
    cut = text[:limit]
    flat = " ".join(cut.split())
    shown = "".join(f"\\u{{{ord(c):x}}}" if unicodedata.category(c) in _HIDDEN else c for c in flat)
    # `##[` starts a legacy GitHub Actions log command anywhere in a line.
    shown = shown.replace("##[", "# #[")
    return shown + ("..." if len(text) > limit else "")


def block(text: str, limit: int = 2000) -> list[str]:
    """Like ``visible`` but keeps line breaks and indentation, for fix snippets."""
    lines = []
    for line in text[:limit].split("\n"):
        indent = len(line) - len(line.lstrip(" "))
        lines.append(" " * min(indent, 20) + visible(line))
    return lines
