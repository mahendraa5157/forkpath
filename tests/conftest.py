from __future__ import annotations

import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

type MakeRepo = Callable[[dict[str, str]], Path]


@pytest.fixture
def make_repo(tmp_path: Path) -> MakeRepo:
    """Write files into a temporary repository; bare names go to ``.github/workflows``."""

    def make(files: dict[str, str]) -> Path:
        for name, text in files.items():
            path = tmp_path / (name if "/" in name else f".github/workflows/{name}")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text), encoding="utf-8")
        return tmp_path

    return make
