from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import MakeRepo
from helpers import repo_of, steps

from forkpath.analysis import analyse
from forkpath.cli import main
from forkpath.findings import Severity
from forkpath.report import jsonout, mermaid, sarif, text
from forkpath.report.clean import block, visible

ROOT = Path(__file__).parent.parent
EXAMPLE = ROOT / "examples" / "vulnerable"
SCHEMA = json.loads((Path(__file__).parent / "schemas/sarif-2.1.0.json").read_text())
EVIL = '\x1b[31m::error::x [click](http://evil) \u202e##[set-env]"]; end <script> #quot;'


def evil_repo() -> str:
    body = f"- name: {json.dumps(EVIL)}\n  run: echo ${{{{ github.event.issue.title }}}}\n"
    body += f"- uses: {json.dumps('x/' + EVIL + '@v1')}"
    return f"name: {json.dumps(EVIL)}\n" + steps("issues", body)


def test_sarif_matches_the_official_schema() -> None:
    from forkpath.loader import load

    for repo in (load(EXAMPLE), repo_of(a=evil_repo())):
        document = json.loads(sarif.render(repo, analyse(repo)))
        jsonschema.validate(document, SCHEMA)
        flows = [r for r in document["runs"][0]["results"] if "codeFlows" in r]
        assert flows
        assert flows[0]["ruleId"] == "FP100"


def test_untrusted_text_is_neutralised_everywhere() -> None:
    repo = repo_of(a=evil_repo())
    result = analyse(repo)
    outputs = [
        text.render(repo, result, Severity.LOW),
        jsonout.render(repo, result),
        sarif.render(repo, result),
        mermaid.render(result, Severity.LOW),
    ]
    for output in outputs:
        assert "\x1b" not in output
        assert "\u202e" not in output
        assert "##[" not in output
    assert not any(line.lstrip().startswith("::") for line in outputs[0].splitlines())
    messages = [r["message"]["text"] for r in json.loads(outputs[2])["runs"][0]["results"]]
    assert not any("[click](" in m.replace("\\[", "") for m in messages)
    assert "<script>" not in outputs[3]
    assert all(line.count('"') in (0, 2) for line in outputs[3].splitlines())


def test_clean_helpers() -> None:
    assert visible("a\nb\tc") == "a b c"
    assert visible("x" * 400, 10) == "x" * 10 + "..."
    assert visible("\u200b") == "\\u{200b}"
    assert block("a:\n  b") == ["a:", "  b"]


def test_cli_exit_codes(
    make_repo: MakeRepo, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    assert main([str(EXAMPLE)]) == 1
    assert "steal secrets NPM_TOKEN" in capsys.readouterr().out
    assert main([str(EXAMPLE), "--fail-on", "none"]) == 0
    assert main([str(tmp_path / "missing")]) == 2
    root = make_repo({"ok.yml": "on: push\npermissions: {}\njobs: {a: {runs-on: x, steps: []}}\n"})
    assert main([str(root)]) == 0
    make_repo({"bad.yml": "a: ["})
    assert main([str(root)]) == 2
    assert "NOT ANALYSED" in capsys.readouterr().out
    assert main([str(root), "--allow-incomplete"]) == 0


def test_cli_formats_and_output_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name in ("json", "sarif", "mermaid", "text"):
        target = tmp_path / name
        main([str(EXAMPLE), "-f", name, "-o", str(target)])
        assert target.read_text()
    assert json.loads((tmp_path / "json").read_text())["complete"] is True
    assert main(["--list-rules"]) == 0
    assert "FP100" in capsys.readouterr().out
    assert main([str(EXAMPLE), "-o", str(tmp_path / "no" / "dir")]) == 2


def test_no_ignore(make_repo: MakeRepo, capsys: pytest.CaptureFixture[str]) -> None:
    line = "- run: echo ${{ github.event.issue.title }} # forkpath: ignore[FP001]"
    root = make_repo({"a.yml": steps("issues", line)})
    assert main([str(root)]) == 0
    assert "suppressed by comments" in capsys.readouterr().out
    assert main([str(root), "--no-ignore"]) == 1


def test_output_is_deterministic() -> None:
    runs = []
    for _ in range(2):
        repo = repo_of(a=evil_repo())
        runs.append(sarif.render(repo, analyse(repo)))
    assert runs[0] == runs[1]


def test_path_ids_survive_line_shifts() -> None:
    body = steps("issues", "- run: echo ${{ github.event.issue.title }}")
    one, two = analyse(repo_of(a=body)), analyse(repo_of(a="# comment\n" + body))
    assert one.paths[0].id == two.paths[0].id
