"""Command line. Exit codes: 0 clean, 1 results at or above --fail-on, 2 error or incomplete."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from forkpath import __version__
from forkpath.analysis import analyse
from forkpath.findings import RULES, Result, Severity
from forkpath.jobflow import Settings
from forkpath.loader import LoadError, load
from forkpath.model import Repo
from forkpath.report import jsonout, mermaid, sarif, text

CLEAN, FOUND, ERROR = 0, 1, 2
_LEVELS = [s.label for s in Severity]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forkpath",
        description="Find attack paths in GitHub Actions workflows. Offline and read-only.",
        epilog="Exit codes: 0 clean, 1 results at or above --fail-on, 2 error or incomplete scan.",
    )
    parser.add_argument("path", nargs="?", default=".", help="repository root or one workflow file")
    parser.add_argument(
        "-f", "--format", choices=["text", "json", "sarif", "mermaid"], default="text"
    )
    parser.add_argument("-o", "--output", type=Path, help="write the report to this file")
    parser.add_argument("--fail-on", choices=["none", *_LEVELS], default="high")
    parser.add_argument("--min-severity", choices=_LEVELS, default="medium",
                        help="hide lower results in text and mermaid output")  # fmt: skip
    parser.add_argument("--platform", choices=["github.com", "ghes"], default="github.com",
                        help="ghes: do not assume github.com's 2026 protections")  # fmt: skip
    parser.add_argument("--default-token", choices=["unknown", "read", "write"], default="unknown",
                        help="the repository's default GITHUB_TOKEN permission")  # fmt: skip
    parser.add_argument("--no-ignore", action="store_true",
                        help="disregard ignore comments (for untrusted input)")  # fmt: skip
    parser.add_argument("--allow-incomplete", action="store_true",
                        help="do not fail when a file could not be analysed")  # fmt: skip
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--version", action="version", version=f"forkpath {__version__}")
    return parser


def _render(args: argparse.Namespace, repo: Repo, result: Result) -> str:
    minimum = Severity[args.min_severity.upper()]
    if args.format == "json":
        return jsonout.render(repo, result)
    if args.format == "sarif":
        return sarif.render(repo, result)
    if args.format == "mermaid":
        return mermaid.render(result, minimum)
    colour = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    return text.render(repo, result, minimum, colour=colour)


def exit_code(repo: Repo, result: Result, fail_on: str, allow_incomplete: bool) -> int:
    incomplete = result.truncated or any(d.fatal for d in repo.diagnostics)
    if incomplete and not allow_incomplete:
        return ERROR
    if fail_on == "none":
        return CLEAN
    limit = Severity[fail_on.upper()]
    levels = [p.severity for p in result.paths if not p.suppressed]
    levels += [f.severity for f in result.findings if not f.suppressed]
    return FOUND if any(level >= limit for level in levels) else CLEAN


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.list_rules:
        print("\n".join(f"{r.id}  {r.name:<28} {r.summary}" for r in RULES.values()))
        return CLEAN
    settings = Settings(args.platform == "github.com", args.default_token)
    try:
        repo = load(Path(args.path))
        result = analyse(repo, settings, honour_ignores=not args.no_ignore)
        report = _render(args, repo, result)
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            sys.stdout.write(report.encode("utf-8", "replace").decode("utf-8"))
    except LoadError as exc:
        print(f"forkpath: {exc}", file=sys.stderr)
        return ERROR
    except OSError as exc:
        print(f"forkpath: {exc.strerror or 'I/O error'}", file=sys.stderr)
        return ERROR
    return exit_code(repo, result, args.fail_on, args.allow_incomplete)


if __name__ == "__main__":
    sys.exit(main())
