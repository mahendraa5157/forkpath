"""Reproduce every number in docs/BENCHMARK.md. Usage: python benchmark/run.py [--offline]

External files are only parsed, never executed. All tools see the same files and are scored by
the same function. A result matches a label when both fall in the same workflow step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from forkpath.loader import load
from forkpath.model import Repo

HERE = Path(__file__).parent
CACHE = HERE / ".cache"
CODEQL = "https://github.com/github/codeql"
COMMIT = "ccd3eda728b17545911a130c6803d9b93aaed12a"
TESTS = "actions/ql/test/query-tests/Security"

type Unit = tuple[str, int]  # file, first line of the step (or the exact line outside steps)
type Finder = Callable[[Path], set[Unit]]


def run(command: list[str], cwd: Path) -> str:
    done = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, timeout=600, check=False
    )
    if done.returncode not in (0, 1) or (not done.stdout.strip() and done.returncode):
        raise SystemExit(f"{command[0]} failed ({done.returncode}): {done.stderr[-500:]}")
    return done.stdout


def tool(name: str) -> str:
    path = shutil.which(name, path=str(Path(sys.executable).parent)) or shutil.which(name)
    if not path:
        raise SystemExit(f"{name} not found; run: uv sync --group bench")
    return path


def fetch() -> Path:
    target = CACHE / "codeql"
    if not (target / TESTS).is_dir():
        target.mkdir(parents=True, exist_ok=True)
        for args in (
            ["init", "-q"],
            ["sparse-checkout", "set", TESTS],
            ["fetch", "-q", "--depth", "1", "--filter=blob:none", CODEQL, COMMIT],
            ["checkout", "-q", "FETCH_HEAD"],
        ):
            subprocess.run(["git", *args], cwd=target, check=True, timeout=600)
    return target / TESTS


# -- tools ------------------------------------------------------------------------------------


def forkpath(folder: Path, *extra: str) -> dict[str, Any]:
    command = [sys.executable, "-m", "forkpath", str(folder), "-f", "json", "--fail-on", "none"]
    data: dict[str, Any] = json.loads(run([*command, "--allow-incomplete", *extra], folder))
    return data


def zizmor(folder: Path) -> list[dict[str, Any]]:
    command = [tool("zizmor"), "--offline", "--no-exit-codes", "--no-config", "--no-progress"]
    data: list[dict[str, Any]] = json.loads(run([*command, "--format", "json-v1", "."], folder))
    return data


def actionlint(folder: Path) -> list[dict[str, Any]]:
    files = sorted((folder / ".github/workflows").glob("*.y*ml"))
    names = [str(f.relative_to(folder)) for f in files]
    command = [tool("actionlint"), "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", *names]
    data: list[dict[str, Any]] = json.loads(run(command, folder))
    return [d for d in data if "potentially untrusted" in d["message"]]


def zizmor_units(
    results: list[dict[str, Any]], ident: str, confidence: Iterable[str] = ()
) -> set[Unit]:
    units = set()
    for result in results:
        sure = not confidence or result["determinations"]["confidence"] in confidence
        if result["ident"] != ident or not sure:
            continue
        for place in result["locations"]:
            if place["symbolic"]["kind"] == "Primary":
                path = place["symbolic"]["key"]["Local"]["verbatim_path"].removeprefix("./")
                units.add((path, place["concrete"]["location"]["start_point"]["row"] + 1))
    return units


def loadable(folder: Path) -> tuple[Path, list[str]]:
    """Copy the folder without workflows zizmor rejects: one such file aborts its whole run."""
    target = CACHE / "loadable" / folder.name
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(folder / ".github", target / ".github")
    rejected = []
    for path in sorted((target / ".github/workflows").glob("*.y*ml")):
        name = str(path.relative_to(target))
        command = [tool("zizmor"), "--offline", "--no-exit-codes", "--no-config", "--no-progress"]
        done = subprocess.run(
            [*command, "--format", "json-v1", name],
            cwd=target, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        if done.returncode:
            rejected.append(name)
            path.unlink()
    return target, rejected


# -- scoring ----------------------------------------------------------------------------------


def step_index(repo: Repo) -> dict[str, list[int]]:
    """First line of every step, per file."""
    return {
        w.path: sorted(s.loc.line for j in w.jobs.values() for s in j.steps)
        for w in repo.workflows.values()
    }


def to_units(raw: Iterable[Unit], index: dict[str, list[int]]) -> set[Unit]:
    units = set()
    for path, line in raw:
        starts = [n for n in index.get(path, []) if n <= line]
        units.add((path, starts[-1] if starts else line))
    return units


def labels(folder: Path, names: list[str]) -> set[Unit]:
    found = set()
    for name in names:
        text = (folder / f"{name}.expected").read_text(encoding="utf-8").split("#select")[-1]
        for line in text.splitlines():
            match = re.match(r"\| (\.github/workflows/[^:/]+):(\d+):", line)
            if match:
                found.add((match[1], int(match[2])))
    return found


def is_held_out(folder: Path, unit: Unit) -> bool:
    key = f"{folder.name}/{unit[0]}"
    return bool(hashlib.sha256(key.encode()).digest()[0] % 2)


def score(predicted: set[Unit], actual: set[Unit]) -> dict[str, float | int]:
    tp, fp, fn = len(predicted & actual), len(predicted - actual), len(actual - predicted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
    }  # fmt: skip


def external(tests: Path) -> dict[str, Any]:
    return {"code_injection": injection(tests / "CWE-094"), "checkout": checkout(tests / "CWE-829")}


def split_scores(
    folder: Path, predictions: dict[str, set[Unit]], actual: set[Unit], errors: dict[str, Any]
) -> dict[str, Any]:
    table: dict[str, Any] = {}
    for split, wanted in (("development", False), ("held_out", True)):
        truth = {u for u in actual if is_held_out(folder, u) == wanted}
        table[split] = {}
        for name, units in predictions.items():
            mine = {u for u in units if is_held_out(folder, u) == wanted}
            table[split][name] = score(mine, truth)
            errors[f"{split}/{name}"] = {
                "false_positives": sorted(mine - truth),
                "missed": sorted(truth - mine),
            }
    return table


def injection(folder: Path) -> dict[str, Any]:
    index = step_index(load(folder))
    actual = to_units(labels(folder, ["CodeInjectionCritical", "CodeInjectionMedium"]), index)
    common, rejected = loadable(folder)
    theirs = zizmor(common)

    def ours(where: Path) -> set[Unit]:
        found = forkpath(where)["findings"]
        return {(f["path"], f["line"]) for f in found if f["rule"] == "FP001"}

    raw = {
        "forkpath": ours(common),
        "zizmor": zizmor_units(theirs, "template-injection"),
        "zizmor (high confidence)": zizmor_units(theirs, "template-injection", ["High"]),
        "actionlint": {(d["filepath"], d["line"]) for d in actionlint(common)},
    }
    predictions = {
        name: {u for u in to_units(units, index) if u[0] in index} for name, units in raw.items()
    }
    everything = {u for u in to_units(ours(folder), index) if u[0] in index}
    errors: dict[str, Any] = {}
    shared = {u for u in actual if u[0] not in rejected}
    scores = split_scores(folder, predictions, shared, errors)
    full = split_scores(folder, {"forkpath, all files": everything}, actual, errors)
    for split in scores:
        scores[split] |= full[split]
    return {"scores": scores, "rejected_by_zizmor": rejected, "errors": errors}


def checkout(folder: Path) -> dict[str, Any]:
    """forkpath only: the other two tools have no equivalent per-step rule."""
    index = step_index(load(folder))
    actual = to_units(labels(folder, ["UntrustedCheckoutCritical", "UntrustedCheckoutHigh"]), index)
    unscored = to_units(labels(folder, ["UntrustedCheckoutMedium"]), index) - actual
    predictions = {}
    for name, extra in (
        ("forkpath (labels' era)", ["--platform", "ghes"]),
        ("forkpath (default)", []),
    ):
        found = {
            (f["path"], f["line"])
            for f in forkpath(folder, *extra)["findings"]
            if f["rule"] == "FP002" and f["severity"] != "low" and not f["holds"]
        }
        units = to_units(found, index) - unscored
        predictions[name] = {u for u in units if u[0] in index}
    errors: dict[str, Any] = {}
    return {"scores": split_scores(folder, predictions, actual, errors), "errors": errors}


def corpus() -> dict[str, Any]:
    """Per repository: does the tool say an outsider can exploit it?"""
    truth = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))
    said: dict[str, set[Unit]] = {
        "forkpath (attack path)": set(),
        "zizmor (any finding)": set(),
        "zizmor (high severity)": set(),
        "zizmor (high, without unpinned-uses)": set(),
        "actionlint (untrusted input)": set(),
    }
    for name in truth:
        folder = HERE / "corpus" / name
        if any(p["rule"] == "FP100" for p in forkpath(folder)["paths"]):
            said["forkpath (attack path)"].add((name, 0))
        results = zizmor(folder)
        if results:
            said["zizmor (any finding)"].add((name, 0))
        high = {r["ident"] for r in results if r["determinations"]["severity"] == "High"}
        if high:
            said["zizmor (high severity)"].add((name, 0))
        if high - {"unpinned-uses"}:
            said["zizmor (high, without unpinned-uses)"].add((name, 0))
        if actionlint(folder):
            said["actionlint (untrusted input)"].add((name, 0))
    actual = {(n, 0) for n, v in truth.items() if v["exploitable"]}
    return {
        "scores": {tool_name: score(units, actual) for tool_name, units in said.items()},
        "errors": {
            tool_name: {
                "false_positives": sorted(n for n, _ in units - actual),
                "missed": sorted(n for n, _ in actual - units),
            }
            for tool_name, units in said.items()
        },
    }


def speed(folder: Path) -> dict[str, float | int]:
    """Best of three wall-clock runs, process start included."""
    timings: dict[str, float | int] = {"workflows": len(load(folder).workflows)}
    runners: dict[str, Callable[[Path], object]] = {
        "forkpath": forkpath, "zizmor": zizmor, "actionlint": actionlint
    }  # fmt: skip
    for name, runner in runners.items():
        best = float("inf")
        for _ in range(3):
            start = time.perf_counter()
            runner(folder)
            best = min(best, time.perf_counter() - start)
        timings[f"{name}_seconds"] = round(best, 2)
    return timings


def show(title: str, scores: dict[str, Any]) -> None:
    print(f"\n### {title}\n")
    print("| Tool | TP | FP | FN | Precision | Recall | F1 |")
    print("|---|---|---|---|---|---|---|")
    for name, s in scores.items():
        numbers = f"{s['precision']:.2f} | {s['recall']:.2f} | {s['f1']:.2f}"
        print(f"| {name} | {s['tp']} | {s['fp']} | {s['fn']} | {numbers} |")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="own corpus only")
    args = parser.parse_args()
    results: dict[str, Any] = {"codeql_commit": COMMIT, "corpus": corpus()}
    show("Own corpus: exploitable by an outsider?", results["corpus"]["scores"])
    if not args.offline:
        tests = fetch()
        results["external"] = external(tests)
        for task, data in results["external"].items():
            for split, scores in data["scores"].items():
                show(f"External {task}, {split}", scores)
        results["speed"] = speed(CACHE / "loadable" / "CWE-094")
        print("\nSpeed:", results["speed"])
        (HERE / "results.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
