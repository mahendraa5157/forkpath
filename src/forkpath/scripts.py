"""Conservative reading of shell and JavaScript snippets. Text matching only, nothing runs.

This is not a shell interpreter. It understands the handful of idioms that carry data between
steps: assignments, command substitution, ``$GITHUB_OUTPUT``/``$GITHUB_ENV`` writes.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from forkpath import limits, taint
from forkpath.knowledge import ANY_EVENT, OUTSIDER, Kind
from forkpath.taint import Taint, Taints

type Resolve = Callable[[str], Taints]

_ANY_TEXT = Kind.TEXT | Kind.MULTILINE
_VAR = re.compile(r"\$(?:env:|\{)?([A-Za-z_][A-Za-z0-9_-]*)")
_ASSIGN = re.compile(
    r"^\s*(?:(?:export|local|declare|readonly|set)\s+(?:-\w+\s+)*)?\$?(?:env:)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\s?\+?=\s?(.*)$"
)
_LOOP = re.compile(r"^\s*(?:for\s+(\w+)\s+in\s+(.*)|while\b.*\bread\s+(?:-\w+\s+)*(\w+)(.*))$")
_FILE_VAR = r"[\"']?\$(?:env:|\{)?GITHUB_(OUTPUT|ENV|PATH)\}?[\"']?"
_REDIRECT = re.compile(
    rf"(?:>>?\s*{_FILE_VAR}|tee\s+(?:-a\s+|--append\s+)?{_FILE_VAR}"
    rf"|Out-File\s[^|]*?{_FILE_VAR}|Add-Content\s[^|]*?{_FILE_VAR})",
    re.I,
)
_OPENS = re.compile(r"(?:^|[;&|]\s*|\bthen\s+|\bdo\s+)\s*(?:if|for|while|until|case)\b")
_CLOSES = re.compile(r"(?:^|[;\s])(?:fi|done|esac)\b")
_ECHO = re.compile(
    r"(?:echo|printf|Write-Output|Write-Host)\s+(?:-\w+\s+)*[\"']?([\w.-]+)=(.*)", re.I
)
_BARE_KV = re.compile(r"^\s*[\"']?([\w.-]+)=(.*)")
_KV_HEREDOC = re.compile(r"([\w.-]+)<<-?\s*[\"']?([^\s\"'>]+)")
_CAT_HEREDOC = re.compile(r"<<-?\s*[\"']?([A-Za-z_]\w*)")
_SET_COMMAND = re.compile(r"::set-(output|env)\s+name=([\w.-]+)::(.*)", re.I)

_PR_API = re.compile(
    r"\bgh\s+(?:pr|issue|run)\s+(?:view|list|diff|status)\b"
    r"|\bgh\s+(?:api|search)\b[^\n]{0,300}?\b(?:pulls?|prs|issues?|comments|commits)\b"
    r"|\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]{0,600}?"
    r"(?:api\.github\.com|GITHUB_API_URL|github\.api_url)[^\n]{0,300}?"
    r"\b(?:pulls?|issues?|comments|commits)\b",
    re.I,
)
_EVENT_FILE = re.compile(r"GITHUB_EVENT_PATH|github\.event_path", re.I)
_GIT_META = re.compile(r"\bgit\s+(?:diff|log|show|diff-tree|ls-files|branch|describe)\b")
_FILE_READ = re.compile(
    r"\$\(\s*<|\b(?:cat|head|tail|jq|yq|sed|awk|grep|cut|sort|find|ls|Get-Content|unzip\s+-p)\b"
)
_JQ_FILTER = re.compile(
    r"(?:--jq|-q|\bjq\b(?:\s+-{1,2}[\w-]+)*)[=\s]+(\"[^\"]*\"|'[^']*'|\.[\w.\[\]]+)"
)
_JSON_FIELDS = re.compile(r"--json[=\s]+[\"']?([\w,\s]+?)[\"']?(?:\s+-|\s*[|)]|$)")
_FREE_FIELD = re.compile(
    r"\b(?:title|body|bodyText|message|ref|label|labels|path|filename|files|comments|commits"
    r"|headRefName|reviews|description|name|head_branch)\b"
)
_REF_FIELD = re.compile(r"\b(?:sha|ref|headRefOid|headRefName|oid|head_branch|head_sha)\b")
_SANITISER = re.compile(
    r"\btr\s+(?:-cd|-dc|-d\s+-c)\b|sed\s+(?:-\w+\s+)*[\"']?s/\[\^|printf\s+[\"']?%[qd]"
    r"|grep\s+-\w*[oE]\w*\s+[\"']\^?\[?(?:0-9|\\d)|\bwc\s+-|\|\s*(?:sha\d+sum|md5sum|base64)\b"
)
_WHITELIST = re.compile(r"\$\{?(\w+)\}?[\"']?\s*=~\s*\^[^.\s]*\$")
_COMMENT = re.compile(r"(?:^|\s)#(?!\{).*$")

_EXEC = re.compile(
    r"""(?:^|[\s;&|(`"'])(?:
      (?:npm|pnpm|yarn|bun)(?:\s+(?!(?:-v|--version|config|audit|view|info|whoami|login|set)\b)[\w:-]+|\s*$)
      |npx\s|bunx\s|make\b(?!\s*=)|cmake\s|ninja\b|just\s|task\s
      |pip3?\s+install\s+(?:-\w+\s+)*(?:-r|-e|\.|--requirement|--editable)
      |python3?\s+(?:-m\s+(?:pip\s+install\s+(?:-r|-e|\.)|pytest|build|tox|unittest)|[\w./-]+\.py)
      |pytest\b|tox\b|nox\b|poetry\s+(?:install|run|build)|uv\s+(?:sync|run|build|pip\s+install)|hatch\s
      |go\s+(?:test|run|generate|build|vet|install)\b|cargo\s+\w|mvnw?\b|mvn\s|gradlew?\s
      |(?:bash|sh|zsh|pwsh|powershell|node|deno|ruby|perl|php|source|\.)\s+(?:-\w+\s+)*[\w./\\-]*[\w-]+\.\w+
      |\.{1,2}[\\/][\w./\\-]*\w|bundle\s+(?:install|exec)|rake\b|composer\s+install
      |dotnet\s+(?:build|test|run|publish|restore)|docker\s+(?:build|compose|buildx)|docker-compose\s
      |terraform\s+(?:init|plan|apply)|pre-commit\s+run|ansible-playbook\s|swift\s+(?:build|test)
      |sbt\b|lerna\s|nx\s|turbo\s|mkdocs\s+build|jekyll\s+build|hugo\b|chmod\s+\+x
      |sed\s+(?:-\w\s+)*-f\s|awk\s+(?:-\w\s+)*-f\s
    )""",
    re.X | re.I | re.M,
)
_SINGLE_QUOTED = re.compile(r"'[^']*'")
# Programs given as text: the first argument is code, so a tainted variable in it runs.
_CODE_ARG = re.compile(
    r"""\b(?:bash|sh|zsh|dash|python3?|node|perl|ruby|pwsh)\s+(?:-\w+\s+){0,5}?-\w*[ce]\s+
        ("[^"]*"|\S+)
      |\b(?:eval|Invoke-Expression|iex)\s+(.*)""",
    re.X | re.I,
)
_PATCH = re.compile(r"\bgit\s+(?:apply|am)\b|\bpatch\s+-")
_NO_SCRIPTS = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:i|ci|install)\b.*--ignore-scripts")
_FETCH = re.compile(
    r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b[^\n]*(?:refs/)?pull/[^\n]*?(?:head|merge)"
)
_GIT_SWITCH = re.compile(
    r"\bgit\s+(?:-c\s+\S+\s+)*(?:checkout|switch|reset|merge|pull|clone|fetch|worktree\s+add)\b"
)
_ARTIFACT = re.compile(
    r"\bgh\s+run\s+download\b|actions/artifacts/|\barchive_download_url\b|downloadArtifact\b"
)


EVENT_TAINT = Taint("fields of the event file ($GITHUB_EVENT_PATH)", _ANY_TEXT | Kind.REF, OUTSIDER)


@dataclass(slots=True)
class Write:
    """One value written to a runner file such as ``$GITHUB_ENV``."""

    target: str  # OUTPUT, ENV or PATH
    name: str
    taints: Taints
    line: int


@dataclass(slots=True)
class ScriptFacts:
    writes: list[Write] = field(default_factory=list)
    executes: list[tuple[int, str]] = field(default_factory=list)
    fetches: list[tuple[int, Taints]] = field(default_factory=list)  # checks out PR code
    artifact_line: int | None = None
    evaluates: list[tuple[int, Taints]] = field(default_factory=list)  # variables run as code
    patches: list[tuple[int, str]] = field(default_factory=list)  # applies a patch file
    truncated: bool = False


@dataclass(slots=True)
class Surroundings:
    """What the script can see: expression taints, environment and workspace contents."""

    resolve: Resolve
    env: dict[str, Taints]
    files: Taints = ()  # attacker files present in the workspace
    git: Taints = ()  # attacker commits present in the checkout


def is_oversized(text: str) -> bool:
    lines = text.split("\n")
    return len(lines) > limits.MAX_SCRIPT_LINES or any(
        len(line) > limits.MAX_SCRIPT_LINE_CHARS for line in lines
    )


def lines_of(text: str) -> Iterator[tuple[int, str]]:
    """Logical lines with their starting offset; continuations joined, comments dropped."""
    held, start = "", 0
    for number, raw in enumerate(text.split("\n")[: limits.MAX_SCRIPT_LINES]):
        line = raw[: limits.MAX_SCRIPT_LINE_CHARS]
        if not held:
            start = number
        if line.endswith(("\\", "`")) and len(held) < limits.MAX_SCRIPT_LINE_CHARS:
            held += line[:-1] + " "
            continue
        full, held = held + line, ""
        yield start, _COMMENT.sub("", full) if "#" in full else full
    if held:
        yield start, held


class _Reader:
    def __init__(self, around: Surroundings) -> None:
        self.around = around
        self.vars: dict[str, Taints] = dict(around.env)
        self.facts = ScriptFacts()
        self.branches = 0  # open if/for/while/case blocks

    def fragment(self, text: str) -> Taints:
        """Untrusted data that may appear in the output of a shell fragment."""
        if _SANITISER.search(text):
            return ()
        names = {m[1] for m in _VAR.finditer(text)}
        known = [self.vars[n] for n in names if n in self.vars]
        found = taint.merge(self.around.resolve(text), *known)
        if _PR_API.search(text):
            found = taint.merge(found, (API_TAINT,))
        if _EVENT_FILE.search(text) and _FILE_READ.search(text):
            found = taint.merge(found, (EVENT_TAINT,))
        if self.around.files and _FILE_READ.search(text):
            found = taint.merge(found, self.around.files)
        if self.around.git and _GIT_META.search(text):
            found = taint.merge(found, self.around.git)
        return _narrow(found, text) if found else ()

    def read(self, text: str) -> ScriptFacts:
        logical = list(lines_of(text))
        targets = _block_targets([line for _, line in logical])
        open_value: tuple[str, str, str, int] | None = None  # target, name, delimiter, line
        pending: Taints = ()
        for index, (number, line) in enumerate(logical):
            redirect = _REDIRECT.search(line)
            target = _target(redirect) or targets.get(index, "")
            if open_value:
                body = line[: redirect.start()] if redirect else line
                if open_value[2] in line:
                    self.facts.writes.append(
                        Write(open_value[0], open_value[1], pending, open_value[3])
                    )
                    open_value, pending = None, ()
                    continue
                pending = taint.merge(pending, self.fragment(body))
            elif target and (heredoc := _KV_HEREDOC.search(line)) and "=" not in heredoc[1]:
                open_value = (target, heredoc[1], heredoc[2], number)
            elif target:
                self._write(target, line[: redirect.start()] if redirect else line, number)
            self._commands(line, number)
            self._evaluates(line, number)
            self.branches += len(_OPENS.findall(line))
            self._variables(line)
            self.branches = max(0, self.branches - len(_CLOSES.findall(line)))
        if open_value:
            self.facts.writes.append(Write(open_value[0], open_value[1], pending, open_value[3]))
        self._effects(logical)
        self.facts.truncated = is_oversized(text)
        return self.facts

    def _write(self, target: str, body: str, number: int) -> None:
        pair = _ECHO.search(body) or _BARE_KV.match(body)
        if target == "PATH":
            self.facts.writes.append(Write(target, "PATH", self.fragment(body), number))
        elif pair:
            self.facts.writes.append(Write(target, pair[1], self.fragment(pair[2]), number))
        elif found := self.fragment(body):
            self.facts.writes.append(Write(target, "*", found, number))

    def _commands(self, line: str, number: int) -> None:
        if match := _SET_COMMAND.search(line):
            target = "OUTPUT" if match[1].lower() == "output" else "ENV"
            self.facts.writes.append(Write(target, match[2], self.fragment(match[3]), number))

    def _evaluates(self, line: str, number: int) -> None:
        """``eval "$X"`` and ``bash -c "$X"``. Single quotes keep a variable from expanding."""
        match = _CODE_ARG.search(_SINGLE_QUOTED.sub("''", line))
        if match is None:
            return
        names = {m[1] for m in _VAR.finditer(match[1] or match[2] or "")}
        found = taint.merge(*(self.vars.get(n, ()) for n in sorted(names)))
        if text := taint.of_kind(found, Kind.TEXT):
            self.facts.evaluates.append((number, text))

    def _variables(self, line: str) -> None:
        if match := _WHITELIST.search(line):
            self.vars.pop(match[1], None)
        elif match := _ASSIGN.match(line):
            # Inside a branch the assignment may not happen, so the old value still counts.
            old = self.vars.get(match[1], ()) if self.branches > 0 else ()
            self.vars[match[1]] = taint.merge(old, self.fragment(match[2]))
        elif match := _LOOP.match(line):
            name = match[1] or match[3]
            self.vars[name] = self.fragment(match[2] or match[4] or line)

    def _effects(self, logical: list[tuple[int, str]]) -> None:
        for number, line in logical:
            if _FETCH.search(line):
                self.facts.fetches.append((number, ()))
            elif _GIT_SWITCH.search(line):
                refs = taint.of_kind(self.fragment(line), Kind.REF)
                if refs:
                    self.facts.fetches.append((number, refs))
            if _PATCH.search(line):
                self.facts.patches.append((number, line))
            if self.facts.artifact_line is None and _ARTIFACT.search(line):
                self.facts.artifact_line = number
            command = _EXEC.search(line)
            if (
                command
                and not _NO_SCRIPTS.search(line)
                and not _only_printed(line, command.start())
            ):
                self.facts.executes.append((number, command[0].strip(" \t;&|(`\"'")[:60]))


def _only_printed(line: str, position: int) -> bool:
    """``echo "run make first"`` prints a command; it does not run one."""
    printed = re.match(r"\s*(?:echo|printf|Write-\w+)\s", line)
    return bool(printed) and not re.search(r"\$\(|`|&&|;|\|", line[:position])


def _target(match: re.Match[str] | None) -> str:
    return next((g.upper() for g in match.groups() if g), "") if match else ""


def _block_targets(lines: list[str]) -> dict[int, str]:
    """Lines inside ``{ ... } >> "$GITHUB_OUTPUT"`` or ``cat <<EOF >> "$GITHUB_ENV"``."""
    targets: dict[int, str] = {}
    opened: list[int] = []
    delimiter, target = "", ""
    for index, line in enumerate(lines):
        stripped = line.strip()
        if delimiter:
            if stripped == delimiter:
                delimiter = ""
            else:
                targets[index] = target
            continue
        redirect = _REDIRECT.search(line)
        if stripped == "{" or stripped.startswith("{ "):
            opened.append(index)
        elif stripped.startswith("}") and opened:
            start = opened.pop()
            if redirect:
                targets.update(dict.fromkeys(range(start, index), _target(redirect)))
        elif redirect and "cat" in line and (heredoc := _CAT_HEREDOC.search(line)):
            delimiter, target = heredoc[1], _target(redirect)
    return targets


API_TAINT = Taint(
    "GitHub API data about the pull request or issue", _ANY_TEXT | Kind.REF, ANY_EVENT
)


def _narrow(taints: Taints, text: str) -> Taints:
    """If the fragment selects JSON fields, keep only what those fields can carry.

    That holds for GitHub's own API data. In a file the attacker wrote, ``.number`` can be any
    text at all, so file taints are never narrowed.
    """
    files = taint.of_kind(taints, Kind.FILE)
    others = tuple(t for t in taints if t not in files)
    return taint.merge(files, _narrow_api(others, text))


def _narrow_api(taints: Taints, text: str) -> Taints:
    selected = " ".join(m[1] for m in _JQ_FILTER.finditer(text))
    if not selected:
        fields = _JSON_FIELDS.search(text)
        selected = fields[1] if fields else ""
    if not selected:
        return taints
    selected = re.sub(r"\.base\b[\w.]*", "", selected)
    kind = Kind(0)
    if _FREE_FIELD.search(selected):
        kind |= _ANY_TEXT
    if _REF_FIELD.search(selected):
        kind |= Kind.REF
    if not kind and not re.search(r"\w", selected):
        return taints  # a filter such as '.' selects everything
    unknown_field = not kind and not re.search(
        r"\b(?:number|id|state|author|login|isDraft|url|mergeable|databaseId)\b", selected
    )
    return taints if unknown_field else taint.limit(taints, kind)


def read_shell(text: str, around: Surroundings) -> ScriptFacts:
    return _Reader(around).read(text)


_JS_API = re.compile(
    r"\.(?:pulls|issues|repos)\.(?:get|list\w*|getComment|getCommit)\b|\bgithub\.(?:request|graphql)\b"
    r"|context\.payload\b"
)
_JS_FREE = re.compile(r"\b(?:title|body|head\.ref|head_ref|filename|message|label|headRefName)\b")
_JS_REF = re.compile(r"\b(?:head\.(?:sha|ref)|head_sha|head_ref|headRefOid|merge_commit_sha)\b")
_JS_WHOLE = re.compile(
    r"\breturn\s+(?:JSON\.stringify\()?\s*(?:\w+\.data|data|\w*(?:pr|pull|issue|response|result)\w*)"
    r"\s*\)?\s*(?:;|$|\})",
    re.I | re.M,
)
_JS_SET = re.compile(r"setOutput\(\s*[\"'`]([\w.-]+)[\"'`]\s*,\s*([^\n]{1,300})")
_JS_RETURN = re.compile(r"\breturn\b([^\n]*(?:\n[^\n}]{0,200}){0,8})")


def js_outputs(text: str) -> dict[str, Kind]:
    """Outputs of an ``actions/github-script`` step that may carry API data."""
    if len(text) > limits.MAX_FILE_BYTES or not _JS_API.search(text):
        return {}
    outputs: dict[str, Kind] = {}
    for match in _JS_SET.finditer(text):
        if kind := _js_kind(match[2]):
            outputs[match[1].lower()] = kind
    result = Kind(0)
    if _JS_WHOLE.search(text):
        result = _ANY_TEXT | Kind.REF
    for match in _JS_RETURN.finditer(text):
        result |= _js_kind(match[1])
    if result:
        outputs["result"] = result
    return outputs


def _js_kind(value: str) -> Kind:
    kind = Kind(0)
    if _JS_FREE.search(value):
        kind |= _ANY_TEXT
    if _JS_REF.search(value):
        kind |= Kind.REF
    return kind
