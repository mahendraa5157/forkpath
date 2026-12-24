from __future__ import annotations

import pytest
from helpers import check, job, outsider, severities, steps

from forkpath.facts import Settings

TITLE = "${{ github.event.issue.title }}"


def test_direct_injection_is_a_critical_path() -> None:
    result = check(a=steps("issues", f"- run: |\n    echo start\n    echo {TITLE}"))
    assert severities(result, "FP001") == ["high"]
    assert outsider(result) == ["critical"]
    finding = next(f for f in result.findings if f.rule == "FP001")
    assert finding.loc.line == 9
    assert "ISSUE_TITLE: ${{ github.event.issue.title }}" in finding.fix


def test_environment_variable_is_safe() -> None:
    body = f'- run: echo "$T"\n  env:\n    T: {TITLE}'
    assert severities(check(a=steps("issues", body)), "FP001") == []


def test_env_expression_is_not_safe() -> None:
    body = f"- run: echo ${{{{ env.T }}}}\n  env:\n    T: {TITLE}"
    assert severities(check(a=steps("issues", body)), "FP001") == ["high"]


@pytest.mark.parametrize(
    "expression",
    [
        "github.event.issue.number",
        "github.event.issue.user.login",
        "github.event.issue.title == 'x'",
        "contains(github.event.issue.title, 'x')",
        "github.event.pull_request.title",  # null on issues
        "secrets.TOKEN",
        "github.sha",
    ],
)
def test_harmless_expressions(expression: str) -> None:
    result = check(a=steps("issues", f"- run: echo ${{{{ {expression} }}}}"))
    assert severities(result, "FP001") == []


def test_pull_request_event_is_low_and_has_no_path() -> None:
    result = check(a=steps("pull_request", "- run: echo ${{ github.head_ref }}"))
    assert severities(result, "FP001") == ["low"]
    assert outsider(result) == []


def test_step_outputs_carry_taint() -> None:
    body = f"""
        - id: a
          env: {{B: "{TITLE}"}}
          run: |
            X="$B"
            echo "t=$X" >> "$GITHUB_OUTPUT"
            echo "n=1" >> "$GITHUB_OUTPUT"
        - run: echo ${{{{ steps.a.outputs.t }}}}
        - run: echo ${{{{ steps.a.outputs.n }}}}
        """
    result = check(a=steps("issues", body))
    assert [f.loc.line for f in result.findings if f.rule == "FP001"] == [13]


@pytest.mark.parametrize(
    "write",
    [
        'echo "t=$B" >> $GITHUB_OUTPUT',
        'echo "t=$B" | tee -a "$GITHUB_OUTPUT"',
        'echo "::set-output name=t::$B"',
        '{\n  echo "t=$B"\n} >> "$GITHUB_OUTPUT"',
        'cat <<EOF >> "$GITHUB_OUTPUT"\nt=$B\nEOF',
        'echo "t<<END" >> "$GITHUB_OUTPUT"\necho "$B" >> "$GITHUB_OUTPUT"\necho END >> "$GITHUB_OUTPUT"',
    ],
)
def test_output_idioms(write: str) -> None:
    script = "\n".join("    " + line for line in write.split("\n"))
    body = f"- id: a\n  env:\n    B: {TITLE}\n  run: |\n{script}\n- run: echo ${{{{ steps.a.outputs.t }}}}"
    assert severities(check(a=steps("issues", body)), "FP001") == ["high"]


@pytest.mark.parametrize(
    "script",
    [
        'X=$(echo "$B" | tr -cd "a-z")\n    echo "t=$X" >> $GITHUB_OUTPUT',
        '[[ "$B" =~ ^[0-9]+$ ]] || exit 1\n    echo "t=$B" >> $GITHUB_OUTPUT',
    ],
)
def test_sanitisers_clear_taint(script: str) -> None:
    body = f"- id: a\n  env:\n    B: {TITLE}\n  run: |\n    {script}\n- run: echo ${{{{ steps.a.outputs.t }}}}"
    assert severities(check(a=steps("issues", body)), "FP001") == []


def test_api_reads_are_tainted_but_numbers_are_not() -> None:
    body = """
        - id: a
          run: |
            echo "t=$(gh pr view 1 --json title --jq .title)" >> $GITHUB_OUTPUT
            echo "n=$(gh pr view 1 --json number --jq .number)" >> $GITHUB_OUTPUT
        - run: echo ${{ steps.a.outputs.t }}
        - run: echo ${{ steps.a.outputs.n }}
        """
    result = check(a=steps("issue_comment", body))
    assert len(severities(result, "FP001")) == 1


def test_github_script() -> None:
    code = "- uses: actions/github-script@v8\n  with:\n    script: |\n      "
    assert severities(check(a=steps("issues", code + f"log(`{TITLE}`)")), "FP001") == ["high"]
    safe = code + "log(${{ toJSON(github.event.issue.title) }})"
    assert severities(check(a=steps("issues", safe)), "FP001") == []


def test_needs_and_matrix() -> None:
    text = f"""
        on: issues
        permissions: {{contents: write}}
        jobs:
          a:
            runs-on: x
            outputs:
              list: ${{{{ steps.s.outputs.l }}}}
            steps:
              - id: s
                run: echo "l=$T" >> $GITHUB_OUTPUT
                env: {{T: "{TITLE}"}}
          b:
            needs: a
            runs-on: x
            strategy:
              matrix:
                item: ${{{{ fromJSON(needs.a.outputs.list) }}}}
            steps:
              - run: echo ${{{{ matrix.item }}}}
        """
    result = check(a=text)
    assert severities(result, "FP001") == ["high"]
    path = next(p for p in result.paths if p.rule == "FP100")
    assert any("matrix value" in s.text for s in path.steps)


CALLEE = """
    on:
      workflow_call:
        inputs:
          title: {type: string}
    jobs:
      inner:
        runs-on: x
        steps:
          - run: echo ${{ inputs.title }}
    """


def test_reusable_workflow_input() -> None:
    caller = f"""
        on: issues
        permissions: {{contents: write}}
        jobs:
          call:
            uses: ./.github/workflows/lib.yml
            with:
              title: {TITLE}
        """
    result = check(a=caller, lib=CALLEE)
    assert severities(result, "FP001") == ["high"]
    assert outsider(result) == ["critical"]  # token rights come from the caller


def test_reusable_workflow_without_local_caller_is_low() -> None:
    result = check(lib=CALLEE)
    assert severities(result, "FP005") == ["low"]
    assert outsider(result) == []


def test_composite_action() -> None:
    action = """
        inputs: {t: {default: none}}
        outputs: {o: {value: "${{ inputs.t }}"}}
        runs:
          using: composite
          steps:
            - run: echo ${{ inputs.t }}
        """
    body = (
        f"- id: c\n  uses: ./x\n  with:\n    t: {TITLE}\n- run: echo ${{{{ steps.c.outputs.o }}}}"
    )
    result = check(a=steps("issues", body), action_x=action)
    assert sorted(f.loc.path for f in result.findings if f.rule == "FP001") == [
        ".github/workflows/a.yml",
        "x/action.yml",
    ]
    assert severities(check(action_x=action), "FP005") == ["low"]


def test_recursive_actions_and_workflows_terminate() -> None:
    action = "runs:\n  using: composite\n  steps:\n    - uses: ./x\n"
    loop = "on: [issues, workflow_call]\njobs:\n  a:\n    uses: ./.github/workflows/a.yml\n"
    check(a=loop, b=steps("issues", "- uses: ./x"), action_x=action)
    check(a="on: issues\njobs:\n  a: {needs: b, steps: []}\n  b: {needs: a, steps: []}\n")


# -- checkout ---------------------------------------------------------------------------------

HEAD = "${{ github.event.pull_request.head.sha }}"


def pwn(ref: str, *, extra: str = "", tail: str = "- run: npm ci") -> str:
    return steps(
        "pull_request_target",
        f"- uses: actions/checkout@{ref}\n  with:\n    ref: {HEAD}\n{extra}{tail}",
    )


@pytest.mark.parametrize(
    ("ref", "severity"),
    [
        ("v4", "low"),
        ("v7", "low"),
        ("v4.4.0", "low"),
        ("v4.2.2", "high"),
        ("v1", "high"),
        ("11bd71901bbe5b1630ceea73d27597364c9af683", "high"),
        ("9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0", "low"),
    ],
)
def test_checkout_guard_depends_on_the_release(ref: str, severity: str) -> None:
    result = check(a=pwn(ref))
    assert severities(result, "FP002") == [severity]
    assert bool(outsider(result)) == (severity == "high")


def test_guard_opt_out_and_ghes() -> None:
    opted = pwn("v7", extra="    allow-unsafe-pr-checkout: true\n")
    assert outsider(check(a=opted)) == ["critical"]
    assert outsider(check(Settings(platform_guards=False), a=pwn("v7"))) == ["critical"]


def test_checkout_without_execution_is_medium() -> None:
    result = check(a=pwn("v4.2.2", tail="- run: ls"))
    assert severities(result, "FP002") == ["medium"]
    assert outsider(result) == []


def test_checkout_in_other_directory_must_be_used() -> None:
    aside = "    path: pr\n"
    assert outsider(check(a=pwn("v4.2.2", extra=aside, tail="- run: npm ci"))) == []
    assert outsider(check(a=pwn("v4.2.2", extra=aside, tail="- run: cd pr && npm ci")))


def test_trusted_checkout_replaces_the_workspace() -> None:
    tail = "- uses: actions/checkout@v4\n- run: npm ci"
    assert outsider(check(a=pwn("v4.2.2", tail=tail))) == []


def test_issue_comment_is_not_covered_by_the_guard() -> None:
    body = """
        - uses: actions/checkout@v7
          with:
            ref: refs/pull/${{ github.event.issue.number }}/merge
        - run: make
        """
    assert outsider(check(a=steps("issue_comment", body))) == ["critical"]
    body = "- run: gh pr checkout ${{ github.event.issue.number }}\n- run: make"
    assert outsider(check(a=steps("issue_comment", body))) == ["critical"]


def test_branch_name_without_repository_is_not_fork_code() -> None:
    body = (
        "- uses: actions/checkout@v4.2.2\n  with:\n    ref: ${{ github.head_ref }}\n- run: npm ci"
    )
    result = check(a=steps("pull_request_target", body))
    assert outsider(result) == []
    assert severities(result, "FP002") == ["low"]


def test_ignore_scripts_and_echo_do_not_execute() -> None:
    assert outsider(check(a=pwn("v4.2.2", tail="- run: npm ci --ignore-scripts"))) == []
    assert outsider(check(a=pwn("v4.2.2", tail="- run: echo run make first"))) == []


def test_fork_check_removes_the_path_but_keeps_a_low_finding() -> None:
    body = f"""
        if: github.event.pull_request.head.repo.full_name == github.repository
        steps:
          - uses: actions/checkout@v4.2.2
            with: {{ref: "{HEAD}"}}
          - run: make
        """
    result = check(a=job("pull_request_target", body))
    assert outsider(result) == []
    assert severities(result, "FP002") == ["low"]


def test_label_gate_lowers_the_path() -> None:
    body = f"""
        if: contains(github.event.pull_request.labels.*.name, 'ok')
        steps:
          - uses: actions/checkout@v4.2.2
            with: {{ref: "{HEAD}"}}
          - run: make
        """
    result = check(a=job("pull_request_target", body))
    assert outsider(result) == ["high"]
    assert result.paths[0].gates[0].text == "label 'ok' is present"


def test_permission_check_job_is_a_gate() -> None:
    text = """
        on: issue_comment
        permissions: {contents: write}
        jobs:
          auth:
            runs-on: x
            steps:
              - run: gh api repos/o/r/collaborators/$A/permission
          work:
            needs: auth
            runs-on: x
            steps:
              - run: echo ${{ github.event.comment.body }}
        """
    result = check(a=text)
    assert severities(result, "FP001") == ["medium"]
    assert outsider(result) == ["high"]


def test_skipped_need_blocks_unless_always() -> None:
    text = """
        on: issue_comment
        permissions: {contents: write}
        jobs:
          gate:
            if: github.event.comment.author_association == 'OWNER'
            runs-on: x
            steps: [{run: "true"}]
          work:
            needs: gate
            CONDITION
            runs-on: x
            steps:
              - run: echo ${{ github.event.comment.body }}
        """
    assert outsider(check(a=text.replace("CONDITION", "name: w"))) == []
    assert outsider(check(a=text.replace("CONDITION", "if: always()"))) == ["critical"]


# -- artifacts, env files, pivots ---------------------------------------------------------------

UPSTREAM = "name: CI\non: pull_request\njobs: {t: {runs-on: x, steps: []}}\n"
RUN = "{workflow_run: {workflows: [CI]}}"


def test_artifact_execution_and_env_write() -> None:
    fetch = "- uses: actions/download-artifact@v4\n  with:\n    run-id: 1\n"
    result = check(ci=UPSTREAM, b=steps(RUN, fetch + "- run: ./run.sh"))
    assert severities(result, "FP003") == ["high"]
    assert outsider(result) == ["critical"]
    result = check(ci=UPSTREAM, b=steps(RUN, fetch + '- run: cat env.txt >> "$GITHUB_ENV"'))
    assert severities(result, "FP004") == ["high"]


def test_single_line_text_cannot_add_env_entries() -> None:
    write = '- run: echo "T=$T" >> $GITHUB_ENV\n  env:\n    T: ${{ github.event.issue.FIELD }}'
    title = check(a=steps("issues", write.replace("FIELD", "title")))
    body = check(a=steps("issues", write.replace("FIELD", "body")))
    assert (severities(title, "FP004"), severities(body, "FP004")) == ([], ["high"])


def test_workflow_run_behind_trusted_events_is_unreachable() -> None:
    upstream = UPSTREAM.replace("pull_request", "push")
    body = "- uses: dawidd6/action-download-artifact@v6\n- run: ./run.sh"
    assert outsider(check(ci=upstream, b=steps(RUN, body))) == []


def test_unknown_upstream_is_stated() -> None:
    result = check(b=steps(RUN, "- run: echo ${{ github.event.workflow_run.head_branch }}"))
    assert any("upstream workflow was not found" in a for a in result.paths[0].assumptions)


RELEASE = """
    name: Release
    on:
      workflow_dispatch:
        inputs: {v: {}}
    permissions: {contents: read}
    jobs:
      ship:
        runs-on: x
        steps:
          - run: ./release ${{ inputs.v }}
            env: {T: "${{ secrets.NPM_TOKEN }}"}
    """


def test_dispatch_pivot_needs_actions_write() -> None:
    bad = f"- run: echo {TITLE}"
    with_right = steps("issues", bad, head="permissions: {actions: write}")
    result = check(a=with_right, r=RELEASE)
    assert outsider(result)[0] == "critical"
    assert "NPM_TOKEN" in result.paths[0].title
    without = steps("issues", bad, head="permissions: {issues: write}")
    assert outsider(check(a=without, r=RELEASE)) == ["medium"]


def test_repository_dispatch_pivot() -> None:
    target = """
        name: Sync
        on: repository_dispatch
        permissions: {contents: read}
        jobs:
          s:
            runs-on: x
            steps:
              - run: ./sync ${{ github.event.client_payload.ref }}
                env: {T: "${{ secrets.KEY }}"}
        """
    result = check(a=steps("issues", f"- run: echo {TITLE}"), r=target)
    assert any("KEY" in p.title for p in result.paths)


@pytest.mark.parametrize(
    ("script", "found"),
    [
        ('eval "echo $T"', True),
        ('bash -c "$T"', True),
        ("bash -euo pipefail -c $T", False),  # option with a value: a known gap
        ("bash -c 'echo \"$T\"'", False),
        ("python3 -c 'import sys' \"$T\"", False),
        ('echo "$T"', False),
    ],
)
def test_variables_run_as_code(script: str, found: bool) -> None:
    body = f"- env:\n    T: {TITLE}\n  run: |\n    {script}"
    assert bool(severities(check(a=steps("issues", body)), "FP001")) is found


def test_patch_from_artifact_taints_the_workspace() -> None:
    fetch = "- uses: dawidd6/action-download-artifact@v6\n  with: {path: /tmp/in}\n"
    unused = check(ci=UPSTREAM, b=steps(RUN, fetch + "- run: npm ci"))
    applied = check(ci=UPSTREAM, b=steps(RUN, fetch + "- run: git apply /tmp/in/x\n- run: npm ci"))
    assert (outsider(unused), outsider(applied)) == ([], ["critical"])


def test_every_caller_of_a_reusable_workflow_counts() -> None:
    call = (
        "on: issues\npermissions: {{contents: {0}}}\njobs:\n  c:\n"
        "    uses: ./.github/workflows/lib.yml\n    with:\n      title: "
        + TITLE.replace("{", "{{").replace("}", "}}")
        + "\n"
    )
    assert outsider(check(a=call.format("read"), b=call.format("write"), lib=CALLEE)) == [
        "critical"
    ]


def test_number_field_of_an_attacker_file_is_not_a_number() -> None:
    body = """
        - uses: dawidd6/action-download-artifact@v6
        - id: n
          run: |
            echo "a=$(jq .pull_request.number event.json)" >> $GITHUB_OUTPUT
            echo "b=$(cat event.json)" >> $GITHUB_OUTPUT
        - run: echo ${{ steps.n.outputs.a }}
        - run: echo ${{ fromJSON(steps.n.outputs.b).number }}
        """
    assert severities(check(ci=UPSTREAM, b=steps(RUN, body)), "FP001") == ["high", "high"]


def test_event_file_fields() -> None:
    body = """
        - id: n
          run: |
            echo "t=$(jq -r .issue.title "$GITHUB_EVENT_PATH")" >> $GITHUB_OUTPUT
            echo "n=$(jq -r .issue.number "$GITHUB_EVENT_PATH")" >> $GITHUB_OUTPUT
        - run: echo ${{ steps.n.outputs.t }}
        - run: echo ${{ steps.n.outputs.n }}
        """
    result = check(a=steps("issues", body))
    assert [f.loc.line for f in result.findings if f.rule == "FP001"] == [11]


def test_scheduled_api_data_is_reported_low() -> None:
    body = "- id: i\n  uses: octokit/request-action@v2\n- run: echo '${{ steps.i.outputs.data }}'"
    assert severities(check(a=steps("{schedule: [{cron: '0 0 * * *'}]}", body)), "FP001") == ["low"]


@pytest.mark.parametrize(("style", "count"), [("shell", 0), ("escape", 0), ("json", 1), ("csv", 1)])
def test_paths_filter_quoting(style: str, count: int) -> None:
    body = f"- id: f\n  uses: dorny/paths-filter@v3\n  with: {{list-files: {style}}}\n"
    body += "- run: echo ${{ steps.f.outputs.x_files }}"
    assert len(severities(check(a=steps("pull_request_target", body)), "FP001")) == count


def test_file_counts_are_harmless() -> None:
    body = "- id: c\n  uses: tj-actions/changed-files@v40\n- run: echo ${{ steps.c.outputs.all_changed_files_count }}"
    assert severities(check(a=steps("pull_request_target", body)), "FP001") == []


def test_reset_inside_a_branch_does_not_clean_a_variable() -> None:
    body = f"""
        - id: a
          env: {{T: "{TITLE}"}}
          run: |
            X="$T"
            if [ -z "$X" ]; then
              X=""
            fi
            Y="$T"
            Y=""
            echo "x=$X" >> $GITHUB_OUTPUT
            echo "y=$Y" >> $GITHUB_OUTPUT
        - run: echo ${{{{ steps.a.outputs.x }}}}
        - run: echo ${{{{ steps.a.outputs.y }}}}
        """
    assert len(severities(check(a=steps("issues", body)), "FP001")) == 1


def test_choice_inputs_are_not_free_text() -> None:
    limited = RELEASE.replace("{v: {}}", "{v: {type: choice, options: [a]}}")
    assert severities(check(r=limited), "FP005") == []


CACHED = """
    name: Publish
    on: push
    permissions: {contents: write}
    jobs:
      p:
        runs-on: x
        steps:
          - uses: actions/setup-node@v6
            with: {cache: npm}
    """


def test_cache_pivot_follows_the_2026_rules() -> None:
    bad = steps("issues", f"- run: echo {TITLE}", head="permissions: {contents: read}")
    assert outsider(check(a=bad, p=CACHED)) == []
    opted = "cache-mode: write\n" + bad
    assert outsider(check(a=opted, p=CACHED)) == ["critical"]
    assert outsider(check(Settings(platform_guards=False), a=bad, p=CACHED)) == ["critical"]


def test_default_token_setting() -> None:
    text = steps("issues", f"- run: echo {TITLE}", head="name: x")
    assert outsider(check(a=text)) == ["medium"]
    assert outsider(check(Settings(default_token="write"), a=text)) == ["critical"]
    assert outsider(check(Settings(default_token="read"), a=text)) == []


def test_changed_files_action() -> None:
    body = "- id: c\n  uses: tj-actions/changed-files@REF\n- run: echo ${{ steps.c.outputs.all_changed_files }}"
    event = "pull_request_target"
    old = steps(event, body.replace("REF", "v40"))
    new = steps(event, body.replace("REF", "v46"))
    pinned = steps(event, body.replace("REF", "a" * 40 + " # v39.1.0"))
    assert [len(severities(check(a=t), "FP001")) for t in (old, new, pinned)] == [1, 0, 1]


def test_parsed_json_fields() -> None:
    body = """
        - id: pr
          uses: actions/github-script@v8
          with:
            script: |
              const pr = await github.rest.pulls.get({pull_number: 1});
              return pr.data;
        - run: echo ${{ fromJSON(steps.pr.outputs.result).head.FIELD }}
        """
    sha = check(a=steps("issue_comment", body.replace("FIELD", "sha")))
    ref = check(a=steps("issue_comment", body.replace("FIELD", "ref")))
    assert (severities(sha, "FP001"), severities(ref, "FP001")) == ([], ["high"])
