# Decisions

Choices made without asking, with the reason. Newest last.

1. **Name `forkpath`.** Free on PyPI when checked on 23 December 2026. Nothing has been published.
2. **One runtime dependency (PyYAML), used only for its event stream.** Avoids constructing
   objects and gives line numbers. No graph library: the graph is small.
3. **No network access.** The tool sees untrusted repositories; offline is safer and reproducible.
   Cost: it cannot look up tags, repository settings or remote actions.
4. **Suggest fixes, do not apply them.** An automatic rewrite of a shell script can break quoting.
   zizmor already offers auto-fix.
5. **No generic "dangerous trigger" rule.** Using `pull_request_target` is not a flaw by itself;
   the path engine reports it when it matters.
6. **Unreachable findings stay, rated low.** Hiding them would hide a future mistake in the `if:`.
7. **Gates lower a rating by one step.** Labels and permission checks help but fail in practice
   (code can change after approval), so paths behind them are not removed.
8. **`github.actor == 'dependabot[bot]'` is not a gate that holds.** It names who acted last.
9. **Unknown default token means "medium, assumed".** Set `--default-token` to be exact.
10. **Version comments next to a pinned `actions/checkout` commit are ignored** when judging the
    fork guard, because nothing verifies them. For `tj-actions/changed-files` the comment is used
    as a hint only; the worst case is one wrong finding.
11. **`pull_request_target` paths are reported although public repositories block the event by
    default since 2 December 2026.** The policy is not visible in files; it is printed as an
    assumption.
12. **`pull_request_review*` events are treated as unprivileged for forks**, following GitHub's
    documentation. CodeQL's tests treat them as privileged.
13. **Actions from `actions/*` and `github/*` are exempt from the pinning rule.** They share
    GitHub's own trust boundary. zizmor is stricter.
14. **Incomplete scans exit 2.** A file that cannot be read must not look clean.
15. **CodeQL data is downloaded, not copied**, at a pinned commit.
16. **CI pins every action by commit** and gives each job only the scopes it needs.
17. **Not pushed.** No GitHub account was linked to the build environment, so history is local and
    the GitHub Actions workflow itself has never run on GitHub. Every command in its `test` job
    was run locally instead.
18. **Dependency lockfiles for workflows are not read.** Pinned-by-lockfile actions may still be
    reported by FP007.
