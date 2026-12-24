# Fifteen questions about the design

**1. What does forkpath do that a linter does not?**
A linter reports lines. forkpath connects them: it shows that a stranger's pull request leads to an
artifact, the artifact to a script, the script to a token, and the token to a release job with an
npm secret. The demo in `examples/vulnerable` is exactly that chain.

**2. What is a "pwn request"?**
A workflow that runs on `pull_request_target` has the base repository's secrets. If it checks out
and runs the pull request's code, the stranger who opened it runs code next to those secrets.
Newer `actions/checkout` releases refuse this, but old pins and `git fetch` do not.

**3. Why evaluate `if:` "as an attacker"?**
Whether a job is dangerous depends on whether an outsider can start it. I replace attacker facts
with symbols: `head.repo.full_name` is "a fork", `author_association` is "outsider". Comparing "a
fork" with `github.repository` is definitely false, so the job is unreachable.

**4. Why three-valued logic?**
Much is unknown, such as `vars.X`. If unknown counted as false, forkpath would hide real problems.
Unknown therefore keeps a job reachable, and only *definitely false* removes a path.

**5. How is taint represented?**
As a source plus abilities: TEXT can break out of a script, MULTILINE can add lines to
`$GITHUB_ENV`, REF names attacker code, FILE is attacker content. A commit SHA is REF but not TEXT,
so it is safe to print but dangerous to check out and build.

**6. How does data cross files?**
The engine re-analyses all workflows until inputs, outputs and callers stop changing (a fixed
point). Rounds are capped. If the cap is hit, the scan is marked incomplete instead of clean.

**7. How does the path search work?**
Each job is a node meaning "attacker code runs here". Findings are entries; artifacts, writable
caches and workflow dispatch are edges; secrets and write scopes are goals. Breadth-first search
gives the shortest route, and a later job is reported only if it adds something new.

**8. How do you scan hostile YAML safely?**
I read parser events only, so tags never create objects. The tree is built with a loop, not
recursion. Limits cover file size, depth and *expanded* size, which stops alias bombs without
expanding them. Nothing is executed, and tests include fuzzing.

**9. Can the report itself be attacked?**
Yes. A step name could contain terminal codes, a Markdown link, or a `::error::` log command. Each
format has its own cleaning step, and one test pushes the same hostile string through all four.

**10. What can an attacker do to hide from forkpath?**
Add an ignore comment, pad a script past the limits, or symlink the workflow folder. Suppressions
are counted and `--no-ignore` disables them; the other two make the scan incomplete, exit code 2.
Moving data through Python would still work. That is a documented gap.

**11. How did you avoid grading your own homework?**
I used CodeQL's labelled tests, split them by file hash before reading them, froze the code in a
commit, and ran the held-out half once. That blind score is kept in `results-first-run.json`.

**12. Did you beat zizmor?**
Not at finding injections: on held-out data it had 0.99 recall to my 0.82, and a better F1. I had
fewer false alarms, 4 against 11. forkpath's value is deciding which findings an outsider can reach.

**13. What was the most interesting bug?**
I treated `.number` from JSON as harmless. True for GitHub's API, false for a JSON file the
attacker wrote. The held-out data exposed it. The fix: trust depends on where data came from, not
on the name of the field.

**14. Why is a label check only a partial defence?**
A maintainer approves one version, then the attacker can push another before or after the job
starts. So a label lowers the rating by one step, and the path stays visible.

**15. What would you do next?**
Measure precision on real repositories with maintainers' consent, parse shell with a real grammar,
follow inline Python, and add an optional online mode that reads repository settings to replace
assumptions with facts.
