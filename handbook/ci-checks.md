# Fix a failing PR check

Click **Details** next to the failing check. The log tells you which step failed.
Then find that check in the following sections.

## required-checks-guard

The org rulesets run this check from PSD401/.github on every pull request. It fails when one of your workflows could report `psd-ci`, `security-scan` or `claude-review` some other way than the org reusable. The log names the file and job. Usual fixes: give the job the caller template's name, `uses:` and `if:` back; pin the reusable to a release SHA; drop `allow-no-tests`, `run_gitleaks: false` or a literal `upstream-results`; remove `checks: write`, `statuses: write` or `write-all`.

## psd-ci: build, lint, and tests

This check is the main gate. It detects your project type from the lockfile and runs
install, lint, typecheck, tests, and build with the standard toolchain.

Common failures and their fixes:

| The log says | It means | Fix |
|---|---|---|
| Test failures | A test broke | Run the suite locally (`bun test` or `uv run pytest`), fix the test or the code, and push |
| No tests found, and the job fails | The repo has no tests | Add at least one real test. Failing on "no tests" is deliberate — if you think your repo genuinely can't have tests, see the [FAQ](faq.md) |
| Frozen lockfile error | `package.json` or `pyproject.toml` changed but the lockfile didn't | Run `bun install` or `uv lock` locally and commit the updated lockfile |
| Lint or typecheck errors | Style or type problems | Run the same command locally (it's printed in the log), fix the errors, and push |
| Runtime standard warning | The repo uses npm, pnpm, yarn, or pip instead of bun or uv | Not blocking yet, but convert before the warning becomes a failure: [bun](bun.md) or [uv](uv.md) |
| An upstream gate job did not succeed | The repo runs some of its gates as its own jobs, and one of them failed, was cancelled, or was skipped | Open that job's log in the same run and fix it there. A skipped job fails `psd-ci` too, so check the job's `if:` |
| `gate: off` needs upstream-results | The workflow turned the standard gate off but passes no results from its own jobs | Add `needs:` on the repo's gate jobs and `upstream-results: ${{ join(needs.*.result, ' ') }}` to the `psd-ci` job, or remove `gate: "off"` |

Reproduce locally first. The log prints every command it ran, and running the same
command on your machine is almost always faster than pushing guesses.

## claude-review: the AI reviewer

An AI reviewer comments on every PR shortly after you open it. It flags issues by
severity. Fix **Critical** and **Important** findings, or explicitly rebut them in a
comment. Minor notes are your call.

- The review is advisory triage. It can't approve or block your PR by itself.
- The reviewer is sometimes wrong. If you disagree, say why in a reply — a human
  reviewer sees both sides. Don't silently ignore a Critical finding.
- It doesn't review Dependabot PRs, because there's no point reviewing a version
  bump.
- It can't review a PR that changes the workflow file that calls it (usually
  `.github/workflows/claude-review.yml`). A PR that changes only that file passes
  without a review. A PR that changes it along with other files fails the check:
  move the workflow change into its own PR. The one exception is the nightly promotion
  from `develop` to `main` that the psd-automation app opens; it is reviewed.

## license-check

The repo must carry the MIT `LICENSE` file. If this check fails, someone removed or
renamed `LICENSE` — restore it. If you believe the repo needs a different license,
that's a Technology Services decision. Ask, don't swap it.

The same check is also a step in `security-scan` ("LICENSE present and allowed"). The
separate `license-check` job is being retired, because every job costs at least one
Actions minute. Fix a failure in either the same way.

## security-scan

This check scans workflows and code for security problems: leaked secrets, risky
GitHub Actions patterns, and vulnerable dependency changes. It also checks the
`LICENSE` file (see license-check).

- **Secret detected**: remove the secret from the code, then rotate the credential —
  it's in git history now. Tell Technology Services. This is a no-blame process, and
  fast rotation is what matters.
- **Dependency review failure**: the PR adds a dependency with a known
  vulnerability. Use a patched version.
- **Workflow (zizmor) finding**: the log links to an explanation of the exact
  pattern and its fix.

## auto-merge: Dependabot PRs

This check runs only on Dependabot PRs, in repos that call
`reusable-dependabot-auto-merge.yml`. It turns on auto-merge when every update is a
patch to a direct development dependency. A repo whose caller sets
`psd_reusable_pins: true` also gets it for a patch or minor bump of the shared
workflows in PSD401/.github. Otherwise it leaves the PR for you, and the
job summary says why.

- **It fails**: a GitHub API call failed, or the repo doesn't allow auto-merge or the
  `merge_method` the caller passes. Re-run the job, or merge the PR yourself once CI
  is green.
- **It warns that the branch requires no status check**: auto-merge would not wait
  for CI, so it stopped. Tell Technology Services, who manage the rulesets.
- **It warns that it turned off auto-merge**: the PR changed after an earlier run
  approved it. Review and merge it yourself.
- **Its summary says auto-merge was left on**: a person or another app turned it on,
  so this check leaves it alone. Whoever turned it on owns the merge.

## A check runs on the CodeBuild runner

Some private repos run `psd-ci`, `security-scan`, the secret-free IaC checks
(`redaction-check`, `fmt / validate / tflint`, `build-artifacts`, `conftest`, `cost-diff`)
and their own lint and test jobs on the org's AWS CodeBuild runner instead of GitHub's,
so they don't use up the org's Actions minutes. The job log's "Set up job" step names a `codebuild-psd-ci-runner-` label.

- **It fails on a missing tool**: CodeBuild's Ubuntu image has fewer tools than GitHub's
  `ubuntu-latest`. Install the tool in a step, or ask Technology Services to move that
  job back.
- **It stays queued**: the runner may be down. Technology Services can set org variable
  `PSD_LINUX_RUNNER` to `github`, then cancel and re-run the job.
- **It needs a secret, OIDC or Docker**: that job can't run there (standard 04 rule 21).
  Leave its `runner` input unset.
  The IaC checks reusable is the exception: it sends only its secret-free jobs there and
  keeps `plan`, `checkov` and `apply` on GitHub's runner, so its caller passes `runner`
  and its secrets together.

## A human approval is missing

Production-tier repos require one human approval, and you can't approve your own
PR. Request a review from the repo's code owners — GitHub suggests them
automatically.

## Still stuck?

Open an issue on the repo and tag the owner, or contact Technology Services. Never
merge around a failing check — if the check is wrong, we fix the check.
