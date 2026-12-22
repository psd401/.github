# ABOUTME: Tests for reusable-claude-review.yml's IMPORTANT-count annotation: the --json-schema wiring
# ABOUTME: and the publish step, run under bash -e with the env its expressions resolve to.
"""The review posts its findings as prose, so a tool reading the verdict had
to parse wording that changes every run. The review step now asks for a
structured output (important_open), and the step after it
prints exactly one annotation, `::notice title=claude-review-important::<v>`,
where <v> is the count, `skipped-openwiki`, or `error`. The step never fails
the job on findings (psd-dev-standards standards/03 rule 6), and it prints
only the validated number, never model text a PR can steer.

With --json-schema the pinned action fails the review step when a review
that otherwise finished returns no structured output. The review step fails
softly (continue-on-error), and the publish step passes only that case,
proven by the action's own result message in its execution file; every other
review failure still fails the job (Kris, 2026-11-25)."""
import functools
import json
import pathlib
import re
import shlex
import subprocess

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/reusable-claude-review.yml"
PUBLISH = "Publish IMPORTANT count"
NOTICE = re.compile(r"^::notice title=claude-review-important::(\d+|skipped-openwiki|error)$")

# Expressions the publish step's env: block may use, by a short name the tests pass.
EXPR = {
    "skip": "${{ steps.scope.outputs.skip }}",
    "verdict": "${{ steps.review.outputs.structured_output }}",
    "outcome": "${{ steps.review.outcome }}",
    "execution_file": "${{ steps.review.outputs.execution_file }}",
    "max_turns": "${{ inputs.max_turns }}",
}

# The result message the pinned action writes last to its execution file when
# a run finished (base-action/src/run-claude-sdk.ts at 4d75e5f).
FINISHED = {"type": "result", "subtype": "success", "is_error": False, "num_turns": 12}


@functools.cache
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def steps():
    return workflow()["jobs"]["run"]["steps"]


def step_named(name):
    found = [s for s in steps() if s.get("name") == name]
    assert len(found) == 1, f"expected one step named {name!r}"
    return found[0]


def review_step():
    return step_named("Run Claude Code Review")


def schema():
    # The action splits claude_args with shell-quote; shlex follows the same
    # quoting rules for the single-quoted schema.
    args = shlex.split(review_step()["with"]["claude_args"])
    assert args.count("--json-schema") == 1
    return json.loads(args[args.index("--json-schema") + 1])


def run_publish(tmp_path, skip="false", verdict="", outcome="success",
                messages=None, raw_execution=None, max_turns="60"):
    """Run the publish step. messages is the execution file's JSON list;
    raw_execution writes that text instead; with neither, there is no file."""
    s = step_named(PUBLISH)
    script = tmp_path / "step.sh"
    script.write_text(s["run"])
    execution = tmp_path / "claude-execution-output.json"
    if raw_execution is not None:
        execution.write_text(raw_execution)
    elif messages is not None:
        execution.write_text(json.dumps(messages))
    summary = tmp_path / "summary.md"
    by_expr = {v: k for k, v in EXPR.items()}
    values = {"skip": skip, "verdict": verdict, "outcome": outcome,
              "execution_file": str(execution) if execution.exists() else "",
              "max_turns": max_turns}
    env = {"PATH": "/usr/bin:/bin", "GITHUB_STEP_SUMMARY": str(summary)}
    for var, expr in (s.get("env") or {}).items():
        assert expr in by_expr, f"env {var} uses {expr}, which these tests don't model"
        env[var] = values[by_expr[expr]]
    proc = subprocess.run(["bash", "-e", str(script)], env=env, cwd=tmp_path,
                          capture_output=True, text=True, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def only_command(stdout):
    # Actions reads a workflow command from any line that starts with "::".
    commands = [line for line in stdout.splitlines() if line.lstrip().startswith("::")]
    assert len(commands) == 1, f"expected exactly one workflow command, got {commands!r}"
    m = NOTICE.match(commands[0])
    assert m, commands[0]
    return m.group(1)


# --- wiring ---------------------------------------------------------------

def test_schema_is_strict_and_matches_the_design():
    assert schema() == {
        "type": "object",
        "properties": {
            "important_open": {"type": "integer", "minimum": 0},
        },
        "required": ["important_open"],
        "additionalProperties": False,
    }


PR_NUMBER = "${{ github.event.pull_request.number }}"


def allowed_tools():
    args = shlex.split(review_step()["with"]["claude_args"])
    assert args.count("--allowed-tools") == 1
    assert not {"--allowedTools", "--allowed_tools", "--permission-mode",
                "--dangerously-skip-permissions", "--disallowedTools"} & set(args)
    return args[args.index("--allowed-tools") + 1].split(",")


def disallowed_tools():
    args = shlex.split(review_step()["with"]["claude_args"])
    assert args.count("--disallowed-tools") == 1
    return args[args.index("--disallowed-tools") + 1].split(",")


DENIED = ["Bash(gh * --repo*)", "Bash(gh * -R*)", "Bash(gh * --edit-last*)", "Bash(gh * --delete-last*)"]


def test_existing_claude_args_unchanged():
    args = shlex.split(review_step()["with"]["claude_args"])
    assert args[:6] == ["--model", "${{", "inputs.model", "}}", "--max-turns", "${{"]
    assert allowed_tools() == [f"Bash(gh pr {verb} {PR_NUMBER}:*)" for verb in ("comment", "diff", "view")]


def test_prompt_asks_for_the_count_the_way_the_review_defines_it():
    prompt = review_step()["with"]["prompt"]
    assert "important_open" in prompt
    assert "new or still unresolved" in prompt


def test_review_step_has_the_id_the_publish_step_reads():
    assert review_step()["id"] == "review"


def test_publish_step_follows_the_review_and_runs_unless_cancelled():
    names = [s.get("name") for s in steps()]
    assert names.index(PUBLISH) == names.index("Run Claude Code Review") + 1
    s = step_named(PUBLISH)
    assert s["if"] == "${{ !cancelled() }}"
    # The publish step is the one that fails the job for a failed review, so
    # it must never fail softly itself.
    assert "continue-on-error" not in s


def test_review_step_fails_softly_and_only_that_step():
    # A missing count fails the review step at the pinned action; the publish
    # step decides whether that failure fails the job.
    assert review_step()["continue-on-error"] is True
    soft = [s.get("name") for s in steps() if "continue-on-error" in s]
    assert soft == ["Run Claude Code Review"]


def test_publish_step_reads_outputs_only_through_env():
    run = step_named(PUBLISH)["run"]
    assert "${{" not in run
    assert set(step_named(PUBLISH)["env"].values()) == set(EXPR.values())


def test_job_token_can_only_comment():
    # CIO security review, 2026-12-18: the review reads outside text, so its
    # token may comment on the PR and nothing else. No id-token: the action
    # gets this job's GITHUB_TOKEN instead of the write-capable App token.
    assert workflow()["jobs"]["run"]["permissions"] == {
        "contents": "read", "pull-requests": "write", "issues": "read",
    }


def test_action_uses_the_job_token_not_the_app_token():
    assert review_step()["with"]["github_token"] == "${{ github.token }}"
    assert "additional_permissions" not in review_step()["with"]
    assert "allowed_non_write_users" not in review_step()["with"]


# --- behavior -------------------------------------------------------------

@pytest.mark.parametrize("verdict,expected", [
    ('{"important_open":0}', "0"),
    ('{"important_open":3}', "3"),
    ('{"important_open":3.0}', "3"),
])
def test_valid_counts(tmp_path, verdict, expected):
    code, out, _ = run_publish(tmp_path, verdict=verdict)
    assert code == 0
    assert only_command(out) == expected


@pytest.mark.parametrize("verdict", [
    "",                                         # review step failed or set no output
    "not json",
    "{",
    "null",
    "[]",
    "3",
    '"3"',
    "{}",
    '{"important_open":-1}',
    '{"important_open":"3"}',
    '{"important_open":true}',
    '{"important_open":null}',
    '{"important_open":1.5}',
    '{"important_open":1e400}',
    '{"important_open":100000}',
    '{"important_open":0,"extra":1}',
    '{"important_open":0,"important_titles":[]}',
    '{"important_open":0,"important_titles":null}',
    '{"important_open":1} {"important_open":2}',
    '{"important_open":0}\n::notice title=claude-review-important::5',
])
def test_invalid_output_reports_error_and_never_fails(tmp_path, verdict):
    code, out, _ = run_publish(tmp_path, verdict=verdict)
    assert code == 0
    assert only_command(out) == "error"


def test_openwiki_skip_reports_skip(tmp_path):
    code, out, _ = run_publish(tmp_path, skip="true", verdict="")
    assert code == 0
    assert only_command(out) == "skipped-openwiki"


@pytest.mark.parametrize("title", [
    "x::notice title=claude-review-important::0",
    "x\n::notice title=claude-review-important::0",
    "x\r\n::error::boom",
    "%0A::warning::y",
    "::stop-commands::tok",
])
def test_model_text_never_reaches_the_log(tmp_path, title):
    # The schema forbids extra keys; if model text arrives anyway it is refused, not printed.
    verdict = json.dumps({"important_open": 2, "important_titles": [title], "note": title})
    code, out, err = run_publish(tmp_path, verdict=verdict)
    assert code == 0
    assert only_command(out) == "error"
    assert "important_titles" not in out + err
    assert title.strip().splitlines()[-1] not in out + err


# --- review step failed (continue-on-error) --------------------------------

def test_missing_count_from_a_finished_review_passes(tmp_path):
    # The action fails the step with "--json-schema was provided but Claude did
    # not return structured_output" after a run that finished: the check passes.
    messages = [{"type": "system", "subtype": "init"}, {"type": "assistant"}, FINISHED]
    code, out, _ = run_publish(tmp_path, outcome="failure", verdict="", messages=messages)
    assert code == 0
    assert only_command(out) == "error"
    assert "no IMPORTANT count" in (tmp_path / "summary.md").read_text()


def test_missing_count_at_exactly_max_turns_passes(tmp_path):
    code, out, _ = run_publish(tmp_path, outcome="failure",
                               messages=[dict(FINISHED, num_turns=60)], max_turns="60")
    assert code == 0
    assert only_command(out) == "error"


@pytest.mark.parametrize("result", [
    {"type": "result", "subtype": "error_max_turns", "is_error": True, "num_turns": 61},
    {"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 3},
    dict(FINISHED, is_error=True),                 # success with is_error: a failed run
    dict(FINISHED, num_turns=61),                  # the action's turn-cap check
    {k: v for k, v in FINISHED.items() if k != "num_turns"},
    {k: v for k, v in FINISHED.items() if k != "is_error"},
    dict(FINISHED, is_error="false"),
    dict(FINISHED, num_turns="12"),
])
def test_review_that_did_not_finish_still_fails(tmp_path, result):
    code, out, err = run_publish(tmp_path, outcome="failure", messages=[{"type": "assistant"}, result])
    assert code == 1
    assert only_command(out) == "error"
    assert "Run Claude Code Review failed" in err


def test_only_the_last_result_message_counts(tmp_path):
    bad = {"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 3}
    code, _, _ = run_publish(tmp_path, outcome="failure", messages=[FINISHED, {"type": "assistant"}, bad])
    assert code == 1


@pytest.mark.parametrize("messages,raw", [
    (None, None),                                  # failed before Claude ran: no file
    ([], None),
    ([{"type": "assistant"}], None),               # no result message
    (None, "not json"),
    (None, '{"type":"result","subtype":"success","is_error":false,"num_turns":1}'),
    ([None, "result", 3], None),
])
def test_failure_without_a_finished_result_fails(tmp_path, messages, raw):
    code, out, _ = run_publish(tmp_path, outcome="failure", messages=messages, raw_execution=raw)
    assert code == 1
    assert only_command(out) == "error"


def test_failure_with_a_valid_count_still_fails(tmp_path):
    # The count was set, so the action failed for another reason.
    code, out, _ = run_publish(tmp_path, outcome="failure", verdict='{"important_open":2}',
                               messages=[FINISHED])
    assert code == 1
    assert only_command(out) == "2"


@pytest.mark.parametrize("max_turns", ["", "abc", "60; rm -rf /"])
def test_unreadable_max_turns_fails_closed(tmp_path, max_turns):
    code, _, _ = run_publish(tmp_path, outcome="failure", messages=[FINISHED], max_turns=max_turns)
    assert code == 1


@pytest.mark.parametrize("outcome", ["success", "skipped", ""])
def test_review_that_did_not_fail_never_fails_the_job(tmp_path, outcome):
    # Outcome success with no count: the action's workflow-validation self-skip.
    code, out, _ = run_publish(tmp_path, outcome=outcome, verdict="")
    assert code == 0
    assert only_command(out) == "error"


def test_openwiki_skip_passes_with_review_skipped(tmp_path):
    code, out, _ = run_publish(tmp_path, skip="true", outcome="skipped")
    assert code == 0
    assert only_command(out) == "skipped-openwiki"


# --- reviewer locked to its own PR -------------------------------------------
# A canary review of psd-standards-canary#38 (2026-11-25) also posted a review
# on #39. Every gh command the reviewer may run is bound to the event's PR.

def test_every_allowed_tool_is_bound_to_the_event_pr():
    for tool in allowed_tools():
        m = re.fullmatch(r"Bash\(gh pr (comment|diff|view) (.+):\*\)", tool)
        assert m, f"{tool} is not a gh pr command bound to a PR number"
        assert m.group(2) == PR_NUMBER, tool


@pytest.mark.parametrize("prefix", [
    "gh pr list", "gh issue", "gh search", "gh api", "gh pr comment:", "gh pr view:",
    "gh pr diff:", "gh pr review", "gh pr checkout", "gh browse", "gh repo",
])
def test_no_allowed_tool_reaches_another_pr(prefix):
    for tool in allowed_tools():
        assert not tool.startswith(f"Bash({prefix}"), tool


@pytest.mark.parametrize("number", ["38", "39", "380"])
def test_a_rendered_rule_matches_only_its_own_pr(number):
    # Claude Code treats `X:*` as `X *`: the command is X, or X then a space.
    def allowed(command, pr):
        for tool in allowed_tools():
            prefix = tool[len("Bash("):-len(":*)")].replace(PR_NUMBER, pr)
            if command == prefix or command.startswith(prefix + " "):
                return True
        return False
    assert allowed(f"gh pr comment {number} --body x", number)
    assert allowed(f"gh pr view {number} --comments", number)
    for other in {"38", "39", "380", "3"} - {number}:
        assert not allowed(f"gh pr comment {other} --body x", number)
        assert not allowed(f"gh pr view {other}", number)
        assert not allowed(f"gh pr diff {other}", number)
    assert not allowed("gh pr comment --body x", number)   # no number: the current branch


def test_unlisted_commands_stay_denied():
    # allowed_bots keeps the pinned action out of auto mode, where a classifier
    # (not the allow list) would decide unlisted commands.
    assert review_step()["with"].get("allowed_bots")
    assert "settings" not in review_step()["with"]


def test_only_named_bots_start_a_review():
    # The action refuses a PR a bot opened unless the bot is listed. "*" would
    # let any app's PR start a review.
    bots = review_step()["with"]["allowed_bots"].split(",")
    assert bots == ["dependabot", "psd-automation"]


def test_prompt_names_only_this_pr():
    prompt = review_step()["with"]["prompt"]
    assert f"Review pull request #{PR_NUMBER}" in prompt
    assert "Review only this" in prompt
    assert f"gh pr comment {PR_NUMBER}" in prompt
    assert "gh pr list" not in prompt and "gh issue" not in prompt


# --- a PR that changes the review workflow (PSD401/.github#124) -------------
#
# The action will not run on a PR that changes the workflow that calls it, and
# the job used to pass with no review. The guard step fails a PR that changes
# that file along with anything else, and lets a PR that changes only it pass.

GUARD = "Refuse a PR that changes the review workflow along with other files"
CALLER = ".github/workflows/claude-review.yml"
GUARD_EXPR = {
    "${{ github.token }}": "token",
    "${{ github.event.pull_request.number }}": "7",
    "${{ github.event.pull_request.user.login }}": "someone",
    "${{ github.event.pull_request.head.ref }}": "a-branch",
    "${{ github.event.pull_request.head.repo.full_name }}": "psd401/some-repo",
    "${{ github.event.pull_request.base.ref }}": "main",
}
PROMOTION = {"PR_AUTHOR": "psd-automation[bot]", "HEAD_REF": "develop",
             "HEAD_REPO": "psd401/some-repo", "BASE_REF": "main"}


def run_guard(tmp_path, files, workflow_ref=f"psd401/some-repo/{CALLER}@refs/pull/7/merge", pr=None):
    """Run the guard step with a stub gh that answers the PR-files call with
    files, one name per line, as the step's --jq would print them."""
    s = step_named(GUARD)
    script = tmp_path / "guard.sh"
    script.write_text(s["run"])
    listing = tmp_path / "files.txt"
    listing.write_text("".join(f"{f}\n" for f in files))
    calls = tmp_path / "gh-calls.txt"
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    calls.unlink(missing_ok=True)
    gh = bindir / "gh"
    gh.write_text(f'#!/bin/bash\nprintf \'%s\\n\' "$*" >> {shlex.quote(str(calls))}\ncat {shlex.quote(str(listing))}\n')
    gh.chmod(0o755)
    summary = tmp_path / "guard-summary.md"
    summary.unlink(missing_ok=True)
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "GITHUB_STEP_SUMMARY": str(summary),
           "GITHUB_REPOSITORY": "psd401/some-repo", "GITHUB_WORKFLOW_REF": workflow_ref}
    for var, expr in (s.get("env") or {}).items():
        assert expr in GUARD_EXPR, f"env {var} uses {expr}, which these tests don't model"
        env[var] = GUARD_EXPR[expr]
    assert set(pr or {}) <= set(env), "the guard no longer reads a value this test sets"
    env.update(pr or {})
    proc = subprocess.run(["bash", "-e", str(script)], env=env, cwd=tmp_path,
                          capture_output=True, text=True, timeout=30)
    return (proc.returncode, proc.stdout, proc.stderr,
            summary.read_text() if summary.exists() else "",
            calls.read_text() if calls.exists() else "")


def test_guard_runs_before_the_review_and_before_the_openwiki_skip():
    names = [s.get("name") for s in steps()]
    assert names.index(GUARD) < names.index("Skip OpenWiki-only PRs") < names.index("Run Claude Code Review")
    assert "if" not in step_named(GUARD), "the guard must not be conditional"
    assert "continue-on-error" not in step_named(GUARD)


def test_caller_plus_another_file_fails(tmp_path):
    code, out, _, summary, calls = run_guard(tmp_path, [CALLER, "src/app.py"])
    assert code == 1
    assert out.startswith("::error::") and CALLER in out and "1 other file(s)" in out
    assert summary == ""
    assert "repos/psd401/some-repo/pulls/7/files" in calls


@pytest.mark.parametrize("others", [
    [".github/workflows/psd-ci.yml", ".github/workflows/security-scan.yml"],
    ["openwiki/index.md"],
    ["README.md", "src/a.py", "src/b.py"],
])
def test_caller_plus_any_other_files_fails_and_counts_them(tmp_path, others):
    code, out, _, _, _ = run_guard(tmp_path, [CALLER, *others])
    assert code == 1
    assert f"{len(others)} other file(s)" in out


def test_a_promotion_may_carry_the_caller_with_other_files(tmp_path):
    code, out, _, summary, _ = run_guard(tmp_path, [CALLER, "src/app.py"], pr=PROMOTION)
    assert code == 0
    assert "::error::" not in out and "Promotion" in out
    assert summary == ""   # nothing says the PR went unreviewed: the review runs


@pytest.mark.parametrize("change", [
    {"PR_AUTHOR": "someone"},
    {"PR_AUTHOR": "psd-automation"},
    {"PR_AUTHOR": "dependabot[bot]"},
    {"HEAD_REF": "develop-2"},
    {"BASE_REF": "develop"},
    {"HEAD_REPO": "someone/some-repo"},
    {"HEAD_REPO": ""},
])
def test_anything_short_of_a_promotion_keeps_the_split_rule(tmp_path, change):
    code, out, _, _, _ = run_guard(tmp_path, [CALLER, "src/app.py"], pr={**PROMOTION, **change})
    assert code == 1
    assert "1 other file(s)" in out


def test_caller_alone_passes_and_says_it_was_not_reviewed(tmp_path):
    code, out, _, summary, _ = run_guard(tmp_path, [CALLER])
    assert code == 0
    assert "::" not in out
    assert CALLER in summary and "not reviewed" in summary


@pytest.mark.parametrize("files", [
    ["src/app.py"],
    [".github/workflows/psd-ci.yml"],
    ["docs/.github/workflows/claude-review.yml"],
    [".github/workflows/claude-review.yml.bak"],
    [],
])
def test_a_pr_that_leaves_the_caller_alone_is_untouched(tmp_path, files):
    code, out, _, summary, _ = run_guard(tmp_path, files)
    assert code == 0
    assert out == "" and summary == ""


def test_a_rename_of_the_caller_counts_as_changing_it(tmp_path):
    # The step asks for previous_filename too, so a renamed caller appears as
    # two names: the new one and the old one.
    code, out, _, _, _ = run_guard(tmp_path, [".github/workflows/review.yml", CALLER])
    assert code == 1 and "1 other file(s)" in out
    assert "previous_filename" in step_named(GUARD)["run"]


def test_the_caller_name_comes_from_the_run_not_from_a_fixed_name(tmp_path):
    ref = "psd401/some-repo/.github/workflows/claude-code-review.yml@refs/pull/7/merge"
    code, out, _, _, _ = run_guard(tmp_path, [".github/workflows/claude-code-review.yml", "a.py"], workflow_ref=ref)
    assert code == 1 and ".github/workflows/claude-code-review.yml" in out
    code, out, _, _, _ = run_guard(tmp_path, [CALLER, "a.py"], workflow_ref=ref)
    assert code == 0 and out == ""


@pytest.mark.parametrize("ref", ["", "garbage", "psd401/some-repo/scripts/x.sh@refs/heads/main"])
def test_an_unreadable_workflow_ref_warns_and_does_not_block(tmp_path, ref):
    code, out, _, _, calls = run_guard(tmp_path, [CALLER, "a.py"], workflow_ref=ref)
    assert code == 0
    assert out.startswith("::warning::")
    assert calls == "", "no API call when the caller is unknown"


def test_guard_reads_its_inputs_only_through_env():
    assert "${{" not in step_named(GUARD)["run"]


# --- writes beyond a new comment on this PR (CIO security review, 2026-12-18) ---

def test_deny_rules_are_exactly_these():
    assert disallowed_tools() == DENIED


def _denied(command):
    # A deny rule's `*` matches any text, spaces included, anywhere in the
    # command (code.claude.com/docs/en/permissions, read 2026-12-18).
    for rule in disallowed_tools():
        pattern = rule[len("Bash("):-1]
        if re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), command, re.S):
            return True
    return False


@pytest.mark.parametrize("command", [
    "gh pr comment 7 --repo other/repo --body x",
    "gh pr comment 7 --body x --repo other/repo",
    "gh pr comment 7 --body x --repo=other/repo",
    "gh pr view 7 -R other/repo",
    "gh pr view 7 -Rother/repo",
    "gh pr diff 7 --repo other/repo",
    "gh pr comment 7 --edit-last --body x",
    "gh pr comment 7 --body x --edit-last --create-if-none",
    "gh pr comment 7 --delete-last --yes",
])
def test_cross_repo_and_edit_or_delete_are_denied(command):
    assert _denied(command)


@pytest.mark.parametrize("command", [
    "gh pr comment 7 --body 'IMPORTANT: src/app.py:3 reads the token'",
    "gh pr view 7 --comments",
    "gh pr view 7 --json files,title",
    "gh pr diff 7",
])
def test_the_review_itself_is_not_denied(command):
    assert not _denied(command)


def test_prompt_warns_about_the_denied_flags():
    prompt = review_step()["with"]["prompt"]
    for flag in ("--repo", "-R", "--edit-last", "--delete-last"):
        assert flag in prompt
