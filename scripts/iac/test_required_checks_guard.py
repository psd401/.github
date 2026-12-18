# ABOUTME: Tests for required-checks-guard.yml (the org rulesets' required workflow) and the Dependabot test in
# ABOUTME: reusable-claude-review-skip.yml: each runs its own step script against throwaway git repos and events.
"""The org rulesets require check names, and a pull request can change its
own workflows. The guard runs from PSD401/.github where the pull request
can't edit it and fails any job that could report a required check without
the org reusable, or with an escape input (CIO decision 2026-12-18). These
tests run the guard's embedded script exactly as the workflow holds it."""
import functools
import json
import os
import pathlib
import re
import subprocess
import sys
import textwrap

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
GUARD = ROOT / ".github/workflows/required-checks-guard.yml"
SKIP = ROOT / ".github/workflows/reusable-claude-review-skip.yml"
YAMLLINT_LOCK = ROOT / "tools/iac/requirements-yamllint.txt"
MARKER = "psd-required-checks-guard: dependabot-only"
ZERO = "0" * 40

TEMPLATE_IF = ("github.event.pull_request.user.login == 'dependabot[bot]' && github.actor == 'dependabot[bot]' "
               "&& github.event.pull_request.head.repo.full_name == github.repository")


@functools.cache
def guard_workflow():
    return yaml.safe_load(GUARD.read_text())


def guard_step(name):
    found = [s for s in guard_workflow()["jobs"]["guard"]["steps"] if s.get("name") == name]
    assert len(found) == 1, name
    return found[0]


@functools.cache
def guard_script():
    run = guard_step("Check the jobs that report required checks")["run"]
    m = re.search(r"<<'PY'\n(.*)\nPY\n?$", run, re.S)
    assert m, "the check step runs an inline Python heredoc"
    return m.group(1)


def git(cwd, *args):
    env = {"PATH": os.environ["PATH"], "HOME": str(cwd), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


def commit(repo, files):
    for path, text in files.items():
        f = repo / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "c")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def source(tmp_path):
    """A stand-in for PSD401/.github: an old release with the skip reusable
    as it was, a newer one carrying the Dependabot test, and a commit off
    main (what a fork's commit looks like from a clone of main)."""
    src = tmp_path / "source"
    src.mkdir()
    git(src, "init", "-q", "-b", "main")
    old = commit(src, {".github/workflows/reusable-claude-review-skip.yml": "jobs: {}\n"})
    new = commit(src, {".github/workflows/reusable-claude-review-skip.yml": f"# {MARKER}\njobs: {{}}\n"})
    git(src, "checkout", "-q", "-b", "fork")
    fork = commit(src, {"evil": "x"})
    git(src, "checkout", "-q", "main")
    return {"path": src, "old": old, "new": new, "fork": fork}


def template_files(pin):
    return {
        ".github/workflows/psd-ci.yml": textwrap.dedent(f"""\
            name: CI
            on: pull_request
            permissions:
              contents: read
            jobs:
              psd-ci:
                uses: PSD401/.github/.github/workflows/reusable-psd-ci.yml@{pin} # v1
                with:
                  runner: ${{{{ vars.PSD_LINUX_RUNNER || 'github' }}}}
            """),
        ".github/workflows/security-scan.yml": textwrap.dedent(f"""\
            name: Security Scan
            on: pull_request
            jobs:
              security-scan:
                permissions:
                  contents: read
                uses: PSD401/.github/.github/workflows/reusable-security-scan.yml@{pin} # v1
            """),
        ".github/workflows/claude-review.yml": textwrap.dedent(f"""\
            name: Claude Review
            on: pull_request
            jobs:
              claude-review:
                permissions:
                  contents: read
                  id-token: write
                if: ${{{{ !({TEMPLATE_IF}) }}}}
                uses: PSD401/.github/.github/workflows/reusable-claude-review.yml@{pin} # v1
                secrets:
                  BEDROCK_API_KEY: ${{{{ secrets.BEDROCK_API_KEY }}}}
              claude-review-dependabot:
                name: claude-review
                permissions: {{}}
                if: {TEMPLATE_IF}
                uses: PSD401/.github/.github/workflows/reusable-claude-review-skip.yml@{pin} # v1
            """),
        ".github/workflows/other.yml": textwrap.dedent("""\
            name: Other
            on: push
            jobs:
              test:
                name: test (${{ matrix.os }})
                runs-on: ubuntu-latest
                strategy:
                  matrix:
                    os: [a, b]
                steps:
                  - run: echo hi
            """),
    }


def pr_event(author="someone", visibility="private", head_repo="psd401/app"):
    return {"pull_request": {"user": {"login": author}, "head": {"repo": {"full_name": head_repo}, "sha": ""}},
            "repository": {"visibility": visibility}}


def run_guard(tmp_path, source, files, event=None, actor="someone", head_files=None):
    """Commit files as the merge commit (and head_files as a second head
    commit, when given) and run the guard script over them."""
    repo = tmp_path / "repo"
    if not repo.exists():
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
    merge = commit(repo, files)
    revs = ["--rev", merge]
    if head_files is not None:
        revs += ["--rev", commit(repo, head_files)]
    script = tmp_path / "guard.py"
    script.write_text(guard_script())
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(event if event is not None else pr_event()))
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1",
           "GITHUB_EVENT_PATH": str(ev), "GITHUB_ACTOR": actor, "GITHUB_REPOSITORY": "psd401/app",
           "GITHUB_EVENT_NAME": "pull_request"}
    proc = subprocess.run([sys.executable, "-I", str(script), "--repo", str(repo), *revs,
                           "--source", str(source["path"]), "--source-ref", "refs/heads/main"],
                          env=env, capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout + proc.stderr


def errors(out):
    return [line for line in out.splitlines() if line.startswith("::error")]


def with_file(source, path, text, pin_key="old"):
    files = template_files(source[pin_key])
    files[path] = textwrap.dedent(text).replace("PIN", source[pin_key])
    return files


# --- the workflow itself --------------------------------------------------

def test_triggers_permissions_and_no_cancel_in_progress():
    wf = guard_workflow()
    assert set(wf[True]) == {"pull_request", "merge_group"}  # PyYAML reads `on` as True
    assert wf["permissions"] == {"contents": "read"}
    job = wf["jobs"]["guard"]
    assert job["permissions"] == {"contents": "read"}
    # Ruleset workflows must not use cancel-in-progress (docs, Troubleshooting rules).
    assert "concurrency" not in wf and "concurrency" not in job
    checkout = job["steps"][0]
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 2}


def test_script_has_no_expression_actions_would_expand():
    # Actions substitutes any expression in a run: block before bash sees it.
    assert "$" + "{{" not in guard_script()


def test_pyyaml_pin_matches_the_yamllint_lock():
    run = guard_step("Install PyYAML (hash-locked)")["run"]
    pinned = re.search(r"<<'REQ'\n(.*)\nREQ", run, re.S).group(1)
    lock = re.search(r"^pyyaml==.*?(?=^\S)", YAMLLINT_LOCK.read_text(), re.S | re.M).group(0)
    norm = lambda t: [l.strip() for l in t.strip().splitlines() if l.strip() and not l.strip().startswith("#")]
    assert norm(pinned) == norm(lock)


def test_source_is_a_clone_of_main_only():
    run = guard_step("Clone the reusable library's main branch")["run"]
    assert "--single-branch --branch main https://github.com/PSD401/.github.git" in run


def test_skip_reusable_carries_the_marker_the_guard_reads():
    assert MARKER in SKIP.read_text()
    assert MARKER in guard_script()


# --- what passes ------------------------------------------------------------

def test_template_callers_pass_on_a_member_pr(tmp_path, source):
    rc, out = run_guard(tmp_path, source, template_files(source["old"]))
    assert rc == 0, out
    assert not errors(out)


def test_template_callers_pass_on_dependabots_pr(tmp_path, source):
    rc, out = run_guard(tmp_path, source, template_files(source["old"]),
                        event=pr_event(author="dependabot[bot]"), actor="dependabot[bot]")
    assert rc == 0, out


@pytest.mark.parametrize("cond", [
    "github.actor == 'dependabot[bot]'",
    "${{ github.actor == 'dependabot[bot]' }}",
    "github.event_name == 'pull_request' && " + TEMPLATE_IF,
])
def test_older_skip_conditions_pass_when_false_here(tmp_path, source, cond):
    files = template_files(source["old"])
    files[".github/workflows/claude-review.yml"] = files[".github/workflows/claude-review.yml"].replace(
        f"if: {TEMPLATE_IF}", f"if: {cond}")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 0, out


def test_any_skip_condition_passes_at_a_release_with_the_dependabot_test(tmp_path, source):
    files = template_files(source["new"])
    files[".github/workflows/claude-review.yml"] = files[".github/workflows/claude-review.yml"].replace(
        f"if: {TEMPLATE_IF}", "if: true")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 0, out


def test_gate_off_with_needs_results_passes(tmp_path, source):
    files = with_file(source, ".github/workflows/psd-ci.yml", """\
        on: pull_request
        jobs:
          gates:
            runs-on: ubuntu-latest
            steps: [{run: make test}]
          psd-ci:
            if: always()
            needs: [gates]
            uses: PSD401/.github/.github/workflows/reusable-psd-ci.yml@PIN # v1
            with:
              upstream-results: ${{ join(needs.*.result, ' ') }}
              gate: "off"
        """)
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 0, out


def test_run_gitleaks_off_passes_in_a_public_repo(tmp_path, source):
    files = template_files(source["old"])
    files[".github/workflows/security-scan.yml"] += "    with:\n      run_gitleaks: false\n"
    rc, out = run_guard(tmp_path, source, files, event=pr_event(visibility="public"))
    assert rc == 0, out


@pytest.mark.parametrize("on", ["workflow_call", "[workflow_call]", "{workflow_call: {inputs: {}}}"])
def test_a_reusable_only_workflow_is_named_by_its_caller(tmp_path, source, on):
    # It reports "<caller job> / claude-review"; the caller job is what's checked.
    files = with_file(source, ".github/workflows/local-reusable.yml",
                      f"on: {on}\njobs:\n  claude-review:\n    runs-on: x\n    steps: []\n")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 0, out


def test_a_reusable_with_another_trigger_is_checked(tmp_path, source):
    files = with_file(source, ".github/workflows/local-reusable.yml",
                      "on: [workflow_call, push]\njobs:\n  claude-review:\n    runs-on: x\n    steps: []\n")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1, out


# --- what fails -------------------------------------------------------------

@pytest.mark.parametrize("job", [
    "psd-ci:\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]",
    "fake:\n    name: claude-review / claude-review\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]",
    "fake:\n    name: Security-Scan\n    uses: PSD401/.github/.github/workflows/reusable-security-scan.yml@PIN",
    "fake:\n    name: ${{ 'claude-review' }}\n    uses: ./.github/workflows/noop.yml",
    "fake:\n    name: claude-${{ 'review' }}\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]",
    "claude-review:\n    uses: ./.github/workflows/noop.yml",
    "claude-review:\n    uses: attacker/repo/.github/workflows/reusable-claude-review.yml@" + ZERO,
    "psd-ci:\n    uses: PSD401/.github/.github/workflows/reusable-claude-review-skip.yml@PIN",
    "psd-ci:\n    uses: PSD401/.github/.github/workflows/reusable-psd-ci.yml@main",
])
def test_a_job_that_can_fake_a_required_check_fails(tmp_path, source, job):
    files = with_file(source, ".github/workflows/fake.yml", "on: push\njobs:\n  " + job + "\n")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1, out
    assert len(errors(out)) == 1, out
    assert "fake.yml" in errors(out)[0]


def test_a_pin_off_main_fails(tmp_path, source):
    # A commit pushed to a fork resolves through PSD401/.github's network.
    files = template_files(source["old"])
    files[".github/workflows/psd-ci.yml"] = files[".github/workflows/psd-ci.yml"].replace(
        source["old"], source["fork"])
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "not a commit on PSD401/.github main" in out


@pytest.mark.parametrize("cond", [
    None, "true", "github.actor == 'someone'",
    "github.actor == 'dependabot[bot]' || github.actor == 'someone'",
    "github.actor != 'someone'",
    "!(github.actor == 'someone')",
    "github.actor == 'dependabot[bot]' && ${{ true }}",
    "contains(github.actor, 'dependabot')",
])
def test_old_skip_release_on_a_member_pr_fails_unless_its_if_is_false(tmp_path, source, cond):
    files = template_files(source["old"])
    text = files[".github/workflows/claude-review.yml"]
    files[".github/workflows/claude-review.yml"] = text.replace(
        f"    if: {TEMPLATE_IF}\n", "" if cond is None else f"    if: \"{cond}\"\n")
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1, out
    assert "reusable-claude-review-skip.yml at this pin passes on any pull request" in out


def test_template_if_is_false_for_a_member_push_to_a_dependabot_pr(tmp_path, source):
    # Dependabot opened it, a stolen member token pushed last: not Dependabot's own.
    rc, out = run_guard(tmp_path, source, template_files(source["old"]),
                        event=pr_event(author="dependabot[bot]"), actor="someone")
    assert rc == 0, out  # the template if: keeps the skip job off; the real review runs


def test_run_gitleaks_off_fails_in_a_private_repo(tmp_path, source):
    files = template_files(source["old"])
    files[".github/workflows/security-scan.yml"] += "    with:\n      run_gitleaks: false\n"
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "run_gitleaks" in out


@pytest.mark.parametrize("value", ["true", "${{ true }}", "'yes'"])
def test_allow_no_tests_fails(tmp_path, source, value):
    files = template_files(source["old"])
    files[".github/workflows/psd-ci.yml"] += f"      allow-no-tests: {value}\n"
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "allow-no-tests" in out


@pytest.mark.parametrize("value", ["success", "'success success'", "${{ 'success' }}"])
def test_literal_upstream_results_fail(tmp_path, source, value):
    files = template_files(source["old"])
    files[".github/workflows/psd-ci.yml"] += f"      upstream-results: {value}\n      gate: 'off'\n"
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "upstream-results" in out


@pytest.mark.parametrize("perms", ["write-all", "{checks: write}", "{statuses: write}"])
def test_a_token_that_can_post_checks_fails(tmp_path, source, perms):
    files = with_file(source, ".github/workflows/post.yml", f"""\
        on: pull_request
        permissions: {perms}
        jobs:
          post:
            runs-on: ubuntu-latest
            steps: [{{run: gh api ...}}]
        """)
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "post.yml" in out


def test_job_level_checks_write_fails(tmp_path, source):
    files = with_file(source, ".github/workflows/post.yml", """\
        on: pull_request
        jobs:
          post:
            runs-on: ubuntu-latest
            permissions:
              checks: write
            steps: [{run: gh api ...}]
        """)
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "job post" in out


def test_duplicate_keys_fail(tmp_path, source):
    files = with_file(source, ".github/workflows/dup.yml", """\
        on: push
        jobs:
          x:
            name: psd-ci
            name: harmless
            runs-on: ubuntu-latest
            steps: [{run: 'true'}]
        """)
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1
    assert "duplicate key" in out


def test_the_head_commit_is_checked_too(tmp_path, source):
    good = template_files(source["old"])
    bad = with_file(source, ".github/workflows/fake.yml", "on: push\njobs:\n  psd-ci:\n    runs-on: x\n    steps: []\n")
    rc, out = run_guard(tmp_path, source, good, head_files=bad)
    assert rc == 1
    assert "fake.yml" in out


def test_a_name_from_the_pr_cannot_start_a_workflow_command(tmp_path, source):
    files = with_file(source, ".github/workflows/fake.yml",
                      'on: push\njobs:\n  "x\\n::warning::injected":\n    name: psd-ci\n'
                      '    runs-on: x\n    steps: []\n')
    rc, out = run_guard(tmp_path, source, files)
    assert rc == 1, out
    assert "%0A::warning::injected" in out
    assert not any(line.startswith("::warning") for line in out.splitlines()), out


def test_missing_head_commit_fails(tmp_path, source):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    commit(repo, template_files(source["old"]))
    script = tmp_path / "guard.py"
    script.write_text(guard_script())
    ev = tmp_path / "event.json"
    ev.write_text(json.dumps(pr_event()))
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GITHUB_EVENT_PATH": str(ev),
           "GITHUB_ACTOR": "someone", "GITHUB_REPOSITORY": "psd401/app"}
    proc = subprocess.run([sys.executable, "-I", str(script), "--repo", str(repo), "--rev", "HEAD",
                           "--rev", "f" * 40, "--source", str(source["path"]), "--source-ref", "refs/heads/main"],
                          env=env, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1
    assert "commit not found" in proc.stdout


# --- reusable-claude-review-skip.yml ----------------------------------------

def skip_step():
    steps = yaml.safe_load(SKIP.read_text())["jobs"]["run"]["steps"]
    assert steps[0]["name"] == "Require Dependabot's own pull request", "the test runs first"
    return steps[0]


EXPRS = {
    "${{ github.event.pull_request.user.login }}": "author",
    "${{ github.actor }}": "actor",
    "${{ github.event.pull_request.head.repo.full_name }}": "head_repo",
    "${{ github.repository }}": "repo",
}


@pytest.mark.parametrize("author,actor,head_repo,repo,ok", [
    ("dependabot[bot]", "dependabot[bot]", "psd401/app", "psd401/app", True),
    ("someone", "someone", "psd401/app", "psd401/app", False),
    ("dependabot[bot]", "someone", "psd401/app", "psd401/app", False),
    ("someone", "dependabot[bot]", "psd401/app", "psd401/app", False),
    ("dependabot[bot]", "dependabot[bot]", "fork/app", "psd401/app", False),
    ("", "", "", "", False),
])
def test_skip_reusable_passes_only_dependabots_own_pr(tmp_path, author, actor, head_repo, repo, ok):
    s = skip_step()
    values = {"author": author, "actor": actor, "head_repo": head_repo, "repo": repo}
    env = {"PATH": "/usr/bin:/bin"}
    for var, expr in s["env"].items():
        env[var] = values[EXPRS[expr]]
    script = tmp_path / "s.sh"
    script.write_text(s["run"])
    proc = subprocess.run(["bash", "-e", str(script)], env=env, capture_output=True, text=True, timeout=30)
    assert (proc.returncode == 0) is ok, proc.stdout
