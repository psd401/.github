# ABOUTME: Static checks on reusable-env-file-check.yml: it checks out this repo at the SHA
# ABOUTME: the caller pinned, reads only files that exist here, and installs only hash-locked deps.
"""A caller pins the reusable by SHA. A checkout with no ref (or ref main)
would run main's schema inside the pinned workflow, and a checkout of any
other repo 404s for callers whose GITHUB_TOKEN can't read it.
job.workflow_repository and job.workflow_sha are "the owner/repo of the
repository containing the workflow file that defines the current job" and
"the commit SHA of the workflow file that defines the current job"
(https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context,
read 2026-11-06)."""
import pathlib
import re
import subprocess
import sys
import textwrap

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/reusable-env-file-check.yml"
TEXT = WORKFLOW.read_text()
DOC = yaml.safe_load(TEXT)
STEPS = [s for job in DOC["jobs"].values() for s in job.get("steps", [])]
CHECKOUTS = [s for s in STEPS if (s.get("uses") or "").startswith("actions/checkout@")]


def sparse_paths(step):
    return [p.strip() for p in (step.get("with") or {}).get("sparse-checkout", "").splitlines() if p.strip()]


def test_has_a_self_checkout():
    assert CHECKOUTS, "expected a checkout of this repo's schema"


def test_every_checkout_is_this_repo_at_the_pinned_sha():
    for step in CHECKOUTS:
        w = step.get("with") or {}
        assert w.get("repository") == "${{ job.workflow_repository }}", step.get("name")
        assert w.get("ref") == "${{ job.workflow_sha }}", step.get("name")
        assert w.get("persist-credentials") is False, step.get("name")


def test_sparse_checkout_paths_exist_in_this_repo():
    for step in CHECKOUTS:
        paths = sparse_paths(step)
        assert paths, f"{step.get('name')}: checkout should be sparse"
        for p in paths:
            assert (ROOT / p).is_file(), f"{step.get('name')}: {p} is not a file in this repo"


def test_run_steps_read_only_checked_out_files():
    # Every repo-relative path a run step names must be in a sparse checkout.
    checked_out = {p for s in CHECKOUTS for p in sparse_paths(s)}
    runs = "\n".join(s.get("run", "") for s in STEPS)
    for p in re.findall(r"\b(?:schemas|tools|scripts)/[\w./-]+", runs):
        assert p in checked_out, f"run step reads {p}, which no checkout fetches"


def test_every_pip_install_requires_hashes():
    runs = [s.get("run", "") for s in STEPS]
    installs = [line for r in runs for line in r.splitlines() if re.search(r"\bpip\b.*\binstall\b", line)]
    assert installs, "expected a pip install of the validator deps"
    for line in installs:
        assert "--require-hashes" in line, line
        assert re.search(r"-r\s+\S*tools/iac/requirements\.txt", line), line


def validator_script():
    """The Python the workflow writes to /tmp/validate_env_file.py, unchanged."""
    run = next(s["run"] for s in STEPS if "validate_env_file.py <<'PY'" in s.get("run", ""))
    body = run.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return textwrap.dedent(body)


SCHEMA = ROOT / "schemas/iac/environment-file.schema.json"
UNFILLED = ROOT / "scripts/iac/fixtures/district.unfilled.yml"


def validate(tmp_path, env_text):
    script = tmp_path / "validate_env_file.py"
    script.write_text(validator_script())
    env = tmp_path / "env.yml"
    env.write_text(env_text)
    return subprocess.run([sys.executable, str(script), str(env), str(SCHEMA)],
                          capture_output=True, text=True)


def test_workflow_validator_passes_a_file_with_the_unfilled_keys_left_out(tmp_path):
    """The shape of a real district file mid-rollout: every key with no real
    value yet is absent, not a placeholder."""
    r = validate(tmp_path, UNFILLED.read_text())
    assert r.returncode == 0, r.stderr
    assert "valid against the schema" in r.stdout


@pytest.mark.parametrize("key, bad, where", [
    ("patch_window", "patch_window: 4\n", "patch_window: type"),
    ("contacts", "contacts: {iac_owner_role: [x-not-printed]}\n", "contacts/iac_owner_role: type"),
])
def test_workflow_validator_fails_a_wrongly_typed_optional_key_by_path_only(tmp_path, key, bad, where):
    r = validate(tmp_path, UNFILLED.read_text() + bad)
    assert r.returncode == 1
    assert f"schema violation at {where} failed" in r.stderr
    assert "x-not-printed" not in r.stdout + r.stderr


# Dependabot skip. On a Dependabot-triggered run Actions passes only Dependabot
# secrets, so PSD_ENV_FILE_CONTENTS is empty there. github.actor stays the
# original actor on a re-run, which keeps the original run's privileges
# (https://docs.github.com/en/code-security/dependabot/troubleshooting-dependabot/troubleshooting-dependabot-on-github-actions,
# read 2026-12-17).
IS_DEPENDABOT = "github.actor == 'dependabot[bot]'"
NOT_DEPENDABOT = "github.actor != 'dependabot[bot]'"
JOB_STEPS = DOC["jobs"]["validate"]["steps"]
SKIP = next(s for s in JOB_STEPS if s.get("if") == IS_DEPENDABOT)
DECODE = next(s for s in JOB_STEPS if "PSD_ENV_FILE_CONTENTS" in (s.get("env") or {}))


def test_job_itself_always_runs():
    # A skipped job would skip every caller job that `needs:` it.
    assert "if" not in DOC["jobs"]["validate"]


def test_dependabot_skip_step_is_first_and_only_writes_the_summary():
    assert JOB_STEPS[0] is SKIP
    assert "uses" not in SKIP and "env" not in SKIP
    assert '>> "$GITHUB_STEP_SUMMARY"' in SKIP["run"]
    assert "${{" not in SKIP["run"]


def test_every_other_step_is_guarded_off_for_dependabot():
    for step in JOB_STEPS[1:]:
        assert step.get("if") == NOT_DEPENDABOT, step.get("name") or step.get("uses")


def test_skip_step_writes_one_summary_line(tmp_path):
    summary = tmp_path / "summary.md"
    r = subprocess.run(["bash", "-c", SKIP["run"]], env={"GITHUB_STEP_SUMMARY": str(summary)},
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    lines = summary.read_text().splitlines()
    assert len(lines) == 1
    assert "skipped" in lines[0] and "Dependabot" in lines[0]


@pytest.mark.parametrize("value", [None, ""])
def test_empty_secret_still_fails_for_other_actors(tmp_path, value):
    env = {"PATH": "/usr/bin:/bin"}
    if value is not None:
        env["PSD_ENV_FILE_CONTENTS"] = value
    r = subprocess.run(["bash", "-e", "-c", DECODE["run"]], env=env, cwd=tmp_path,
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert "PSD_ENV_FILE_CONTENTS is empty or unset" in r.stderr
    assert DECODE["env"]["PSD_ENV_FILE_CONTENTS"] == "${{ secrets.PSD_ENV_FILE_CONTENTS }}"
