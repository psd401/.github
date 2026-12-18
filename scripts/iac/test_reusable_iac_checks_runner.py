# ABOUTME: Tests for reusable-iac-checks.yml's runner input: which jobs may take the CodeBuild runner, and that
# ABOUTME: the default, the job names and the public-repo guard leave callers unchanged.
"""PSD401 used its Actions allowance on 2026-12-18. reusable-iac-checks.yml
gains the optional runner input reusable-psd-ci.yml already has (v1.9.0).
Standard 04 rule 21 (b): a job on the CI runner reads no secret, requests no
id-token and holds no cloud credential; plans/self-hosted-runners.md adds no
Docker, since the CodeBuild small project has no daemon. These checks hold
every job that takes the runner to that, and keep the others on
ubuntu-latest."""
import functools
import json
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/reusable-iac-checks.yml"
PSD_CI = ROOT / ".github/workflows/reusable-psd-ci.yml"

RUNNER_EXPR = (
    "${{ inputs.runner == 'psd-linux' && github.event.repository.visibility != 'public' && "
    "format('codebuild-psd-ci-runner-small-{0}-{1}', github.run_id, github.run_attempt) || 'ubuntu-latest' }}"
)
MOVED = {"redaction-check", "fmt-validate-lint", "conftest", "cost-diff"}
KEPT = {"build-artifacts", "plan", "checkov", "apply"}
# Container actions this file uses; a job that uses one needs a Docker daemon.
DOCKER_ACTIONS = ("bridgecrewio/checkov-action",)


@functools.cache
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def jobs():
    return workflow()["jobs"]


def test_runner_input_is_optional_and_defaults_to_github():
    # PyYAML reads the `on` key as True (YAML 1.1); the file quotes it, so accept both.
    on = workflow().get("on") or workflow()[True]
    runner = on["workflow_call"]["inputs"]["runner"]
    assert runner["type"] == "string"
    assert runner["default"] == "github"
    assert not runner.get("required")


def test_same_runner_expression_as_reusable_psd_ci():
    psd_ci = yaml.safe_load(PSD_CI.read_text())
    assert psd_ci["jobs"]["run"]["runs-on"] == RUNNER_EXPR


def test_job_ids_and_names_unchanged():
    # Required checks are named <caller job> / <job name>; the input changes runs-on only.
    names = {jid: j.get("name") for jid, j in jobs().items()}
    assert names == {
        "env-file-check": "env-file-check",
        "redaction-check": "redaction-check",
        "fmt-validate-lint": "fmt / validate / tflint",
        "build-artifacts": "build-artifacts",
        "plan": "plan",
        "checkov": "checkov",
        "conftest": "conftest",
        "cost-diff": "cost-diff",
        "apply": "apply",
    }


def test_only_the_listed_jobs_take_the_runner():
    taking = {jid for jid, j in jobs().items() if j.get("runs-on") == RUNNER_EXPR}
    assert taking == MOVED
    for jid in KEPT:
        assert jobs()[jid]["runs-on"] == "ubuntu-latest", jid
    # A called workflow has no runs-on of its own; it receives the env file secret.
    assert "uses" in jobs()["env-file-check"] and "runs-on" not in jobs()["env-file-check"]


def test_runner_jobs_hold_no_secret_id_token_or_docker():
    for jid in MOVED:
        job = jobs()[jid]
        text = json.dumps(job)
        assert "secrets." not in text, jid
        assert "secrets" not in job, jid
        assert "id-token" not in (job.get("permissions") or {}), jid
        assert "environment" not in job, jid
        assert "container" not in job and "services" not in job, jid
        assert not re.search(r"\bdocker\b", text, re.I), jid
        for step in job["steps"]:
            uses = step.get("uses", "")
            assert not uses.startswith("docker://"), (jid, uses)
            assert not uses.startswith(DOCKER_ACTIONS), (jid, uses)
            # No cloud sign-in action either.
            assert not uses.startswith(("aws-actions/", "google-github-actions/", "azure/")), (jid, uses)


def test_the_kept_jobs_need_github_hosted_runners():
    # If one of these stops needing it, move it in a release and update MOVED/KEPT.
    assert "id-token" in jobs()["plan"]["permissions"]
    assert "id-token" in jobs()["apply"]["permissions"]
    assert any(s.get("uses", "").startswith(DOCKER_ACTIONS) for s in jobs()["checkov"]["steps"])
    assert any("./build.sh" in s.get("run", "") for s in jobs()["build-artifacts"]["steps"])


def test_public_repos_stay_on_ubuntu_latest():
    assert "github.event.repository.visibility != 'public'" in RUNNER_EXPR
