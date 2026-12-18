# ABOUTME: Static checks on every reusable job that can run on the org's CodeBuild runner:
# ABOUTME: one runs-on expression, a runner input like psd-ci's, and no secret, id-token or Docker.
"""Standard 04 rule 21 (b): the CI runner holds no credential except the job's
own GITHUB_TOKEN, so a job that reads a secret or requests id-token: write
doesn't run on it. The runner's small project has no Docker, so a job with a
container, a service or a Docker container action doesn't run on it either.
The credential test mirrors the org janitor's (check 11): a `secrets.`
reference anywhere in the job outside runs-on, name, if and needs, or in the
workflow-level env; id-token: write in the job's permissions, or in the
workflow's when the job sets none; services: or container:."""
import json
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW_DIR = ROOT / ".github/workflows"
EXPR = ("${{ inputs.runner == 'psd-linux' && github.event.repository.visibility != 'public' && "
        "format('codebuild-psd-ci-runner-small-{0}-{1}', github.run_id, github.run_attempt) || 'ubuntu-latest' }}")
SECRET_REF = re.compile(r"\bsecrets\.")
# Docker container actions (runs.using: docker) used in this repo's workflows.
# bridgecrewio/checkov-action: action.yml at b782b35c runs docker://ghcr.io/bridgecrewio/checkov.
DOCKER_ACTIONS = ("bridgecrewio/checkov-action@",)
IAC_ON_RUNNER = {"redaction-check", "fmt-validate-lint", "build-artifacts", "conftest", "cost-diff"}
IAC_HOSTED = {"plan", "checkov", "apply"}


def load(path):
    return yaml.safe_load(path.read_text())


def inputs(path):
    doc = load(path)
    return doc.get("on", doc.get(True))["workflow_call"]["inputs"]  # PyYAML reads bare `on` as True


def all_workflows():
    return sorted(WORKFLOW_DIR.glob("*.yml"))


def runner_jobs():
    """(workflow, job id, job, doc) for every job whose runs-on can name a CodeBuild runner."""
    out = []
    for wf in all_workflows():
        doc = load(wf)
        for jid, job in (doc.get("jobs") or {}).items():
            if "codebuild-" in json.dumps(job.get("runs-on", "")):
                out.append((wf.name, jid, job, doc))
    return out


def credential_reasons(job, doc):
    reasons = []
    body = {k: v for k, v in job.items() if k not in ("runs-on", "name", "if", "needs")}
    if SECRET_REF.search(json.dumps(body)) or SECRET_REF.search(json.dumps(doc.get("env") or {})):
        reasons.append("reads a secret")
    perms = job["permissions"] if "permissions" in job else doc.get("permissions")
    if perms == "write-all" or (isinstance(perms, dict) and str(perms.get("id-token", "")).strip() == "write"):
        reasons.append("requests id-token: write")
    if "services" in job or "container" in job:
        reasons.append("uses services: or container:")
    if "environment" in job:
        reasons.append("sets environment: (environment secrets)")
    for step in job.get("steps", []):
        uses = step.get("uses") or ""
        if uses.startswith("docker://") or uses.startswith(DOCKER_ACTIONS):
            reasons.append(f"runs Docker action {uses.split('@')[0]}")
    return reasons


RUNNER_JOBS = runner_jobs()
RUNNER_IDS = [f"{wf}:{jid}" for wf, jid, _, _ in RUNNER_JOBS]


def test_the_runner_jobs_are_the_ones_expected():
    found = {(wf, jid) for wf, jid, _, _ in RUNNER_JOBS}
    assert found == {
        ("reusable-psd-ci.yml", "run"),
        ("reusable-psd-ci.yml", "secret-scan"),
        ("reusable-security-scan.yml", "run"),
        *(("reusable-iac-checks.yml", j) for j in IAC_ON_RUNNER),
    }


@pytest.mark.parametrize("wf,jid,job,doc", RUNNER_JOBS, ids=RUNNER_IDS)
def test_runner_job_uses_the_one_expression(wf, jid, job, doc):
    """CodeBuild only for psd-linux on a non-public repo; ubuntu-latest otherwise (rule 21 (d))."""
    assert job["runs-on"] == EXPR


@pytest.mark.parametrize("wf,jid,job,doc", RUNNER_JOBS, ids=RUNNER_IDS)
def test_runner_job_holds_no_credential_and_runs_no_docker(wf, jid, job, doc):
    assert credential_reasons(job, doc) == []


@pytest.mark.parametrize("wf", sorted({wf for wf, _, _, _ in RUNNER_JOBS}))
def test_runner_input_is_optional_and_described_like_psd_ci(wf):
    psd = inputs(WORKFLOW_DIR / "reusable-psd-ci.yml")["runner"]
    mine = inputs(WORKFLOW_DIR / wf)["runner"]
    assert mine["type"] == "string" and mine["default"] == "github" and not mine.get("required", False)
    head = psd["description"].split(" Only jobs ")[0]
    assert mine["description"].startswith(head)


def test_iac_jobs_that_hold_a_credential_stay_on_ubuntu_latest():
    doc = load(WORKFLOW_DIR / "reusable-iac-checks.yml")
    jobs = doc["jobs"]
    for jid in IAC_HOSTED:
        assert jobs[jid]["runs-on"] == "ubuntu-latest", jid
    # plan and apply hold credentials; checkov runs a Docker action.
    assert credential_reasons(jobs["plan"], doc)
    assert credential_reasons(jobs["apply"], doc)
    assert credential_reasons(jobs["checkov"], doc) == ["runs Docker action bridgecrewio/checkov-action"]
    # env-file-check is a reusable call that passes the env-file secret: no runs-on of its own.
    assert "runs-on" not in jobs["env-file-check"] and "secrets" in jobs["env-file-check"]


def test_every_iac_job_is_classified():
    jobs = load(WORKFLOW_DIR / "reusable-iac-checks.yml")["jobs"]
    assert set(jobs) == IAC_ON_RUNNER | IAC_HOSTED | {"env-file-check"}


def test_check_catches_a_secret_an_id_token_and_docker():
    doc = {"permissions": {"contents": "read"}}
    assert credential_reasons({"steps": [{"env": {"X": "${{ secrets.X }}"}}]}, doc) == ["reads a secret"]
    assert credential_reasons({"permissions": {"id-token": "write"}}, doc) == ["requests id-token: write"]
    assert credential_reasons({}, {"permissions": "write-all"}) == ["requests id-token: write"]
    assert credential_reasons({"container": "x"}, doc) == ["uses services: or container:"]
    assert credential_reasons({"steps": [{"uses": "docker://alpine@sha256:0"}]}, doc) == ["runs Docker action docker://alpine"]
