# ABOUTME: The Terraform version input of the IaC and on-prem reusables: one default, used by every
# ABOUTME: setup-terraform step, and only an exact X.Y.Z accepted before any other job runs.
import pathlib
import subprocess

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
FILES = {"reusable-iac-checks.yml": "fmt-validate-lint", "reusable-onprem-checks.yml": "terraform-validate"}
STEP = "Refuse a Terraform version that isn't exact"


def load(name):
    doc = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
    return doc.get("on", doc.get(True))["workflow_call"]["inputs"], doc["jobs"]


@pytest.mark.parametrize("name", FILES)
def test_every_setup_step_installs_the_input(name):
    inputs, jobs = load(name)
    assert inputs["terraform_version"]["default"] == "1.16.5"
    steps = [s for j in jobs.values() for s in j.get("steps", []) if "setup-terraform@" in s.get("uses", "")]
    assert steps
    assert {s["with"]["terraform_version"] for s in steps} == {"${{ inputs.terraform_version }}"}


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("version,ok", [
    ("1.16.5", True), ("1.17.3", True), ("latest", False), ("~> 1.17.0", False), ("1.17", False),
    ("", False), ("1.17.3-rc1", False), ("1.17.3; id", False), ("1.17.3\nlatest", False),
])
def test_only_an_exact_version_passes_and_it_is_checked_first(name, version, ok):
    steps = load(name)[1][FILES[name]]["steps"]
    names = [s.get("name") for s in steps]
    setup = next(i for i, s in enumerate(steps) if "setup-terraform@" in s.get("uses", ""))
    assert names.index(STEP) < setup
    step = steps[names.index(STEP)]
    assert "inputs." not in step["run"]
    run = subprocess.run(["bash", "-e", "-c", step["run"]], env={"TF_VERSION": version, "PATH": "/usr/bin:/bin"}, capture_output=True)
    assert (run.returncode == 0) is ok


def test_plan_and_apply_run_only_after_the_version_check():
    jobs = load("reusable-iac-checks.yml")[1]

    def needs(job):
        n = jobs[job].get("needs") or []
        n = [n] if isinstance(n, str) else n
        return set(n).union(*(needs(x) for x in n))

    for job in ("plan", "apply"):
        assert "fmt-validate-lint" in needs(job)
