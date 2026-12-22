# ABOUTME: Tests for reusable-openwiki.yml: the staff_by_role input (Run OpenWiki step run under bash -e with fakes),
# ABOUTME: and the environment input, one-repo App tokens and target-repo merge the central runner relies on.
"""Generated wiki pages wrote staff names taken from commit messages
(PSD401/.github#149). The CIO approved a rule for the generator on 2026-12-02:
staff by role, never by name, including a name from a commit message or an
author field; a dated decision keeps its date and takes the role. Public
website repos may name people, so the rule is the staff_by_role input, on by
default, which psd401/psd401.ai turns off.

tools/openwiki/patch.sh #6 puts OPENWIKI_PSD_INSTRUCTIONS into the planner and
page prompts, and tools/openwiki/check-prompts.mjs checks that against the
real package (the smoke test's prompt-rules job). These tests cover the
workflow side: the input, the files the install step copies, and that the Run
step exports the rule text when the input is on, clears it when off, and asks
check-prompts.mjs for the matching result before openwiki starts."""
import functools
import os
import pathlib
import subprocess

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/reusable-openwiki.yml"
RULE = ROOT / "tools/openwiki/staff-by-role.md"


@functools.cache
def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def step_named(name):
    found = [s for s in workflow()["jobs"]["run"]["steps"] if s.get("name") == name]
    assert len(found) == 1, f"expected one step named {name!r}"
    return found[0]


def inputs():
    # PyYAML reads the bare key `on` as True.
    return workflow()[True]["workflow_call"]["inputs"]


def test_staff_by_role_is_a_boolean_input_on_by_default():
    spec = inputs()["staff_by_role"]
    assert spec["type"] == "boolean"
    assert spec["default"] is True


def test_run_step_reads_the_input():
    assert step_named("Run OpenWiki")["env"]["STAFF_BY_ROLE"] == "${{ inputs.staff_by_role }}"


def test_install_step_copies_the_rule_and_the_checker():
    script = step_named("Install OpenWiki (locked)")["run"]
    assert ".psd-tools/tools/openwiki/staff-by-role.md" in script
    assert ".psd-tools/tools/openwiki/check-prompts.mjs" in script


def test_rule_text_carries_the_approved_terms_and_no_repo_name():
    text = RULE.read_text()
    for phrase in ["by role, never by name", "commit message", "author", "dated decision keeps its date and takes the role"]:
        assert phrase in text, phrase
    # The carve-out is the input, not text in the generator's prompt.
    assert "psd401.ai" not in text
    assert "psd401.ai" not in (ROOT / "tools/openwiki/patch.sh").read_text()


def run_step(tmp_path, staff_by_role, check_rc=0, preset_env=None):
    """Run the Run OpenWiki step with a fake openwiki and node on PATH.
    Returns (returncode, what openwiki saw or None, node's arguments or None)."""
    work = tmp_path / "repo"
    (work / "openwiki").mkdir(parents=True)
    # An existing wiki, so the step takes the update path and does not retry.
    (work / "openwiki/.last-update.json").write_text('{"status": "complete"}')
    for page in ["index.md", "quickstart.md", "overview.md"]:
        (work / "openwiki" / page).write_text("# page\n")
    runner_temp = tmp_path / "runner"
    tool = runner_temp / "openwiki-tool"
    tool.mkdir(parents=True)
    (tool / "staff-by-role.md").write_text(RULE.read_text())
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    seen = tmp_path / "openwiki-saw"
    node_args = tmp_path / "node-args"
    (bin_dir / "openwiki").write_text(
        "#!/bin/bash\n"
        f'if [ -n "${{OPENWIKI_PSD_INSTRUCTIONS+x}}" ]; then printf %s "$OPENWIKI_PSD_INSTRUCTIONS" > "{seen}"; '
        f'else printf %s "<unset>" > "{seen}"; fi\n'
    )
    (bin_dir / "node").write_text(f'#!/bin/bash\nprintf "%s\\n" "$@" > "{node_args}"\nexit {check_rc}\n')
    for f in ["openwiki", "node"]:
        (bin_dir / f).chmod(0o755)
    script = tmp_path / "step.sh"
    script.write_text(step_named("Run OpenWiki")["run"])
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "MODEL_ID": "us.anthropic.claude-haiku-5-5",
        "FIRST_BUILD_MODEL_ID": "us.anthropic.claude-sonnet-5-5",
        "BEDROCK_KEY": "not-a-key",
        "STAFF_BY_ROLE": staff_by_role,
        **(preset_env or {}),
    }
    proc = subprocess.run(["bash", "-e", str(script)], cwd=work, env=env, capture_output=True, text=True)
    return (
        proc.returncode,
        seen.read_text() if seen.exists() else None,
        node_args.read_text().split("\n")[:3] if node_args.exists() else None,
    )


def test_on_exports_the_rule_text_and_checks_for_it(tmp_path):
    rc, seen, args = run_step(tmp_path, "true")
    assert rc == 0
    assert seen == RULE.read_text().rstrip("\n")
    tool = tmp_path / "runner/openwiki-tool"
    assert args == [str(tool / "check-prompts.mjs"), str(tool / "node_modules/openwiki/dist"), "on"]


def test_off_clears_the_rule_and_checks_it_is_absent(tmp_path):
    # Even a value already in the environment must not reach openwiki.
    rc, seen, args = run_step(tmp_path, "false", preset_env={"OPENWIKI_PSD_INSTRUCTIONS": "stale"})
    assert rc == 0
    assert seen == "<unset>"
    assert args[2] == "off"


def test_a_failed_prompt_check_stops_the_run_before_openwiki(tmp_path):
    rc, seen, args = run_step(tmp_path, "true", check_rc=1)
    assert rc != 0
    assert seen is None
    assert args[2] == "on"


# The central runner (psd401/psd-dev-standards central-openwiki.yml) calls this
# reusable per target repo with `environment: openwiki`, so the App key and the
# Bedrock key live in one main-only environment instead of org secrets every
# repo can read (psd-dev-standards plans/central-openwiki.md).


def test_environment_is_an_optional_string_input_empty_by_default():
    spec = inputs()["environment"]
    assert spec["type"] == "string"
    assert spec["default"] == ""
    assert not spec.get("required", False)


def test_job_runs_in_the_environment_the_caller_names():
    assert workflow()["jobs"]["run"]["environment"] == "${{ inputs.environment }}"


def test_secrets_stay_optional_so_existing_callers_keep_working():
    secrets = workflow()[True]["workflow_call"]["secrets"]
    assert set(secrets) == {"BEDROCK_API_KEY", "PSD_AUTOMATION_APP_PRIVATE_KEY"}
    assert all(spec["required"] is False for spec in secrets.values())


def test_every_app_token_covers_only_the_target_repo_and_docs_permissions():
    token_steps = [
        s for s in workflow()["jobs"]["run"]["steps"]
        if s.get("uses", "").startswith("actions/create-github-app-token@")
    ]
    assert len(token_steps) == 2
    for step in token_steps:
        w = step["with"]
        assert w["repositories"] == "${{ steps.gate.outputs.repo_name }}"
        assert w["owner"] == "PSD401"
        perms = {k for k in w if k.startswith("permission-")}
        assert perms == {"permission-contents", "permission-pull-requests"}, step["name"]


def test_auto_merge_targets_the_documented_repo_not_the_caller():
    step = step_named("Auto-merge docs PR")
    assert step["env"]["REPO"] == "${{ inputs.repository || github.repository }}"
    assert "GITHUB_REPOSITORY" not in step["run"]
    assert step["run"].count('--repo "$REPO"') == 2


def run_merge(tmp_path, auto, direct):
    """Runs the merge step with a fake gh whose --auto and direct merges exit as given; returns (proc, gh calls)."""
    calls = tmp_path / "calls"
    calls.write_text("")
    gh = tmp_path / "gh"
    gh.write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\ncase "$*" in *--auto*) exit {auto} ;; *) exit {direct} ;; esac\n')
    gh.chmod(0o755)
    script = tmp_path / "merge.sh"
    script.write_text(step_named("Auto-merge docs PR")["run"])
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "PR": "7",
        "REPO": "psd401/x",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    proc = subprocess.run(["bash", "-e", str(script)], cwd=tmp_path, env=env, capture_output=True, text=True)
    return proc, calls.read_text().splitlines()


def test_merge_queues_first_so_no_refused_push_is_logged(tmp_path):
    proc, calls = run_merge(tmp_path, auto=0, direct=0)
    assert proc.returncode == 0
    assert len(calls) == 1 and calls[0].endswith("--auto")


def test_merge_falls_back_to_a_direct_merge(tmp_path):
    proc, calls = run_merge(tmp_path, auto=1, direct=0)
    assert proc.returncode == 0
    assert len(calls) == 2 and "--auto" not in calls[1]
    assert "::warning::" not in proc.stdout


def test_merge_leaves_the_pr_open_when_both_are_refused(tmp_path):
    proc, _ = run_merge(tmp_path, auto=1, direct=1)
    assert proc.returncode == 0
    assert "::warning::" in proc.stdout


def run_gate(tmp_path, bedrock_key, environment, repo="psd401/psd-standards-canary", app_key_set="true"):
    script = tmp_path / "gate.sh"
    script.write_text(step_named("Check provider secret and skip wiki-only pushes")["run"])
    output = tmp_path / "output"
    output.write_text("")
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "BEDROCK_KEY": bedrock_key,
        "APP_KEY_SET": app_key_set,
        "EVENT": "schedule",
        "BEFORE": "",
        "AFTER": "",
        "REPO": repo,
        "ENVIRONMENT": environment,
    }
    proc = subprocess.run(["bash", "-e", str(script)], cwd=tmp_path, env=env, capture_output=True, text=True)
    return proc, output.read_text()


def test_gate_still_skips_quietly_without_the_key_when_no_environment(tmp_path):
    proc, out = run_gate(tmp_path, "", "")
    assert proc.returncode == 0
    assert "configured=false" in out


def test_gate_fails_without_the_key_when_an_environment_is_named(tmp_path):
    proc, out = run_gate(tmp_path, "", "openwiki")
    assert proc.returncode != 0
    assert "environment 'openwiki'" in proc.stdout
    assert "configured=" not in out


def test_gate_passes_the_target_repo_name_to_the_token_steps(tmp_path):
    proc, out = run_gate(tmp_path, "not-a-key", "openwiki")
    assert proc.returncode == 0
    assert "configured=true" in out
    assert "repo_name=psd-standards-canary" in out


def test_gate_skips_quietly_once_the_app_key_is_taken_from_the_repo(tmp_path):
    proc, out = run_gate(tmp_path, "not-a-key", "", app_key_set="false")
    assert proc.returncode == 0
    assert "configured=false" in out


def test_gate_fails_without_the_app_key_when_an_environment_is_named(tmp_path):
    proc, out = run_gate(tmp_path, "not-a-key", "openwiki", app_key_set="false")
    assert proc.returncode != 0
    assert "PSD_AUTOMATION_APP_PRIVATE_KEY is empty in environment 'openwiki'" in proc.stdout
    assert "configured=" not in out


def test_gate_never_holds_the_app_key_itself():
    env = step_named("Check provider secret and skip wiki-only pushes")["env"]
    assert env["APP_KEY_SET"] == "${{ secrets.PSD_AUTOMATION_APP_PRIVATE_KEY != '' }}"
