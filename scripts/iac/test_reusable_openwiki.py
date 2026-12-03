# ABOUTME: Tests for reusable-openwiki.yml's staff_by_role input: the Run OpenWiki step, run under bash -e
# ABOUTME: with a fake openwiki and node, sets the district rules for openwiki only when the input is on.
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
