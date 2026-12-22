# PSD401/.github

Org-wide defaults and the **reusable workflow library** for Peninsula School District.

- Community health files (SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, PR/issue templates) apply to every repo that doesn't override them.
- `.github/workflows/reusable-*.yml` — the org-standard CI, Claude review, OpenWiki, license, and security jobs. **Version pins (like OpenWiki's) live here once, org-wide.**
- `reusable-deploy-ecs.yml` — build an image, push to ECR, register a task definition revision, run migrations as a one-off task, and roll an ECS Fargate service, through the caller's OIDC deploy role and GitHub environment protection. First used by psd-athletics.
- `reusable-dependabot-auto-merge.yml`: turns on auto-merge for a Dependabot PR only when every update is a patch to a direct development dependency (standard 04 rule 4). With the optional `psd_reusable_pins: true` it also accepts a patch or minor bump of this repo's reusable workflows. It also requires that Dependabot wrote and signed every commit and that the base branch requires a status check. Callers run it from `on: pull_request` and pass their repo's merge method as `merge_method` (default `squash`). The file header has the caller block. A new reusable is a MINOR release ([RELEASING.md](RELEASING.md)).
- `reusable-psd-ci.yml` — the `psd-ci` gate (the `psd-ci / psd-ci` required check): install, lint, typecheck, build and test in one `working-directory`, plus the runtime-standard (bun/uv) step. A repo whose gates can't run there (several stacks, service containers, browsers, macOS) runs them as jobs in its own caller, gives the `psd-ci` caller job `if: always()` and `needs:` on them, and passes `upstream-results: ${{ join(needs.*.result, ' ') }}`; `psd-ci` then fails unless every result is `success`. `gate: "off"` skips the install-to-test gate and is accepted only with `upstream-results`; the runtime-standard step runs either way. Both inputs are optional and their defaults change nothing. An empty `test-command` fails the gate unless `allow-no-tests` is true or `upstream-results` is set. The file header has the caller block; tests are `scripts/iac/test_reusable_psd_ci.py`.
- `required-checks-guard.yml` — not a reusable: the org rulesets' required workflow ("Require workflows to pass before merging"), run from this repo at the SHA the ruleset names, so a pull request can't edit it. It fails a pull request whose own workflows could report `psd-ci`, `security-scan` or `claude-review` without calling the matching reusable at a SHA on `main`, call `reusable-claude-review-skip.yml` on a PR that isn't Dependabot's own, switch `run_gitleaks` off in a private repo, set `allow-no-tests`, pass a literal `upstream-results`, or grant `checks: write`, `statuses: write` or `write-all`. A change reaches no repo until the CIO moves the ruleset's `sha` (psd-dev-standards `plans/required-checks-guard.md`). Tests: `scripts/iac/test_required_checks_guard.py`.
- `workflow-templates/` — starter workflows offered on every repo's Actions tab.
- **Releases.** Callers pin each reusable to a release commit SHA (`@<sha> # vX.Y.Z`); their Dependabot opens bump PRs as new `vX.Y.Z` tags appear. How to cut one: [RELEASING.md](RELEASING.md).

## IaC: `reusable-env-file-check.yml`

Validates a district's private `<district-id>.env.yml` against [`schemas/iac/environment-file.schema.json`](schemas/iac/environment-file.schema.json) before any Terraform or Packer job reads it. The job prints schema error paths only, never a value from the file. [`schemas/iac/example.env.yml`](schemas/iac/example.env.yml) is a placeholder instance.

A key with no real value yet (a VLAN's `allowed_data_classifications`, `patch_window`, `cloud.aws.account_alias.sandbox`, `cloud.aws.alerts_topic_name`, `cloud.aws.bedrock_default_model_id`, `cloud.gcp.project_id`, `operations.change_request_system`, `contacts`) is optional in the schema and left out of the file, never filled with a placeholder. When present it is still type-checked. A caller that needs one fails in `reusable-iac-checks.yml`'s resolve step, which names the missing key: `scripts/iac/resolve_env_file.py` reads `account_alias.sandbox` and `project_id.<tier>` only for that tier, and fails on an absent `alerts_topic_name`, `bedrock_default_model_id` or `patch_window` only when the Terraform root declares that variable.

```yaml
jobs:
  env-file-check:
    uses: PSD401/.github/.github/workflows/reusable-env-file-check.yml@<40-char sha> # vX.Y.Z
    secrets:
      PSD_ENV_FILE_CONTENTS: ${{ secrets.PSD_ENV_FILE_CONTENTS }} # base64 of the env file
```

- Pin a release SHA, like every reusable. The schema and the hash-locked validator deps (`tools/iac/requirements.txt`) load from that same commit (`job.workflow_sha`), so a pinned caller never runs `main`'s schema.
- On a run Dependabot triggers, the check skips itself and passes: Actions gives those runs no `PSD_ENV_FILE_CONTENTS`. For anyone else an empty secret still fails.
- Pass the secret by name; don't use `secrets: inherit`. The job needs only `contents: read`.
- Run the tests locally: `uv run --no-project --with-requirements tools/iac/requirements-test.txt -- pytest scripts/iac`.

## IaC: `reusable-iac-checks.yml`

The CI and apply contract for Terraform repos on AWS or GCP: env-file check, redaction check, fmt/validate/tflint, plan (redacted, sealed to `plan_recipient` with age), checkov, conftest against [`policy/conftest/`](policy/conftest/), a monthly cost diff priced from the AWS Price List tables in [`prices/aws/`](prices/aws/) (no service or key), and an environment-gated apply. The file header has the full caller block for a plan-only call and an applying call.

```yaml
jobs:
  dev:
    uses: PSD401/.github/.github/workflows/reusable-iac-checks.yml@<40-char sha> # vX.Y.Z
    environment: dev
    with:
      working_directory: envs/dev
      platform: aws
      tier: b-internal
    secrets:
      PSD_ENV_FILE_CONTENTS: ${{ secrets.PSD_ENV_FILE_CONTENTS }}
```

- Inputs: `working_directory` (required), `environment`, `platform` (`aws`/`gcp`), `tier`, `aws_region`, `plan_role_arn`, `apply_role_arn`, `apply`, `plan_recipient`, `account_alias`, `tooling_ref`, `terraform_version`, `runner`. Secrets: `PSD_ENV_FILE_CONTENTS` (required), `PSD_PLAN_KEY`. `INFRACOST_API_KEY` is accepted and ignored.
- `terraform_version` is the exact Terraform version every job installs (default `1.16.5`). Set it in the pull request that moves the root's `required_version`. `reusable-onprem-checks.yml` takes it too.
- `runner` works as in `reusable-psd-ci.yml` and `reusable-security-scan.yml`: `psd-linux` sends the jobs that hold no secret, request no `id-token` and run no Docker (`redaction-check`, `fmt / validate / tflint`, `build-artifacts`, `conftest`, `cost-diff`) to the org's CodeBuild runner on a private or internal repo. `env-file-check`, `plan`, `checkov` (a Docker action) and `apply` stay on `ubuntu-latest`, so the caller still passes its secrets. On `psd-linux`, a repo's `./build.sh` runs without Docker. Tests: `scripts/iac/test_reusable_runner_input.py`.
- `policy/`, `scripts/iac/`, `schemas/iac/` and `tools/iac/` load from the pinned commit. `tooling_ref` overrides that ref; leave it empty except to test a change to those paths.
- Python helpers install from `tools/iac/requirements.txt` with `pip --require-hashes` (yamllint, in the on-prem reusable, from `tools/iac/requirements-yamllint.txt`); age and conftest install through `scripts/iac/install_*.sh`, which check a pinned SHA-256.

## IaC: `reusable-onprem-checks.yml`

The CI contract for on-prem repos (Compose/systemd apps and Proxmox VMs): env-file check, redaction check, yamllint, Terraform validate, conftest on Compose, and the exceptions cross-check, all on GitHub-hosted runners. It doesn't plan or apply: those can't reach Proxmox, and PSD runs no self-hosted runner for it, so the IaC owner plans and applies by hand.

```yaml
jobs:
  onprem-checks:
    uses: PSD401/.github/.github/workflows/reusable-onprem-checks.yml@<40-char sha> # vX.Y.Z
    with:
      working_directory: .
      tier: b-internal
    secrets:
      PSD_ENV_FILE_CONTENTS: ${{ secrets.PSD_ENV_FILE_CONTENTS }}
```

- Inputs: `working_directory` (required), `tier`, `tooling_ref` (same meaning as above). Secret: `PSD_ENV_FILE_CONTENTS` (required). `self_hosted_runner` and `PROXMOX_API_TOKEN` are accepted and ignored, so older callers don't fail.
- The policy tests run in CI (`iac-tests.yml`): `conftest verify --policy policy/conftest/<platform> --data policy/conftest/fixtures/<platform>` for `aws`, `gcp` and `onprem`.

Standards source of truth: the internal `psd-dev-standards` repo.
