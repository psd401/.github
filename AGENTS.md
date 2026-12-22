# PSD401/.github

Org defaults and the reusable workflow library every PSD401 repo calls. A change here can break CI in every repo, and this repo is public. The standards it implements live in the internal psd-dev-standards repo. [README.md](README.md) describes each reusable; [RELEASING.md](RELEASING.md) covers releases.

## Commands

```sh
# What the psd-ci check runs; offline, no installs
python3 -I scripts/test_docs_boundary.py
bash scripts/publish-plugin.test.sh
bash scripts/requires-pull-requests.test.sh

# IaC scripts, policies and the reusables' own tests. Install the pinned tools first:
bash scripts/iac/install_age.sh <dir> && bash scripts/iac/install_conftest.sh <dir>   # then put <dir> first on PATH
uv run --no-project --with-requirements tools/iac/requirements-test.txt -- pytest scripts/iac
for p in aws gcp onprem; do conftest verify --policy "policy/conftest/$p" --data "policy/conftest/fixtures/$p"; done

# Every pinned `uses:` exists at its SHA (needs network)
python3 scripts/iac/check_action_pins.py .github/workflows/*.yml workflow-templates/*.yml

terraform fmt -check -recursive modules
```

## Gotchas

- **Merging is not releasing.** Callers pin a release SHA, so a change on `main` reaches no repo until a release is cut and their Dependabot bumps the pin. After a release, update the pins in `workflow-templates/` by PR: Dependabot doesn't scan that folder.
- **Job names are an API.** The org rulesets require `psd-ci / psd-ci`, `security-scan / security-scan` and `claude-review / claude-review`. Renaming a job in those reusables, adding a required input or secret, or needing a new caller permission is a MAJOR release.
- **A reusable loads its files from its own commit** (`job.workflow_sha`), never from `main`: policies, schemas, scripts and tool lockfiles ship with the release. Don't point one at `main`.
- **The env-file check is pinned by release SHA** inside `reusable-iac-checks.yml` and `reusable-onprem-checks.yml`. Release a schema change first, then bump both pins in a second PR.
- **`required-checks-guard.yml` is not a reusable.** The ruleset names its SHA, so a change takes effect only when the CIO moves that SHA.
- **CI scripts here use the runner's `python3`** with hash-locked installs, not uv. That is on purpose: the jobs run with no uv setup step.
- Homebrew's age (1.4 or later) makes post-quantum keys by default, so four `test_plan_seal.py` tests fail with it. Use the version `install_age.sh` pins.
- Lockfiles under `tools/` are generated. Follow "Bumping a locked tool" in RELEASING.md, which keeps out packages less than 7 days old.

## Rules for working here

- Pin every external `uses:` to a 40-character SHA with a `# vX.Y.Z` comment.
- Never put a real district value (host, address, account ID, person) in a file, fixture or log message. Scripts print paths and check IDs, not values.
- A changed script, policy or reusable gets a test beside it: `scripts/iac/test_*.py`, or `*_test.rego` with the policy.
- An entry in `policy/checkov/baseline.yaml` turns a check off for every repo, so it needs a decision in psd-dev-standards standard 08 first. A check that is wrong for one resource gets a skip and an `exceptions.yml` entry in that repo.
- `CODEOWNERS` routes reviews only; no ruleset requires an approval.
