#!/usr/bin/env bash
# Patches the locked openwiki CLI after `npm ci`. Each patch names the upstream
# bug it works around and fails the install if its anchor text is missing, so
# a version bump that changes the code stops here instead of running unpatched.
# Drop a patch once the locked version carries the upstream fix.
set -euo pipefail
dist="$1/node_modules/openwiki/dist"

patch_once() { # file, anchor, replacement
  local file="$dist/$1"
  if ! grep -qF "$2" "$file"; then
    echo "::error::openwiki patch anchor not found in $1; re-check tools/openwiki/patch.sh against the locked version"
    exit 1
  fi
  ANCHOR="$2" REPLACEMENT="$3" perl -0pi -e 's/\Q$ENV{ANCHOR}\E/$ENV{REPLACEMENT}/' "$file"
  grep -qF "$3" "$file"
}

# 1. langchain-ai/openwiki#871: when a page worker gives up on a page that did
# not exist before the run, openwiki restores the snapshot by deleting the
# page. The filesystem backend reports a missing file as "ENOENT: no such file
# or directory", which isNotFoundBackendError doesn't recognise, so the run
# dies with "Could not restore <page>: Error deleting ... ENOENT" instead of
# skipping the page (psd-dev-standards#321).
patch_once generation/repository-run.js \
  'return error === "file_not_found" || error.includes("not found");' \
  'return error === "file_not_found" || error.includes("not found") || error.includes("ENOENT");'

# 2. Visibility: --print buffers all output until the run ends and never shows
# why a page worker gave up, so a failed run logs nothing. Write each failed
# attempt and its error to stderr as it happens.
patch_once agent/repository-runner.js \
  '        skipped = outcome;' \
  '        skipped = outcome;
        process.stderr.write(`openwiki: page worker attempt ${attempt} for ${job.path} did not submit${outcome.error ? `: ${outcome.error?.stack ?? outcome.error}` : " (exited without submit_page)"}\n`);'

# 3. Visibility: 0.9.0 stops a worker after 5 submit_plan/submit_page calls
# and fails the run with only "'submit_plan' tool call limit reached", never
# saying why each submission was rejected (psd-dev-standards#321). Write each
# rejection's code and message to stderr.
patch_once agent/repository-runner.js \
  'function createSubmissionRejection(toolName, error, retry, toolCallId) {' \
  'function createSubmissionRejection(toolName, error, retry, toolCallId) {
    process.stderr.write(`openwiki: ${toolName} rejected (${error.code}): ${String(error.message).slice(0, 2000)}\n`);'

# 4. Progress: --print shows nothing until the run ends, so a run cut off by
# the job timeout can't be told apart from a hung one. Log the planned page
# count and each page's outcome as it finishes.
patch_once generation/repository-run.js \
  '    return { status: "accepted", totalPages: plan.pages.length };' \
  '    process.stderr.write(`openwiki: plan accepted: ${plan.pages.length} pages, ${plan.deletePages.length} deletions\n`);
    return { status: "accepted", totalPages: plan.pages.length };'
patch_once agent/repository-runner.js \
  '        if (outcome.status === "skipped") {' \
  '        process.stderr.write(`openwiki: page ${next.job.path} ${outcome.status}\n`);
        if (outcome.status === "skipped") {'

# 5. langchain-ai/openwiki#890 (open): the planner can keep calling submit_plan
# after its plan is accepted. A repeat of the same plan returns "accepted", but
# every call counts toward the 5-call cap, and the 6th throws "'submit_plan'
# tool call limit reached", failing the run although a valid plan is already
# saved (psd-dev-standards run 45762136584: "plan accepted: 55 pages", then
# the cap one minute later, no rejection logged). Log each repeat, and when
# the cap is hit after a plan is saved, continue with that plan. Any other
# error, or the cap before a plan exists, still fails the run.
patch_once generation/repository-run.js \
  '        return { status: "accepted", totalPages: run.state.plan.pages.length };' \
  '        process.stderr.write("openwiki: submit_plan repeated with the accepted plan\n");
        return { status: "accepted", totalPages: run.state.plan.pages.length };'
patch_once agent/repository-runner.js \
  '    await streamWorkerTools(agent, [{ role: "user", content: "Plan this repository wiki now." }], resolveTraceThreadId(run.state.runId), onEvent);' \
  '    try {
        await streamWorkerTools(agent, [{ role: "user", content: "Plan this repository wiki now." }], resolveTraceThreadId(run.state.runId), onEvent);
    }
    catch (error) {
        if (!(submitted && run.state.plan && String(error?.message ?? error).includes("tool call limit")))
            throw error;
        process.stderr.write(`openwiki: planner hit the submit_plan cap after its plan was accepted; continuing with the accepted plan (${run.state.plan.pages.length} pages)\n`);
    }'

# 6. District rules in the generator's prompts (PSD401/.github#149). openwiki
# 0.9.0 has no option for instructions that reach every page: the repo's
# openwiki/INSTRUCTIONS.md goes to the planner only, which copies what it
# chooses into each page job, and the planner also reads recent commit
# messages, which is how a staff name reached a page. Append the text of
# OPENWIKI_PSD_INSTRUCTIONS, when set, to the planner prompt and to every page
# worker's prompt. reusable-openwiki.yml sets it from staff-by-role.md unless
# the caller passes staff_by_role: false; check-prompts.mjs checks the result.
patch_once agent/repository-prompts.js \
  'const REPOSITORY_LAYOUT = `' \
  '// PSD401 patch #6: district rules from reusable-openwiki.yml.
function psdInstructions() {
    const text = process.env.OPENWIKI_PSD_INSTRUCTIONS?.trim();
    return text ? `\n\nDistrict rules (apply to every page):\n${text}\n` : "";
}
const REPOSITORY_LAYOUT = `'
patch_once agent/repository-prompts.js \
  '${view.wikiGoal ? `Repository OpenWiki instructions:\n${view.wikiGoal}\n` : ""}`;' \
  '${view.wikiGoal ? `Repository OpenWiki instructions:\n${view.wikiGoal}\n` : ""}${psdInstructions()}`;'
patch_once agent/repository-prompts.js \
  'Page-specific global instructions:\n${formatList(job.instructions)}' \
  'Page-specific global instructions:\n${formatList(job.instructions)}${psdInstructions()}'

# 7. openwiki 0.9.0 rejects a whole submit_plan when any planned page, related
# page or deletion has a reserved file name (index.md, log.md, instructions.md;
# RESERVED_WIKI_FILES), although it writes directory indexes itself after the
# run. The planner resubmits and runs into the 5-call cap: psd-dev-standards
# run 49242572318 (2026-12-14) logged "Invalid or reserved OpenWiki page path:
# /openwiki/testing/index.md", then "'submit_plan' tool call limit reached".
# Drop those entries, log each one, and keep the rest of the plan. Only plans
# upstream rejects change: any other invalid path still rejects the plan.
# check-plan.mjs checks this against the real package (openwiki-smoke.yml).
patch_once generation/page-jobs.js \
  'import { RepositoryRunError } from "./errors.js";' \
  'import { RepositoryRunError } from "./errors.js";
import { RESERVED_WIKI_FILES } from "../claims/brains/code/paths.js";
// PSD401 patch #7: drop plan entries with a reserved file name, logged,
// instead of rejecting the plan; openwiki writes directory indexes itself.
function psdReservedPlanPath(value, what) {
    const name = path.posix.basename(String(value).trim().replace(/\\/gu, "/")).toLowerCase();
    if (!RESERVED_WIKI_FILES.has(name))
        return false;
    process.stderr.write(`openwiki: dropped ${value} from the plan (${what}, reserved file name)\n`);
    return true;
}'
patch_once generation/page-jobs.js \
  '    const pages = proposed.pages.map(normalizePlanPage);' \
  '    const pages = proposed.pages.filter((page) => !psdReservedPlanPath(page.path, "page")).map(normalizePlanPage);'
patch_once generation/page-jobs.js \
  '    const deletePages = uniqueSorted((proposed.deletePages ?? []).map(normalizePlanPagePath));' \
  '    const deletePages = uniqueSorted((proposed.deletePages ?? []).filter((page) => !psdReservedPlanPath(page, "deletion")).map(normalizePlanPagePath));'
patch_once generation/page-jobs.js \
  '        relatedPages: uniqueSorted((page.relatedPages ?? []).map(normalizePlanPagePath)),' \
  '        relatedPages: uniqueSorted((page.relatedPages ?? []).filter((related) => !psdReservedPlanPath(related, `related page of ${canonicalPath}`)).map(normalizePlanPagePath)),'

echo "openwiki patched: #871 ENOENT restore; #890 planner cap after an accepted plan; page-failure, rejection and progress logging; district rules in planner and page prompts; reserved plan pages dropped"
