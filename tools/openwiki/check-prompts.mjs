// Renders the patched openwiki planner and page prompts and checks the
// district rules (patch.sh #6) are in both ("on") or in neither ("off").
// Usage: node check-prompts.mjs <openwiki dist dir> on|off
// "on" reads the rules from OPENWIKI_PSD_INSTRUCTIONS, as openwiki does.
import { pathToFileURL } from "node:url";

const [dist, expect] = process.argv.slice(2);
if (!dist || !["on", "off"].includes(expect)) {
  console.error("usage: check-prompts.mjs <openwiki dist dir> on|off");
  process.exit(2);
}
const { createRepositoryPlannerPrompt, createRepositoryPagePrompt } = await import(
  pathToFileURL(`${dist}/agent/repository-prompts.js`).href
);

const marker = "District rules (apply to every page):";
const rules = process.env.OPENWIKI_PSD_INSTRUCTIONS?.trim() ?? "";
if (expect === "on" && !rules) {
  console.error("::error::check-prompts: expected the rules on, but OPENWIKI_PSD_INSTRUCTIONS is empty");
  process.exit(1);
}

const job = {
  path: "/openwiki/architecture/overview.md",
  title: "Overview",
  purpose: "check",
  mode: "update",
  existing: true,
  seedPaths: [],
  relatedPages: [],
  instructions: [],
  existingClaimCount: 0,
  claimsRequiringAttention: [],
};
const prompts = {
  planner: createRepositoryPlannerPrompt({ mode: "init" }, undefined),
  "planner (update)": createRepositoryPlannerPrompt(
    { mode: "update", pageUpdateWindows: [], claimIssues: [] },
    undefined,
  ),
  page: createRepositoryPagePrompt(job, [], "English"),
};

let failed = false;
for (const [name, prompt] of Object.entries(prompts)) {
  const has = prompt.includes(marker);
  const ok = expect === "on" ? has && prompt.includes(rules) : !has;
  console.log(`${ok ? "ok  " : "FAIL"} ${name} prompt: district rules ${has ? "present" : "absent"}, expected ${expect}`);
  if (!ok) failed = true;
}
if (failed) {
  console.error("::error::check-prompts: the district rules did not reach the openwiki prompts as expected; re-check tools/openwiki/patch.sh #6");
  process.exit(1);
}
