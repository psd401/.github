// Builds plans through the patched openwiki createRepositoryPlan and checks
// patch.sh #7: a planned page, related page or deletion whose file name is
// reserved (index.md, log.md, instructions.md) is dropped and logged, the rest
// of the plan is kept, and any other invalid path still rejects the plan.
// Usage: node check-plan.mjs <openwiki dist dir>
import { pathToFileURL } from "node:url";

const [dist] = process.argv.slice(2);
if (!dist) {
  console.error("usage: check-plan.mjs <openwiki dist dir>");
  process.exit(2);
}
const { createRepositoryPlan } = await import(
  pathToFileURL(`${dist}/generation/page-jobs.js`).href
);

const page = (path, relatedPages = []) => ({ path, title: "Page", purpose: "check", relatedPages });

// Builds a plan and returns it with what openwiki wrote to stderr meanwhile.
function plan(mode, proposed) {
  const logged = [];
  const write = process.stderr.write;
  process.stderr.write = (chunk) => {
    logged.push(String(chunk));
    return true;
  };
  try {
    return { result: createRepositoryPlan(mode, proposed, [], []), logged };
  } finally {
    process.stderr.write = write;
  }
}

function equal(actual, expected, what) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
  }
}

function loggedEach(logged, paths) {
  for (const dropped of paths) {
    if (!logged.some((line) => line.includes(dropped))) throw new Error(`no log line for ${dropped}`);
  }
}

const checks = {
  // psd-dev-standards run 49242572318 (2026-12-14): the planner proposed
  // /openwiki/testing/index.md and the whole plan was rejected.
  "update plan: reserved pages, related pages and deletions dropped and logged": () => {
    const { result, logged } = plan("update", {
      pages: [
        page("/openwiki/testing/index.md"),
        page("/openwiki/testing/overview.md", ["/openwiki/testing/index.md", "openwiki/LOG.md", "/openwiki/quickstart.md"]),
        page("testing/Instructions.md"),
      ],
      deletePages: ["/openwiki/old/index.md", "/openwiki/old/notes.md"],
    });
    equal(result.pages.map((p) => p.path), ["/openwiki/testing/overview.md"], "pages");
    equal(result.pages[0].relatedPages, ["/openwiki/quickstart.md"], "related pages");
    equal(result.deletePages, ["/openwiki/old/notes.md"], "deletions");
    loggedEach(logged, ["/openwiki/testing/index.md", "openwiki/LOG.md", "testing/Instructions.md", "/openwiki/old/index.md"]);
  },
  "init plan: reserved page dropped, quickstart kept": () => {
    const { result, logged } = plan("init", {
      pages: [page("/openwiki/index.md"), page("/openwiki/quickstart.md")],
    });
    equal(result.pages.map((p) => p.path), ["/openwiki/quickstart.md"], "pages");
    loggedEach(logged, ["/openwiki/index.md"]);
  },
};
// Only reserved file names are dropped: anything else upstream rejects still
// rejects the plan, so the planner is told to correct it.
for (const bad of ["/openwiki/testing/_draft.md", "/docs/testing.txt", "/openwiki/../outside.md"]) {
  checks[`still rejected: ${bad}`] = () => {
    let error;
    try {
      plan("update", { pages: [page(bad)] });
    } catch (caught) {
      error = caught;
    }
    if (error?.code !== "invalid_input") {
      throw new Error(`expected an invalid_input rejection, got ${error ? (error.code ?? error.message) : "an accepted plan"}`);
    }
  };
}

let failed = false;
for (const [name, check] of Object.entries(checks)) {
  try {
    check();
    console.log(`ok   ${name}`);
  } catch (error) {
    failed = true;
    console.log(`FAIL ${name}: ${error?.message ?? error}`);
  }
}
if (failed) {
  console.error("::error::check-plan: reserved plan pages were not dropped as expected; re-check tools/openwiki/patch.sh #7");
  process.exit(1);
}
