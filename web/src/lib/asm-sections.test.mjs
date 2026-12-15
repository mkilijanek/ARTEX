import { canViewPath } from "./access.ts";
import { asmSectionLinks } from "./asm-sections.ts";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";

// ASM section links (#514), checked against the app's real routes (a page.tsx under src/app/(main)) and the route
// guard (canViewPath: System pages are for the administrator role; the server's 403 is the control behind it).

const run = (id, status, complete) => ({
  id,
  schedule_id: 9001,
  task_id: null,
  conversation_id: null,
  status,
  started_at: "2026-12-01T02:00:00Z",
  finished_at: "2026-12-01T03:00:00Z",
  window_end: null,
  complete,
  owned_prefixes: null,
  counters: null,
  stop_reason: "",
  out_of_window: false,
  out_of_window_by: "",
});

const pathOf = (href) => (typeof href === "string" ? href : href.pathname);
const routeFile = (p) => new URL(`../app/(main)${p}/page.tsx`, import.meta.url);

test("every section links an existing route, keeps its old URL and is an administrator page", () => {
  const links = asmSectionLinks(9001, [run(13, "partial", false), run(12, "complete", true), run(11, "failed", false)]);
  const by = Object.fromEntries(links.map((l) => [l.key, l]));
  assert.deepEqual(by.schedules.href, "/system/asm");
  assert.deepEqual(by.runs.href, { pathname: "/system/asm", query: { schedule: "9001" } });
  assert.deepEqual(by.inventory.href, { pathname: "/system/asm/apis", query: { schedule: "9001" } });
  assert.deepEqual(by.changes.href, { pathname: "/system/asm/changes", query: { schedule: "9001" } });
  for (const l of links) {
    assert.ok(l.href, l.key);
    const p = pathOf(l.href);
    assert.ok(existsSync(routeFile(p)), `${l.key}: no route for ${p}`);
    assert.equal(canViewPath(p, "admin"), true, p);
    assert.equal(canViewPath(p, "analyst"), false, p);
    assert.equal(canViewPath(p, null), false, p);
  }
});

test("coverage says last complete baseline, and the latest partial run's coverage stays reachable", () => {
  const links = asmSectionLinks(9001, [run(13, "partial", false), run(12, "complete", true), run(11, "failed", false)]);
  const cov = links.find((l) => l.key === "coverage");
  assert.equal(cov.label, "Coverage: last complete baseline (run #12)");
  assert.deepEqual(cov.href, { pathname: "/system/asm/run", query: { id: "12" }, hash: "coverage" });
  const latest = links.find((l) => l.key === "latest-coverage");
  assert.equal(latest.label, "Coverage of the latest run #13 (partial, not a baseline)");
  assert.deepEqual(latest.href, { pathname: "/system/asm/run", query: { id: "13" }, hash: "coverage" });

  // The latest run is the baseline: one coverage link.
  const one = asmSectionLinks(9001, [run(12, "complete", true)]);
  assert.equal(one.filter((l) => l.key.endsWith("coverage")).length, 1);
  // No baseline: the latest run's coverage is still linked, and the missing baseline is worded by what was loaded.
  const none = asmSectionLinks(9001, [run(13, "partial", false)]);
  assert.equal(none.find((l) => l.key === "coverage").href, null);
  assert.equal(none.find((l) => l.key === "coverage").note, "None of the 1 run of this schedule.");
  assert.ok(none.find((l) => l.key === "latest-coverage").href);
  // An active or skipped latest run has no coverage yet: no link to it.
  for (const st of ["running", "queued", "skipped_window", "skipped_overlap"])
    assert.equal(
      asmSectionLinks(9001, [run(14, st, false), run(12, "complete", true)]).some((l) => l.key === "latest-coverage"),
      false,
      st,
    );
});

test("coverage is unknown while loading or when the runs cannot be read, never none", () => {
  assert.equal(asmSectionLinks(9001, null).find((l) => l.key === "coverage").note, "loading");
  assert.equal(asmSectionLinks(9001, "error").find((l) => l.key === "coverage").note, "runs not available");
  assert.equal(asmSectionLinks(9001, "error").length, 5);
});

test("no link for an invalid schedule id, and no section that implies unsupported modes", () => {
  for (const bad of [0, -1, 1.5, Number.NaN]) assert.equal(asmSectionLinks(bad, []), null);
  const labels = asmSectionLinks(9001, [run(13, "partial", false), run(12, "complete", true)])
    .map((l) => l.label)
    .join(" ");
  assert.doesNotMatch(labels, /exposure|vulnerab|mode [bc]\b/i);
});
