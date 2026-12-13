// The committed UX baseline (issue #288) must stay reproducible: valid raw samples, a report that is exactly the
// recomputation from them, and fixtures that still match the version the baseline was recorded against.

import { FIXTURE_VERSION } from "./ux-bench/fixtures.mjs";
import { buildReport, validateRaw, verifyReport } from "./ux-bench/metrics.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const load = (name) => JSON.parse(readFileSync(fileURLToPath(new URL(`../../bench/${name}`, import.meta.url)), "utf8"));

for (const browser of ["chromium", "firefox"]) {
  const raw = load(`ux-baseline.${browser}.raw.json`);
  const report = load(`ux-baseline.${browser}.report.json`);

  test(`${browser} baseline: raw samples are valid and the report is recomputable`, () => {
    validateRaw(raw);
    assert.equal(verifyReport(report, raw), true);
    assert.deepEqual(report, buildReport(raw));
    assert.ok(raw.manifest.browser.startsWith(browser), "manifest names the browser");
    assert.equal(raw.manifest.fixtureVersion, FIXTURE_VERSION, "fixtures changed: re-record the baseline");
    assert.equal(raw.manifest.size, "full");
    assert.match(raw.manifest.sourceSha, /^[0-9a-f]{40}$/);
  });

  test(`${browser} baseline: every measured sample passed its oracle and warmups are kept apart`, () => {
    const measured = raw.samples.filter((s) => s.phase === "measure");
    assert.ok(measured.length > 0);
    assert.deepEqual(
      measured.filter((s) => !s.ok).map((s) => `${s.journey}#${s.run}`),
      [],
    );
    assert.ok(raw.samples.some((s) => s.phase === "warmup"));
    for (const a of Object.values(report.aggregates)) assert.equal(a.failures, 0);
  });
}

test("chromium baseline has enough samples for p95; firefox, fewer, reports p95 as null", () => {
  for (const a of Object.values(load("ux-baseline.chromium.report.json").aggregates)) {
    assert.ok(a.n >= 20);
    assert.notEqual(a.metrics.durationMs.p95, null);
  }
  for (const a of Object.values(load("ux-baseline.firefox.report.json").aggregates)) {
    assert.equal(a.metrics.durationMs.p95, null);
    // Chromium-only measurements are unknown on Firefox: null, never zero.
    assert.equal(a.metrics.heapBytes.p50, null);
    assert.equal(a.metrics.longTasks.p50, null);
  }
});
