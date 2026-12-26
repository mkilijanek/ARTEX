// Tests for the UX benchmark harness (issue #288, UX-025): fixture determinism, oracle, missing metrics,
// incompatible environments and report recomputation. The bundle budget itself runs after build:static
// (npm run bench:bundle), because it needs web/out; its comparison logic is tested here.
import { compare } from "../../scripts/bundle-size.mjs";
import { FIXTURE_VERSION, fingerprint, makeDataset } from "./ux-bench/fixtures.mjs";
import { expectedExportCsv, JOURNEYS, judge } from "./ux-bench/journeys.mjs";
import {
  aggregate,
  buildReport,
  incompatibilities,
  quantile,
  SCHEMA,
  validateRaw,
  verifyReport,
} from "./ux-bench/metrics.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const manifest = (over = {}) => ({
  sourceSha: "abc",
  node: "v22",
  os: "linux",
  cpu: "cpu-x",
  ramBytes: 8e9,
  browser: null,
  viewport: null,
  role: "analyst",
  fixtureVersion: FIXTURE_VERSION,
  seed: 42,
  size: "small",
  ...over,
});
const sample = (over = {}) => ({
  journey: "find-known-finding",
  run: 0,
  phase: "measure",
  ok: true,
  durationMs: 10,
  interactions: 3,
  requests: null,
  payloadBytes: null,
  heapBytes: null,
  longTasks: null,
  ...over,
});

test("fixtures are deterministic and pinned", () => {
  assert.equal(
    fingerprint(makeDataset(42, "small")),
    "cae4594ceb16a94648fc138ed6555378510c59e92d42d12e71b4cf41fbab29be",
  );
  assert.equal(fingerprint(makeDataset(42, "small")), fingerprint(makeDataset(42, "small")));
  assert.notEqual(fingerprint(makeDataset(43, "small")), fingerprint(makeDataset(42, "small")));
});

test("full dataset has the specified shape and pinned fingerprint", () => {
  const ds = makeDataset(42, "full");
  assert.equal(ds.findings.length, 10_000);
  assert.equal(ds.traffic.length, 100_000);
  assert.equal(fingerprint(ds), "58b9703d6223a6057527db0ef070a9f6c4252c82a6f56e0ec2aec6ae33957b87");
  assert.equal(ds.findings.filter((f) => f.id === ds.oracle.knownFindingId).length, 1);
});

test("nearest-rank quantiles, empty and single sample", () => {
  assert.equal(quantile([], 0.5), null);
  assert.equal(quantile([7], 0.95), 7);
  assert.equal(quantile([1, 2, 3, 4], 0.5), 2);
  assert.equal(quantile([1, 2, 3, 4], 0.95), 4);
  assert.equal(quantile([null, 5, undefined], 0.5), 5);
  assert.throws(() => quantile([1], 0), /p must be/);
});

test("oracle: a wrong outcome fails, even when fast", () => {
  const ds = makeDataset(42, "small");
  assert.equal(judge("find-known-finding", { findingId: ds.oracle.knownFindingId }, ds).ok, true);
  assert.equal(judge("find-known-finding", { findingId: "F-000001x" }, ds).ok, false);
  assert.equal(judge("triage-20", { decisions: { ...ds.oracle.triage } }, ds).ok, true);
  const wrong = { ...ds.oracle.triage };
  const first = Object.keys(wrong)[0];
  wrong[first] = wrong[first] === "confirmed" ? "false_positive" : "confirmed";
  assert.equal(judge("triage-20", { decisions: wrong }, ds).ok, false);
  assert.equal(judge("triage-20", { decisions: {} }, ds).ok, false);
  assert.equal(judge("export-exact", { csv: expectedExportCsv(ds) }, ds).ok, true);
  assert.equal(judge("export-exact", { csv: expectedExportCsv(ds).slice(0, -2) }, ds).ok, false);
  assert.equal(judge("create-task-review-scope-no-start", { taskState: "running" }, ds).ok, false);
  assert.equal(judge("reconnect", { outcome: "expected" }, ds).ok, false); // no oracle yet, never passes silently
  assert.throws(() => judge("nope", {}, ds), /unknown journey/);
  assert.equal(JOURNEYS.length, 10);
});

test("missing metric stays null and failures are counted but excluded from values", () => {
  const raw = {
    schema: SCHEMA,
    manifest: manifest(),
    samples: [
      sample({ durationMs: 10 }),
      sample({ durationMs: 30 }),
      sample({ ok: false, durationMs: 9999 }),
      sample({ phase: "warmup", durationMs: 5000 }),
    ],
  };
  const a = aggregate(raw)["find-known-finding"];
  assert.equal(a.n, 3);
  assert.equal(a.failures, 1);
  assert.equal(a.metrics.durationMs.p50, 10);
  assert.equal(a.metrics.durationMs.p95, null); // n too small for a meaningful p95
  assert.equal(a.metrics.requests.p50, null);
  assert.equal(a.metrics.requests.known, 0);
});

test("a sample or manifest with an absent metric key is rejected, not read as zero", () => {
  const s = sample();
  delete s.heapBytes;
  assert.throws(() => validateRaw({ schema: SCHEMA, manifest: manifest(), samples: [s] }), /heapBytes is missing/);
  const m = manifest();
  delete m.cpu;
  assert.throws(() => validateRaw({ schema: SCHEMA, manifest: m, samples: [] }), /manifest.cpu is missing/);
  assert.throws(() => validateRaw({ schema: "other", manifest: manifest(), samples: [] }), /schema/);
});

test("incompatible environments are detected", () => {
  const a = { manifest: manifest() };
  assert.deepEqual(incompatibilities(a, { manifest: manifest({ sourceSha: "def" }) }), []);
  assert.deepEqual(incompatibilities(a, { manifest: manifest({ cpu: "cpu-y", role: "admin" }) }), ["cpu", "role"]);
  assert.deepEqual(incompatibilities(a, { manifest: manifest({ seed: 1 }) }), ["seed"]);
});

test("report recomputation matches, and a tampered report is rejected", () => {
  const raw = {
    schema: SCHEMA,
    manifest: manifest(),
    samples: Array.from({ length: 25 }, (_, i) => sample({ run: i, durationMs: i + 1 })),
  };
  const report = buildReport(raw);
  assert.equal(report.aggregates["find-known-finding"].metrics.durationMs.p95, 24);
  assert.equal(verifyReport(report, raw), true);
  const bad = structuredClone(report);
  bad.aggregates["find-known-finding"].metrics.durationMs.p50 = 1;
  assert.throws(() => verifyReport(bad, raw), /does not match/);
});

test("bundle budget comparison: growth beyond tolerance, missing and new routes fail", () => {
  const base = { totalJsGzip: 1000, totalCssGzip: 100, routeFirstLoadGzip: { "/a": 500, "/b": 600 } };
  assert.deepEqual(compare(base, structuredClone(base)), []);
  assert.deepEqual(compare(base, { ...base, totalJsGzip: 1049, routeFirstLoadGzip: { "/a": 524, "/b": 600 } }), []);
  assert.equal(compare(base, { ...base, totalJsGzip: 1051 }).length, 1);
  assert.equal(compare(base, { ...base, routeFirstLoadGzip: { "/a": 500 } }).length, 1);
  assert.equal(compare(base, { ...base, routeFirstLoadGzip: { "/a": 500, "/b": 600, "/c": 1 } }).length, 1);
});
