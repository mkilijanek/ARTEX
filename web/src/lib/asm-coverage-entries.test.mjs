// Tests of the per-run coverage entries view (#282 on coverage.json of #379/#444): the entries parser, grouping by
// outcome in the server's precedence order, the check/outcome filter, unknown tokens and the truncation notice, plus the
// synthetic coverage.json files of the mock runs (lib/mock/asm.ts).
import {
  ASM_COVERAGE_OUTCOMES,
  COVERAGE_UNKNOWN_OUTCOME,
  coverageChecks,
  coverageDetailLabel,
  coverageEntriesNotice,
  coverageOutcomeLabel,
  filterCoverageEntries,
  groupCoverageEntries,
  parseCoverage,
} from "./asm.ts";
import { mockASMArtifact } from "./mock/asm.ts";
import assert from "node:assert/strict";
import test from "node:test";

const entry = (check, target, outcome, extra = {}) => ({
  check,
  target,
  outcome,
  observed: false,
  attempts_truncated: 0,
  ...extra,
});
const doc = (entries, extra = {}) =>
  JSON.stringify({
    schema: "asm-coverage/1",
    run_id: 7,
    coverage_version: 1,
    available: true,
    coverage_error: "",
    entries_total: entries.length,
    attempts_retained: 0,
    attempts_truncated: 0,
    totals: {},
    checks: [],
    truncated: false,
    entries_omitted: 0,
    entries,
    ...extra,
  });

test("parseCoverage reads the entries with their attempts; unreadable entries are counted, never guessed", () => {
  const v = parseCoverage(
    doc([
      entry("asm_port_scan", "192.0.2.10", "failed", {
        detail: "CONNECT",
        observed: true,
        attempts: [
          { seq: 1, outcome: "failed", detail: "CONNECT" },
          { seq: 2, outcome: "ok", evidence: "ev" },
        ],
        attempts_truncated: 3,
      }),
      "junk",
      { check: 5, target: "x" },
      entry("asm_tls", "a".repeat(64), "ok", { evidence: "run-1-x" }),
    ]),
  );
  assert.ok(v);
  assert.equal(v.entries.length, 2);
  assert.equal(v.entriesUnreadable, 2);
  assert.deepEqual(v.entries[0], {
    check: "asm_port_scan",
    target: "192.0.2.10",
    outcome: "failed",
    detail: "CONNECT",
    evidence: "",
    observed: true,
    attempts: [
      { seq: 1, outcome: "failed", detail: "CONNECT" },
      { seq: 2, outcome: "ok", detail: "" },
    ],
    attemptsTruncated: 3,
  });
  assert.equal(v.entries[1].evidence, "run-1-x");
  // No entries list (an older file): an empty list. A list that is not an array: not this document.
  assert.deepEqual(parseCoverage(doc([], { entries: undefined })).entries, []);
  assert.equal(parseCoverage(doc([], { entries: "x" })), null);
  // An unavailable manifest lists nothing.
  assert.deepEqual(
    parseCoverage(doc([entry("c", "t", "ok")], { available: false, coverage_error: "coverage_missing" })).entries,
    [],
  );
});

test("unknown outcome and detail tokens are shown as unknown <token>, never mapped", () => {
  for (const o of ASM_COVERAGE_OUTCOMES) assert.equal(coverageOutcomeLabel(o), o);
  assert.equal(coverageOutcomeLabel("filtered"), "unknown filtered");
  assert.equal(coverageOutcomeLabel("OK"), "unknown OK");
  assert.equal(coverageOutcomeLabel(""), "unknown (none)");
  assert.equal(coverageDetailLabel(""), "-");
  assert.equal(coverageDetailLabel("WINDOW_CLOSED"), "WINDOW_CLOSED");
  assert.equal(coverageDetailLabel("breaker:consecutive_5xx"), "breaker:consecutive_5xx");
  assert.equal(coverageDetailLabel("<b>x</b>"), "unknown <b>x</b>");
  assert.equal(coverageDetailLabel("two words"), "unknown two words");
  assert.equal(coverageDetailLabel("x".repeat(65)), `unknown ${"x".repeat(65)}`);
});

const sample = [
  entry("asm_dns_query", "a.example.test", "ok"),
  entry("asm_port_scan", "192.0.2.1", "empty"),
  entry("asm_port_scan", "192.0.2.2", "failed"),
  entry("asm_port_scan", "192.0.2.3", "brand_new"),
  entry("asm_tls", "b.example.test", "failed"),
  entry("asm_tls", "c.example.test", "not_run"),
].map((e) => parseCoverage(doc([e])).entries[0]);

test("groupCoverageEntries: precedence order, unknown outcomes last, the file's order within a group", () => {
  const g = groupCoverageEntries(sample);
  assert.deepEqual(
    g.map((x) => [x.outcome, x.label, x.total, x.entries.map((e) => e.target)]),
    [
      ["failed", "failed", 2, ["192.0.2.2", "b.example.test"]],
      ["ok", "ok", 1, ["a.example.test"]],
      ["empty", "empty", 1, ["192.0.2.1"]],
      ["not_run", "not_run", 1, ["c.example.test"]],
      [COVERAGE_UNKNOWN_OUTCOME, "unknown outcomes", 1, ["192.0.2.3"]],
    ],
  );
});

test("groupCoverageEntries bounds the drawn entries across groups and keeps each group's total", () => {
  const g = groupCoverageEntries(sample, 3);
  assert.deepEqual(
    g.map((x) => [x.outcome, x.entries.length, x.total]),
    [
      ["failed", 2, 2],
      ["ok", 1, 1],
      ["empty", 0, 1],
      ["not_run", 0, 1],
      [COVERAGE_UNKNOWN_OUTCOME, 0, 1],
    ],
  );
  assert.equal(
    groupCoverageEntries(sample, 0).reduce((n, x) => n + x.entries.length, 0),
    0,
  );
});

test("filterCoverageEntries by check, by outcome, by both, and the unknown group", () => {
  assert.equal(filterCoverageEntries(sample, { check: "", outcome: "" }).length, 6);
  assert.deepEqual(
    filterCoverageEntries(sample, { check: "asm_port_scan", outcome: "" }).map((e) => e.target),
    ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
  );
  assert.deepEqual(
    filterCoverageEntries(sample, { check: "", outcome: "failed" }).map((e) => e.target),
    ["192.0.2.2", "b.example.test"],
  );
  assert.deepEqual(
    filterCoverageEntries(sample, { check: "asm_tls", outcome: "failed" }).map((e) => e.target),
    ["b.example.test"],
  );
  assert.deepEqual(
    filterCoverageEntries(sample, { check: "", outcome: COVERAGE_UNKNOWN_OUTCOME }).map((e) => e.outcome),
    ["brand_new"],
  );
  // An outcome filter never matches an unknown token by similarity.
  assert.equal(filterCoverageEntries(sample, { check: "", outcome: "ok" }).length, 1);
  assert.deepEqual(coverageChecks(sample), ["asm_dns_query", "asm_port_scan", "asm_tls"]);
});

test("coverageEntriesNotice states the file's cut, unreadable entries and the display bound; null when whole", () => {
  const whole = parseCoverage(doc(sample.map((e) => ({ ...e, attempts_truncated: 0 }))));
  assert.equal(coverageEntriesNotice(whole, 6, 6), null);
  assert.match(coverageEntriesNotice(whole, 2, 6), /2 of 6 matching entries are shown/);
  const cut = parseCoverage(
    doc([entry("c", "t", "ok"), 7], { truncated: true, entries_total: 10, entries_omitted: 8 }),
  );
  const n = coverageEntriesNotice(cut, 1, 1);
  assert.match(n, /the file lists 2 of 10 entries: 8 were left out at its size cap/);
  assert.match(n, /1 entries could not be read/);
});

test("mock: run 13 has mixed outcomes; run 12's file is cut and says so; other runs have no file", () => {
  const v13 = parseCoverage(mockASMArtifact(13, "coverage.json"));
  assert.ok(v13?.available && !v13.truncated);
  assert.equal(v13.entries.length, v13.entriesTotal);
  assert.equal(v13.entriesUnreadable, 0);
  assert.deepEqual(
    groupCoverageEntries(v13.entries).map((g) => g.outcome),
    ["failed", "timeout", "interrupted", "out_of_scope", "partial", "ok", "empty", "not_run"],
  );
  assert.ok(v13.entries.every((e) => coverageOutcomeLabel(e.outcome) === e.outcome));
  const v12 = parseCoverage(mockASMArtifact(12, "coverage.json"));
  assert.ok(v12.truncated && v12.entriesOmitted === 3 && v12.entriesTotal === v12.entries.length + 3);
  assert.equal(mockASMArtifact(11, "coverage.json"), undefined);
});
