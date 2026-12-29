import {
  ageText,
  artifactPreviewContent,
  authorizationGaps,
  deleteWarning,
  emptyForm,
  enableFailure,
  formatOutcomeCounts,
  formatWhen,
  formFromSchedule,
  formToPayload,
  idHref,
  inventoryProblem,
  outOfWindowLabel,
  parseChanges,
  parseCoverage,
  parseStartRun,
  parseStatuses,
  previewFailure,
  previewText,
  runCounters,
  runDuration,
  runOverview,
  runStatus,
  validateForm,
} from "./asm.ts";
import { parseCron, staleness } from "./asm-cadence.ts";
import {
  aggregateChanges,
  changeStatusLabel,
  changesEmptyText,
  changesRunsNotice,
  changesSummary,
  explorerRuns,
  filterChanges,
  mergeRunChanges,
  runChanges,
  runChangesUnavailable,
} from "./asm-changes.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

function filled() {
  return { ...emptyForm(), name: "Weekly", roeId: "RoE-1", roeApprover: "CISO", roeValidUntil: "2027-01-31" };
}

test("the default form is valid", () => {
  assert.deepEqual(validateForm(filled()), []);
});

test("validateForm reports the fields the server would refuse", () => {
  const f = { ...filled(), name: " ", cron: "* * *", timezone: "Local", windowStart: "5:00", windowEnd: "05:00" };
  const p = validateForm(f).join("\n");
  assert.match(p, /Name is required/);
  assert.match(p, /5 fields/);
  assert.match(p, /IANA/);
  assert.match(p, /HH:MM/);
  assert.match(validateForm({ ...filled(), windowStart: "02:00", windowEnd: "02:00" }).join(), /must differ/);
});

test("validateForm applies the ceilings of asm/limits.go", () => {
  assert.match(validateForm({ ...filled(), rpsPerHost: "11" }).join(), /per host/);
  assert.match(validateForm({ ...filled(), rpsPerHost: "30", rpsGlobal: "20" }).join(), /cannot exceed/);
  assert.match(validateForm({ ...filled(), maxConnsPerHost: "5" }).join(), /Connections/);
  assert.match(validateForm({ ...filled(), maxConnsPerHost: "1.5" }).join(), /Connections/);
  assert.match(validateForm({ ...filled(), stopLatencyFactor: "1" }).join(), /Latency/);
  assert.match(validateForm({ ...filled(), stopWafStatuses: "403, 99" }).join(), /WAF block statuses/);
  assert.match(validateForm({ ...filled(), retentionRuns: "0" }).join(), /Retention/);
  assert.match(validateForm({ ...filled(), retentionRuns: "5", actionsLogRuns: "6" }).join(), /Actions log/);
});

test("the user agent needs a contact", () => {
  assert.match(validateForm({ ...filled(), userAgent: "ASM-agent/1.0" }).join(), /contact/);
  assert.deepEqual(validateForm({ ...filled(), userAgent: "ASM/1 (+https://example.com/asm)" }), []);
});

test("parseStatuses", () => {
  assert.deepEqual(parseStatuses("403, 429 ;503"), [403, 429, 503]);
  for (const bad of ["", "abc", "99", "600", "403,x"]) assert.equal(parseStatuses(bad), null, bad);
});

test("formToPayload sends the scope as a string, never a wordlist, and the end of the valid-until day", () => {
  const body = formToPayload({ ...filled(), cron: "0   2 * * 1" });
  assert.equal(body.cron, "0 2 * * 1");
  assert.equal(typeof body.scope, "string");
  assert.equal(body.roe_valid_until, "2027-01-31T23:59:59Z");
  assert.equal("wordlist" in body, false);
  assert.equal("wordlist_max" in body.limits, false);
  assert.deepEqual(body.limits.stop.waf_block_statuses, [403, 429]);
  assert.equal(body.limits.rps_per_host, 2);
  assert.equal(body.enabled, undefined);
  assert.equal("roe_valid_until" in formToPayload({ ...filled(), roeValidUntil: "" }), false);
});

test("formFromSchedule round-trips a stored schedule", () => {
  const stored = {
    id: 3,
    name: "S",
    enabled: false,
    company_id: null,
    cron: "0 3 * * *",
    timezone: "Europe/Warsaw",
    window_start: "22:00",
    window_end: "04:00",
    scope: { seed_domains: ["a.example"] },
    scope_allow_private: true,
    limits: {
      rps_per_host: 1,
      rps_global: 5,
      max_conns_per_host: 1,
      user_agent: "UA (+a@b.c)",
      top_ports: 100,
      run_max_tool_calls: 10,
      run_max_tokens: 1000,
      stop: { consecutive_5xx: 2, latency_factor: 3, waf_block_statuses: [403], waf_block_count: 2 },
    },
    prompt: "p",
    summary_language: "pl",
    roe_id: "R",
    roe_approver: "A",
    roe_valid_until: "2027-02-01T23:59:59Z",
    retention_runs: 7,
    actions_log_runs: 2,
    inventory_name: "",
    inventory_size: 0,
    last_slot: null,
    created_at: "",
    updated_at: "",
  };
  const f = formFromSchedule(stored);
  assert.equal(f.roeValidUntil, "2027-02-01");
  assert.equal(f.stopWafStatuses, "403");
  assert.match(f.scope, /a\.example/);
  assert.deepEqual(validateForm(f), []);
  const back = formToPayload(f);
  assert.equal(back.limits.top_ports, 100);
  assert.equal(back.retention_runs, 7);
});

test("authorizationGaps lists what blocks a run", () => {
  const now = new Date("2026-12-08T00:00:00Z");
  assert.deepEqual(
    authorizationGaps({ roe_id: "R", roe_approver: "A", roe_valid_until: "2027-01-01T00:00:00Z" }, now),
    [],
  );
  assert.deepEqual(authorizationGaps({ roe_id: "", roe_approver: " ", roe_valid_until: null }, now), [
    "no RoE id",
    "no approver",
    "no valid-until date",
  ]);
  assert.deepEqual(
    authorizationGaps({ roe_id: "R", roe_approver: "A", roe_valid_until: "2026-12-01T00:00:00Z" }, now),
    ["authorisation expired"],
  );
});

test("enableFailure treats the scheduler 409 as a notice and passes other errors through", () => {
  const msg =
    "a schedule cannot be enabled yet: the ASM scheduler is not available in this build, schedules stay disabled";
  assert.equal(enableFailure(msg).kind, "scheduler_unavailable");
  assert.match(enableFailure(msg).message, /stays disabled/);
  assert.deepEqual(enableFailure("name already taken"), { kind: "other", message: "name already taken" });
});

test("enableFailure classifies the authorisation refusal", () => {
  const f = enableFailure("the schedule cannot be enabled without authorisation: the schedule has no RoE id");
  assert.equal(f.kind, "authorization");
  assert.match(f.message, /no RoE id/);
});

test("deleteWarning names the cascade and blocks on an active run", () => {
  const idle = deleteWarning("complete");
  assert.equal(idle.blocked, false);
  assert.match(idle.text, /all its runs and their stored files/);
  assert.match(idle.text, /baseline/);
  assert.equal(deleteWarning(null).blocked, false);
  assert.equal(deleteWarning("running").blocked, true);
  assert.equal(deleteWarning("queued").blocked, true);
  assert.match(deleteWarning("running").text, /active run/);
});

test("parseStartRun reads the confirmation request and the overlap", () => {
  const needs = parseStartRun(409, { error: "outside the run window", needs_confirmation: "confirm_out_of_window" });
  assert.equal(needs.ok, false);
  assert.equal(needs.needsConfirmation, true);
  const overlap = parseStartRun(409, { error: "a run is active", active_run_id: 12 });
  assert.equal(overlap.needsConfirmation, false);
  assert.equal(overlap.activeRunId, 12);
  const ok = parseStartRun(202, { id: 5, status: "running" });
  assert.equal(ok.ok, true);
  assert.equal(ok.run.id, 5);
  assert.equal(parseStartRun(500, null).error, "HTTP 500");
});

test("run helpers", () => {
  assert.equal(runStatus("partial").tone, "warn");
  assert.equal(runStatus("weird").label, "weird");
  assert.equal(outOfWindowLabel({ out_of_window: false, out_of_window_by: "" }), "");
  assert.match(outOfWindowLabel({ out_of_window: true, out_of_window_by: "admin" }), /confirmed by admin/);
  assert.equal(runDuration({ started_at: "2026-12-08T00:00:00Z", finished_at: "2026-12-08T01:02:30Z" }), "1h 02m");
  assert.equal(runDuration({ started_at: "2026-12-08T00:00:00Z", finished_at: null }), "");
  const rows = runCounters({ findings: 2, tool_calls: 9, asn_frozen_64500: 1, custom_x: 4 });
  assert.deepEqual(
    rows.map((r) => r.label),
    ["Tool calls", "Findings", "custom x"],
  );
  assert.deepEqual(runCounters(null), []);
});

test("runCounters labels the interrupted and filtered-host counters and still shows unknown keys", () => {
  const rows = runCounters({
    filtered_hosts: 2,
    zz_new_counter: 7,
    interrupted_not_started: 1,
    tool_calls: 9,
    interrupted: 3,
  });
  assert.deepEqual(rows, [
    { label: "Tool calls", value: 9 },
    { label: "Interrupted tool calls", value: 3 },
    { label: "Interrupted before start", value: 1 },
    { label: "Filtered hosts (partial port scan)", value: 2 },
    { label: "zz new counter", value: 7 },
  ]);
  // A zero is still a number and is shown; a non-number value is skipped as before.
  assert.deepEqual(runCounters({ interrupted: 0, filtered_hosts: "2" }), [
    { label: "Interrupted tool calls", value: 0 },
  ]);
});

test("parseChanges renders sections and refuses a cut file", () => {
  const doc = JSON.stringify({
    initial: false,
    complete: true,
    new_assets: ["a.example"],
    removed_assets: [],
    new_findings: [{ id: "1", asset: "a.example", severity: "high", title: "Open admin" }],
    version_changes: [{ asset: "a.example", field: "nginx", from: "1.0", to: "1.1" }],
  });
  const v = parseChanges(doc);
  assert.equal(v.complete, true);
  assert.deepEqual(v.rows.find((r) => r.key === "new_findings").items, ["[high] Open admin (a.example)"]);
  assert.match(v.rows.find((r) => r.key === "version_changes").items[0], /1\.0 -> 1\.1/);
  assert.equal(v.coverageError, "");
  assert.equal(
    v.rows.find((r) => r.key === "unverified"),
    undefined,
  );
  assert.equal(parseChanges(doc.slice(0, 20)), null);
  assert.equal(parseChanges("[]"), null);
});

test("parseChanges shows coverage_missing and the unverified absences (#381)", () => {
  const v = parseChanges(
    JSON.stringify({
      initial: false,
      complete: false,
      removed_assets: [],
      coverage_version: 1,
      coverage_error: "coverage_missing",
      unverified: [
        { kind: "asset", asset: "old.example.test", status: "unverified", reason: "coverage_missing", missed_runs: 1 },
        {
          kind: "port",
          asset: "www.example.test",
          port: 8443,
          proto: "tcp",
          status: "unverified",
          reason: "coverage_missing",
        },
        {
          kind: "finding",
          asset: "www.example.test",
          finding_id: "0123456789abcdef",
          status: "unverified",
          reason: "no_target",
        },
      ],
    }),
  );
  assert.equal(v.coverageError, "coverage_missing");
  assert.deepEqual(v.rows.find((r) => r.key === "unverified").items, [
    "asset old.example.test: unverified coverage_missing",
    "port www.example.test 8443/tcp: unverified coverage_missing",
    "finding www.example.test finding 0123456789ab: unverified no_target",
  ]);
});

test("parseChanges shows the findings pending resolution (#468)", () => {
  const v = parseChanges(
    JSON.stringify({
      initial: false,
      complete: true,
      coverage_version: 1,
      pending_resolution: [{ id: "0123456789abcdef", asset: "www.example.test", missed_runs: 1 }],
      pending_removal: [{ asset: "old.example.test", missed_runs: 1 }],
    }),
  );
  assert.deepEqual(v.rows.find((r) => r.key === "pending_resolution").items, [
    "www.example.test finding 0123456789ab (missed 1 runs)",
  ]);
  assert.deepEqual(v.rows.find((r) => r.key === "pending_removal").items, ["old.example.test (missed 1 runs)"]);
});

test("previewText and inventoryProblem", () => {
  assert.deepEqual(previewText("abcdef", 3), { text: "abc", truncated: true });
  assert.equal(previewText("ab", 3).truncated, false);
  assert.equal(inventoryProblem("host,owner\na.example,x\n"), "");
  assert.equal(inventoryProblem("﻿IP;note\n1.2.3.4;x"), "");
  assert.match(inventoryProblem("name,owner\n"), /host or an ip/);
  assert.match(inventoryProblem(""), /empty/);
});

test("formatWhen shows the schedule's zone, or UTC named, never the browser's", () => {
  const iso = "2026-12-09T12:00:00Z";
  assert.equal(formatWhen(iso, "Europe/Warsaw"), "2026-12-09 13:00:00 +01:00 (Europe/Warsaw)");
  assert.equal(formatWhen("2026-07-09T12:00:00Z", "Europe/Warsaw"), "2026-07-09 14:00:00 +02:00 (Europe/Warsaw)");
  assert.equal(formatWhen(iso, "UTC"), "2026-12-09 12:00:00 +00:00 (UTC)");
  for (const tz of ["", "local", "Not/AZone", null, undefined]) {
    assert.equal(formatWhen(iso, tz), "2026-12-09 12:00:00 +00:00 (UTC)", String(tz));
  }
  assert.equal(formatWhen(null, "UTC"), "-");
  assert.equal(formatWhen(undefined, "Europe/Warsaw"), "-");
  assert.equal(formatWhen("", "Europe/Warsaw"), "-");
  assert.equal(formatWhen("not a date", "UTC"), "not a date");
  assert.equal(formatWhen("not a date", "Europe/Warsaw"), "not a date");
});

// #239 D14: on the autumn fall-back day 02:00-03:00 happens twice in Europe/Warsaw; the offset tells the two apart.
test("formatWhen tells apart the repeated hour of a DST fall-back day by its offset", () => {
  const first = formatWhen("2026-10-25T00:30:00Z", "Europe/Warsaw");
  const second = formatWhen("2026-10-25T01:30:00Z", "Europe/Warsaw");
  assert.equal(first, "2026-10-25 02:30:00 +02:00 (Europe/Warsaw)");
  assert.equal(second, "2026-10-25 02:30:00 +01:00 (Europe/Warsaw)");
  assert.notEqual(first, second);
  assert.equal(formatWhen("2026-10-25T00:59:59Z", "Europe/Warsaw"), "2026-10-25 02:59:59 +02:00 (Europe/Warsaw)");
  assert.equal(formatWhen("2026-10-25T01:00:00Z", "Europe/Warsaw"), "2026-10-25 02:00:00 +01:00 (Europe/Warsaw)");
});

// On the spring-forward day 02:00-03:00 does not exist in Europe/Warsaw: 01:59:59 +01:00 is followed by 03:00:00 +02:00.
test("formatWhen follows the spring-forward gap with the new offset", () => {
  assert.equal(formatWhen("2026-03-29T00:59:59Z", "Europe/Warsaw"), "2026-03-29 01:59:59 +01:00 (Europe/Warsaw)");
  assert.equal(formatWhen("2026-03-29T01:00:00Z", "Europe/Warsaw"), "2026-03-29 03:00:00 +02:00 (Europe/Warsaw)");
  assert.equal(formatWhen("2026-03-29T01:30:00Z", "Europe/Warsaw"), "2026-03-29 03:30:00 +02:00 (Europe/Warsaw)");
});

test("formatWhen shows UTC and zones without DST with their fixed offset", () => {
  for (const iso of ["2026-03-29T01:30:00Z", "2026-10-25T00:30:00Z", "2026-10-25T01:30:00Z"]) {
    assert.equal(formatWhen(iso, "UTC"), `${iso.slice(0, 10)} ${iso.slice(11, 19)} +00:00 (UTC)`);
  }
  assert.equal(formatWhen("2026-10-25T00:30:00Z", "Asia/Kolkata"), "2026-10-25 06:00:00 +05:30 (Asia/Kolkata)");
  assert.equal(formatWhen("2026-07-09T12:00:00Z", "America/Phoenix"), "2026-07-09 05:00:00 -07:00 (America/Phoenix)");
  assert.equal(formatWhen("2026-12-09T12:00:00Z", "America/Phoenix"), "2026-12-09 05:00:00 -07:00 (America/Phoenix)");
  // Sub-second instants keep the whole-minute offset.
  assert.equal(formatWhen("2026-12-09T12:00:00.999Z", "Asia/Kolkata"), "2026-12-09 17:30:00 +05:30 (Asia/Kolkata)");
});

// coverage.json (#379): the counts per outcome, overall and per check, in the fixed outcome order.
const coverageDoc = {
  schema: "asm-coverage/1",
  run_id: 7,
  coverage_version: 1,
  available: true,
  coverage_error: "",
  entries_total: 3,
  attempts_retained: 4,
  attempts_truncated: 0,
  totals: { ok: 1, failed: 1, empty: 1 },
  checks: [
    { check: "dns_resolve", totals: { ok: 1, failed: 1 } },
    { check: "port_scan", totals: { empty: 1 } },
  ],
  truncated: false,
  entries_omitted: 0,
  entries: [],
};

test("parseCoverage reads the counts in the fixed outcome order", () => {
  const v = parseCoverage(JSON.stringify(coverageDoc));
  assert.ok(v);
  assert.equal(v.available, true);
  assert.equal(v.entriesTotal, 3);
  assert.equal(formatOutcomeCounts(v.totals), "failed 1, ok 1, empty 1");
  assert.deepEqual(
    v.checks.map((c) => `${c.check}: ${formatOutcomeCounts(c.counts)}`),
    ["dns_resolve: failed 1, ok 1", "port_scan: empty 1"],
  );
  assert.equal(formatOutcomeCounts([]), "none");
});

test("parseCoverage keeps a truncated document's exact counts and its omitted count", () => {
  const v = parseCoverage(JSON.stringify({ ...coverageDoc, truncated: true, entries_omitted: 2 }));
  assert.ok(v);
  assert.equal(v.truncated, true);
  assert.equal(v.entriesOmitted, 2);
  assert.equal(formatOutcomeCounts(v.totals), "failed 1, ok 1, empty 1");
});

test("parseCoverage reports an unavailable manifest without counts", () => {
  const v = parseCoverage(
    JSON.stringify({
      ...coverageDoc,
      available: false,
      coverage_error: "coverage_missing",
      totals: null,
      checks: null,
    }),
  );
  assert.ok(v);
  assert.equal(v.available, false);
  assert.equal(v.coverageError, "coverage_missing");
  assert.deepEqual(v.totals, []);
  assert.deepEqual(v.checks, []);
});

test("parseCoverage refuses other documents", () => {
  assert.equal(parseCoverage("{"), null); // a cut file
  assert.equal(parseCoverage("[]"), null);
  assert.equal(parseCoverage(JSON.stringify({ ...coverageDoc, schema: "asm-coverage/2" })), null);
  assert.equal(parseCoverage(JSON.stringify({ ...coverageDoc, totals: { ok: -1 } })), null);
  assert.equal(parseCoverage(JSON.stringify({ ...coverageDoc, checks: "x" })), null);
  assert.equal(parseCoverage(JSON.stringify({ ...coverageDoc, entries_total: "3" })), null);
});

function run(id, status, complete, extra = {}) {
  return {
    id,
    schedule_id: 1,
    task_id: null,
    conversation_id: null,
    status,
    started_at: "2026-12-08T02:00:00Z",
    finished_at: "2026-12-08T03:00:00Z",
    window_end: null,
    complete,
    owned_prefixes: null,
    counters: null,
    stop_reason: "",
    out_of_window: false,
    out_of_window_by: "",
    ...extra,
  };
}

test("runOverview keeps the last complete baseline apart from the latest run", () => {
  // Out of order on purpose: the overview sorts by id.
  const o = runOverview([run(11, "complete", true), run(13, "partial", false), run(12, "failed", false)]);
  assert.equal(o.latest.id, 13);
  assert.equal(o.lastComplete.id, 11);
  assert.equal(o.latestIsBaseline, false);
  assert.equal(o.noBaseline, "");
  const same = runOverview([run(5, "complete", true), run(4, "partial", false)]);
  assert.equal(same.latestIsBaseline, true);
});

test("a baseline is the complete flag, never the status alone", () => {
  // A run whose status says complete but that is not a baseline (for example it finished outside its window).
  const o = runOverview([run(3, "complete", false), run(2, "partial", false)]);
  assert.equal(o.lastComplete, null);
  assert.equal(o.noBaseline, "None of the 2 runs of this schedule.");
});

test("no baseline is worded by what was loaded, never as no complete run", () => {
  const full = Array.from({ length: 50 }, (_, i) => run(100 - i, "partial", false));
  assert.equal(runOverview(full).noBaseline, "None in the last 50 runs; older runs are not loaded here.");
  assert.equal(runOverview(full.slice(0, 1)).noBaseline, "None of the 1 run of this schedule.");
  assert.equal(runOverview([]).noBaseline, "No run yet.");
  assert.equal(runOverview([]).latest, null);
  for (const n of [0, 1, 50]) assert.doesNotMatch(runOverview(full.slice(0, n)).noBaseline, /no complete run/i);
});

test("ageText is relative to the given now and never negative", () => {
  const now = Date.parse("2026-12-10T12:00:00Z");
  assert.equal(ageText("2026-12-10T11:59:30Z", now), "just now");
  assert.equal(ageText("2026-12-10T11:59:00Z", now), "1 minute ago");
  assert.equal(ageText("2026-12-10T10:00:00Z", now), "2 hours ago");
  assert.equal(ageText("2026-12-08T12:00:00Z", now), "2 days ago");
  assert.equal(ageText("2026-12-11T12:00:00Z", now), "in the future (clock skew)");
  assert.equal(ageText(null, now), "time unknown");
  assert.equal(ageText("not a time", now), "time unknown");
});

test("idHref links only a positive safe integer id, as a URL object; anything else is text (CodeQL js/xss-through-dom)", () => {
  assert.deepEqual(idHref("/system/asm/run", "id", 13), { pathname: "/system/asm/run", query: { id: "13" } });
  assert.deepEqual(idHref("/function/tasks/detail", "id", Number.MAX_SAFE_INTEGER), {
    pathname: "/function/tasks/detail",
    query: { id: String(Number.MAX_SAFE_INTEGER) },
  });
  for (const bad of [
    0,
    -1,
    1.5,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.MAX_SAFE_INTEGER + 1,
    "13",
    '13"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    null,
    undefined,
    {},
    [13],
  ])
    assert.equal(idHref("/system/asm/run", "id", bad), null, String(bad));
});

// ---- Cross-run change explorer (#513) ----

const xRun = (id, complete, status = complete ? "complete" : "partial") => ({
  id,
  schedule_id: 1,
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

const completeDoc = JSON.stringify({
  initial: false,
  complete: true,
  new_assets: ["a.example.test"],
  removed_assets: ["gone.example.test"],
  closed_ports: [{ asset: "192.0.2.10", port: 8080, proto: "tcp" }],
  version_changes: [{ asset: "a.example.test", port: 443, proto: "tcp", from_version: "1", to_version: "2" }],
  existing_findings: [{ id: "1", asset: "a.example.test", severity: "low", title: "still there" }],
  resolved_findings: [{ id: "2", asset: "192.0.2.10", severity: "medium", title: "Listing" }],
  pending_removal: [{ asset: "old.example.test", missed_runs: 1 }],
  shadow_it_candidates: ["shadow.example.test"],
});

const partialDoc = JSON.stringify({
  initial: false,
  complete: false,
  new_assets: ["b.example.test"],
  removed_assets: [],
  resolved_findings: [],
  coverage_version: 1,
  unverified: [
    { kind: "port", asset: "192.0.2.11", port: 22, proto: "tcp", status: "unverified", reason: "filtered_host" },
    {
      kind: "finding",
      asset: "a.example.test",
      finding_id: "0123456789abcdef",
      status: "unverified",
      reason: "no_target",
    },
  ],
  pending_resolution: [{ id: "0123456789abcdef", asset: "a.example.test", missed_runs: 1 }],
});

test("runChanges maps sections to kinds, skips existing findings and keeps the asset and endpoint", () => {
  const r = runChanges(xRun(12, true), completeDoc);
  assert.equal(r.state, "loaded");
  const by = (section) => r.records.filter((x) => x.section === section);
  assert.equal(by("existing_findings").length, 0);
  assert.equal(by("new_assets")[0].kind, "added");
  assert.equal(by("removed_assets")[0].kind, "removed");
  assert.equal(by("resolved_findings")[0].kind, "removed");
  assert.equal(by("version_changes")[0].kind, "changed");
  assert.equal(by("pending_removal")[0].kind, "unverified");
  assert.equal(by("shadow_it_candidates")[0].kind, "inventory");
  assert.equal(by("closed_ports")[0].asset, "192.0.2.10");
  assert.equal(by("closed_ports")[0].endpoint, "192.0.2.10 8080/tcp");
  assert.equal(by("removed_assets")[0].asset, "gone.example.test");
  assert.ok(r.records.every((x) => x.runId === 12 && x.concluded));
  assert.equal(changeStatusLabel(by("removed_assets")[0]), "removed");
  assert.equal(changeStatusLabel(by("resolved_findings")[0]), "resolved");
});

test("unverified and pending records are never removed or resolved, in any run", () => {
  for (const [doc, run] of [
    [partialDoc, xRun(13, false)],
    [partialDoc, xRun(14, true)],
    [completeDoc, xRun(12, true)],
  ]) {
    for (const rec of runChanges(run, doc).records) {
      if (!["unverified", "pending_removal", "pending_resolution"].includes(rec.section)) continue;
      assert.equal(rec.kind, "unverified", rec.section);
      const label = changeStatusLabel(rec);
      assert.doesNotMatch(label, /^(removed|resolved)$/, label);
      assert.match(label, /not (resolved|removed)/, label);
    }
  }
  // A removal listed by a diff that is not complete, or by a run that is not a baseline, is not concluded.
  const odd = JSON.stringify({ complete: false, removed_assets: ["x.example.test"] });
  const rec = runChanges(xRun(15, false), odd).records[0];
  assert.equal(rec.concluded, false);
  assert.match(changeStatusLabel(rec), /not concluded/);
  const failedClosed = JSON.stringify({
    complete: true,
    coverage_error: "coverage_missing",
    resolved_findings: [{ id: "9", asset: "y", severity: "low", title: "t" }],
  });
  assert.match(changeStatusLabel(runChanges(xRun(16, true), failedClosed).records[0]), /not concluded/);
});

test("a cut or foreign changes.json is unreadable and an unfetched one unavailable, never empty", () => {
  const cut = runChanges(xRun(12, true), completeDoc.slice(0, 40), true);
  assert.equal(cut.state, "unreadable");
  assert.equal(cut.storedTruncated, true);
  assert.equal(runChanges(xRun(12, true), "[]").state, "unreadable");
  const missing = runChangesUnavailable(xRun(11, false, "failed"), "not found");
  assert.equal(missing.state, "unavailable");
  assert.match(missing.error, /not stored for this run/);
  assert.equal(runChangesUnavailable(xRun(17, false, "running"), "").state, "not_applicable");
  assert.equal(runChangesUnavailable(xRun(18, false, "skipped_window"), "").state, "not_applicable");
});

test("aggregateChanges orders newest run first, then by section, and filterChanges applies every filter", () => {
  const runs = [runChanges(xRun(12, true), completeDoc), runChanges(xRun(13, false), partialDoc)];
  const all = aggregateChanges(runs);
  assert.deepEqual(
    all.map((r) => `${r.runId} ${r.section}`),
    [
      "13 new_assets",
      "13 pending_resolution",
      "13 unverified",
      "13 unverified",
      "12 new_assets",
      "12 removed_assets",
      "12 pending_removal",
      "12 closed_ports",
      "12 version_changes",
      "12 resolved_findings",
      "12 shadow_it_candidates",
    ],
  );
  // The same records whatever order the runs were loaded in.
  assert.deepEqual(aggregateChanges([...runs].reverse()), all);
  const f = { kind: "", asset: "", fromRun: 0, toRun: 0 };
  assert.equal(filterChanges(all, f).length, all.length);
  assert.deepEqual(
    filterChanges(all, { ...f, kind: "removed" }).map((r) => r.section),
    ["removed_assets", "closed_ports", "resolved_findings"],
  );
  assert.ok(filterChanges(all, { ...f, kind: "unverified" }).every((r) => r.kind === "unverified"));
  assert.deepEqual(
    filterChanges(all, { ...f, asset: "192.0.2.1" }).map((r) => `${r.runId} ${r.section}`),
    ["13 unverified", "12 closed_ports", "12 resolved_findings"],
  );
  assert.equal(filterChanges(all, { ...f, asset: "8080/TCP" }).length, 1);
  // Plain text, never a pattern.
  assert.equal(filterChanges(all, { ...f, asset: ".*" }).length, 0);
  assert.ok(filterChanges(all, { ...f, fromRun: 13 }).every((r) => r.runId === 13));
  assert.ok(filterChanges(all, { ...f, toRun: 12 }).every((r) => r.runId === 12));
  assert.equal(filterChanges(all, { ...f, fromRun: 13, toRun: 12 }).length, 0);
});

// The explorer is a projection of the server's changes.json (asm/testdata/diff_legacy_golden.json holds documents the
// Go diff wrote): every record of a listed section appears once, nothing is added, existing findings are left out.
test("runChanges projects the server's legacy changes.json documents one to one", () => {
  const golden = JSON.parse(
    readFileSync(new URL("../../../asm/testdata/diff_legacy_golden.json", import.meta.url), "utf8"),
  );
  assert.ok(golden.length > 0);
  for (const { name, changes } of golden) {
    const r = runChanges(xRun(40, changes.complete === true), JSON.stringify(changes));
    assert.equal(r.state, "loaded", name);
    let want = 0;
    for (const [k, v] of Object.entries(changes))
      if (Array.isArray(v) && k !== "existing_findings" && k !== "unverified" && k !== "pending_resolution")
        want += v.length;
    want += (changes.unverified ?? []).length + (changes.pending_resolution ?? []).length;
    assert.equal(r.records.length, want, name);
    assert.ok(!r.records.some((x) => x.section === "existing_findings"), name);
    assert.equal(new Set(r.records.map((x) => x.key)).size, r.records.length, name);
    // A legacy document has no coverage_version: nothing unverified is invented.
    assert.equal(r.coverageError, "", name);
  }
});

test("record keys are stable and unique across runs and reloads", () => {
  const a = runChanges(xRun(12, true), completeDoc).records.map((x) => x.key);
  const b = runChanges(xRun(12, true), completeDoc).records.map((x) => x.key);
  assert.deepEqual(a, b);
  const all = aggregateChanges([runChanges(xRun(12, true), completeDoc), runChanges(xRun(13, false), partialDoc)]);
  assert.equal(new Set(all.map((x) => x.key)).size, all.length);
  for (const rec of all) assert.ok(rec.key.startsWith(`${rec.runId}:${rec.section}:`), rec.key);
});

test("a partial run's positive changes are listed as added, its absences are never concluded", () => {
  const r = runChanges(xRun(13, false), partialDoc);
  const added = r.records.filter((x) => x.kind === "added");
  assert.ok(added.length > 0);
  for (const x of added) {
    assert.equal(changeStatusLabel(x), "added");
    assert.equal(x.runId, 13); // its run and coverage links are built from this id
  }
  assert.ok(r.records.every((x) => !x.concluded));
  assert.equal(filterChanges(r.records, { kind: "removed", asset: "", fromRun: 0, toRun: 0 }).length, 0);
});

test("a cut, malformed or missing changes.json is unknown, never zero changes", () => {
  // Cut at the size cap but still parseable: the server's flag wins.
  assert.equal(
    runChanges(xRun(12, true), JSON.stringify({ complete: true, new_assets: [] }), true).state,
    "unreadable",
  );
  // A known section that is not a list, or a complete flag that is not a boolean.
  assert.equal(
    runChanges(xRun(12, true), JSON.stringify({ complete: true, new_assets: [], removed_assets: {} })).state,
    "unreadable",
  );
  assert.equal(runChanges(xRun(12, true), JSON.stringify({ complete: "yes", new_assets: [] })).state, "unreadable");
  // The server's 404 (never stored, or the run removed by retention) is worded as such.
  const gone = runChangesUnavailable(xRun(11, false, "failed"), "not found");
  assert.equal(gone.state, "unavailable");
  assert.match(gone.error, /retention/);
  assert.equal(runChangesUnavailable(xRun(11, false, "failed"), "boom: 500").error, "boom: 500");

  const empty = runChanges(xRun(12, true), JSON.stringify({ complete: true, new_assets: [], removed_assets: [] }));
  assert.equal(empty.state, "loaded");
  const readOnly = changesSummary([empty]);
  assert.deepEqual(readOnly, { read: 1, readEmpty: 1, unknown: 0, noDiff: 0 });
  assert.match(changesEmptyText(0, readOnly), /recorded no change/);
  assert.doesNotMatch(changesEmptyText(0, readOnly), /unknown/);
  const mixed = changesSummary([empty, gone, runChangesUnavailable(xRun(17, false, "running"), "")]);
  assert.deepEqual(mixed, { read: 1, readEmpty: 1, unknown: 1, noDiff: 1 });
  assert.match(changesEmptyText(0, mixed), /1 run are unknown .*not zero/);
  const none = changesSummary([gone]);
  assert.match(changesEmptyText(0, none), /^No changes\.json was read\. .*unknown/);
  assert.equal(changesEmptyText(5, mixed), "No change record matches the filters.");
});

test("explorerRuns keeps only the schedule's runs, once each, newest first, within the history bound", () => {
  const own = (id) => ({ ...xRun(id, true), schedule_id: 7 });
  const other = { ...xRun(99, true), schedule_id: 8 };
  const r = explorerRuns([own(3), other, own(5), own(3), own(4)], 7, 50);
  assert.deepEqual(
    r.runs.map((x) => x.id),
    [5, 4, 3],
  );
  assert.equal(r.foreign, 1);
  const many = Array.from({ length: 60 }, (_, i) => own(i + 1));
  const capped = explorerRuns(many, 7, 50);
  assert.equal(capped.runs.length, 50);
  assert.equal(capped.runs[0].id, 60);
});

test("mergeRunChanges never adds a run twice or a run of another schedule (stale answer after a switch)", () => {
  const at = (id, sid) => runChanges({ ...xRun(id, true), schedule_id: sid }, completeDoc);
  let loaded = mergeRunChanges([], [at(5, 7), at(4, 7)], 7);
  loaded = mergeRunChanges(loaded, [at(4, 7), at(3, 7)], 7); // a repeated "load more"
  loaded = mergeRunChanges(loaded, [at(9, 8)], 7); // schedule 8's answer arriving late
  assert.deepEqual(
    loaded.map((r) => r.run.id),
    [5, 4, 3],
  );
  const recs = aggregateChanges(loaded);
  assert.equal(new Set(recs.map((x) => x.key)).size, recs.length);
});

test("changesRunsNotice says which runs are not read", () => {
  assert.equal(changesRunsNotice(3, 50, 3), null);
  assert.match(changesRunsNotice(30, 50, 10), /10 of the 30 newest runs/);
  assert.match(changesRunsNotice(50, 50, 50), /older than the 50 newest/);
});

// ---- Stale labelling from the schedule's cadence (#514) ----

const DAY = 86_400_000;
const daily = { cron: "0 2 * * *", timezone: "UTC" };

test("staleness: exactly one cadence period old is not stale, one minute more is stale since lastSeen + period", () => {
  const seen = "2026-12-07T02:10:00Z";
  const t = Date.parse(seen);
  assert.deepEqual(staleness(seen, daily, t), { state: "fresh", periodMs: DAY });
  assert.deepEqual(staleness(seen, daily, t + DAY), { state: "fresh", periodMs: DAY });
  assert.deepEqual(staleness(seen, daily, t + DAY + 60_000), {
    state: "stale",
    since: "2026-12-08T02:10:00.000Z",
    periodMs: DAY,
  });
});

test("staleness: the period is the gap between the slots around the observation (weekday cron, DST gap, zone)", () => {
  // Friday 02:30, weekdays at 02:00: the next slot is Monday, so the period is 3 days.
  const fri = staleness(
    "2026-12-04T02:30:00Z",
    { cron: "0 2 * * 1-5", timezone: "UTC" },
    Date.parse("2026-12-06T12:00:00Z"),
  );
  assert.deepEqual(fri, { state: "fresh", periodMs: 3 * DAY });
  const mon = staleness(
    "2026-12-04T02:30:00Z",
    { cron: "0 2 * * 1-5", timezone: "UTC" },
    Date.parse("2026-12-07T03:00:00Z"),
  );
  assert.equal(mon.state, "stale");
  assert.equal(mon.since, "2026-12-07T02:30:00.000Z");
  // Europe/Warsaw, 02:30 daily: 2026-03-29 02:30 does not exist (spring gap), so the slot after 01:30 local that day is
  // 03-30 02:30 CEST; the period from 03-28 02:30 CET is 47 hours.
  const dst = staleness(
    "2026-03-29T00:30:00Z",
    { cron: "30 2 * * *", timezone: "Europe/Warsaw" },
    Date.parse("2026-03-29T01:00:00Z"),
  );
  assert.deepEqual(dst, { state: "fresh", periodMs: 47 * 3_600_000 });
  // Day-of-week 7 is Sunday; when both day fields are restricted a day matches if either does.
  assert.ok(parseCron("0 2 * * 7").dow.has(0));
  const either = staleness(
    "2026-12-01T03:00:00Z",
    { cron: "0 2 15 * 1", timezone: "UTC" },
    Date.parse("2026-12-01T04:00:00Z"),
  );
  assert.deepEqual(either, { state: "fresh", periodMs: 7 * DAY }); // Mon 11-30 to Mon 12-07
});

test("staleness: anything unreadable stays unknown, never fresh or stale", () => {
  const now = Date.parse("2026-12-10T00:00:00Z");
  const seen = "2026-12-07T02:10:00Z";
  for (const [last, sched, why] of [
    [null, daily, /no observation time/],
    ["", daily, /no observation time/],
    ["yesterday", daily, /unreadable/],
    ["2026-12-11T00:00:00Z", daily, /future/],
    [seen, { cron: "0 2 * *", timezone: "UTC" }, /cron/],
    [seen, { cron: "61 2 * * *", timezone: "UTC" }, /cron/],
    [seen, { cron: "5/10 * * * *", timezone: "UTC" }, /cron/],
    [seen, { cron: "0 2 * * *", timezone: "Mars/Olympus" }, /timezone/],
    [seen, { cron: "0 2 * * *", timezone: "" }, /timezone/],
    [seen, { cron: "0 2 * * *", timezone: "Local" }, /timezone/],
    [seen, { cron: "0 2 30 2 *", timezone: "UTC" }, /no schedule slot/],
  ]) {
    const r = staleness(last, sched, now);
    assert.equal(r.state, "unknown", String(last));
    assert.match(r.reason, why);
  }
});

// #773: what View shows for a run file. Structured JSON is indented; empty, invalid and cut files are named, never a
// blank pane; markup stays a literal string (the page renders it as React text).
test("#773 artifactPreviewContent indents structured JSON", () => {
  const c = artifactPreviewContent("findings.json", '[{"id":"f1","sev":"high","tags":["a","b"],"n":{"x":1}}]');
  assert.equal(c.kind, "json");
  assert.equal(c.cut, false);
  assert.equal(c.text, JSON.stringify([{ id: "f1", sev: "high", tags: ["a", "b"], n: { x: 1 } }], null, 2));
  assert.match(c.text, /\n {4}"id": "f1"/);
  assert.deepEqual(artifactPreviewContent("assets.json", "[]"), { kind: "json", text: "[]", cut: false });
});

test("#773 artifactPreviewContent names an empty file instead of a blank pane", () => {
  for (const name of ["assets.json", "findings.json", "actions.log", "summary.md"]) {
    assert.deepEqual(artifactPreviewContent(name, ""), { kind: "empty" });
    assert.deepEqual(artifactPreviewContent(name, " \n\t"), { kind: "empty" });
  }
});

test("#773 artifactPreviewContent shows invalid JSON raw with the parse error", () => {
  const c = artifactPreviewContent("changes.json", '{"new_assets": ["a.example",');
  assert.equal(c.kind, "invalid_json");
  assert.equal(c.text, '{"new_assets": ["a.example",');
  assert.ok(c.error.length > 0);
  // A stored file cut at its size cap is not complete JSON: same raw view, not an empty one.
  const cut = artifactPreviewContent("assets.json", `[${'{"host":"h.example"},'.repeat(10)}`);
  assert.equal(cut.kind, "invalid_json");
});

test("#773 artifactPreviewContent keeps the preview limit", () => {
  const big = JSON.stringify(Array.from({ length: 50 }, (_, i) => ({ host: `h${i}.example` })));
  const c = artifactPreviewContent("assets.json", big, 100);
  assert.equal(c.kind, "json");
  assert.equal(c.cut, true);
  assert.equal(c.text.length, 100);
  const bad = artifactPreviewContent("assets.json", `{${"x".repeat(500)}`, 100);
  assert.equal(bad.kind, "invalid_json");
  assert.equal(bad.cut, true);
  assert.equal(bad.text.length, 100);
  const log = artifactPreviewContent("actions.log", "y".repeat(500), 100);
  assert.deepEqual([log.kind, log.cut, log.text.length], ["text", true, 100]);
});

test("#773 artifactPreviewContent keeps markup and Unicode as literal text", () => {
  const hostile = '{"title":"<img src=x onerror=alert(1)><script>alert(2)</script>","host":"żółw-ü.example"}';
  const c = artifactPreviewContent("findings.json", hostile);
  assert.equal(c.kind, "json");
  assert.ok(c.text.includes("<img src=x onerror=alert(1)><script>alert(2)</script>"));
  assert.ok(c.text.includes("żółw-ü.example"));
  const t = artifactPreviewContent("summary.md", "# <b>x</b>");
  assert.deepEqual(t, { kind: "text", text: "# <b>x</b>", cut: false });
  // Only the name decides JSON handling: a log line that happens to be JSON stays as written.
  assert.deepEqual(artifactPreviewContent("actions.log", '{"a":1}'), { kind: "text", text: '{"a":1}', cut: false });
});

test("#773 previewFailure tells not found, forbidden, server and network failures apart", () => {
  const withStatus = (status, msg = "boom") => Object.assign(new Error(msg), { status });
  assert.equal(previewFailure(withStatus(404, "not found")).kind, "not_found");
  assert.match(previewFailure(withStatus(404, "not found")).message, /not stored for this run/);
  assert.equal(previewFailure(withStatus(403, "administrators only")).kind, "forbidden");
  assert.match(previewFailure(withStatus(403, "administrators only")).message, /not allowed.*administrators only/);
  assert.equal(previewFailure(withStatus(500)).kind, "server");
  assert.equal(previewFailure(withStatus(503)).kind, "server");
  assert.equal(previewFailure(new TypeError("Failed to fetch")).kind, "network");
  assert.equal(previewFailure(new TypeError("NetworkError when attempting to fetch resource.")).kind, "network");
  assert.deepEqual(previewFailure(withStatus(400, "bad id")), { kind: "other", message: "bad id" });
  assert.deepEqual(previewFailure(new Error("Unauthorized")), { kind: "other", message: "Unauthorized" });
  assert.deepEqual(previewFailure("text"), { kind: "other", message: "text" });
});
