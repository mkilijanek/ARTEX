import { latestSlot, nextSlot, staleness } from "./asm-cadence.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Cron and timezone parity with the server (#514): the same golden cases asm/cron_golden_test.go checks LatestSlot
// against (asm/testdata/cron_slots_golden.json).
const golden = JSON.parse(
  readFileSync(new URL("../../../asm/testdata/cron_slots_golden.json", import.meta.url), "utf8"),
).cases;
const ms = (s) => (s ? Date.parse(s) : null);
const iso = (r) => ("slot" in r && r.slot !== null ? new Date(r.slot).toISOString().replace(".000Z", "Z") : null);

test("the golden file has the cases the review asks for", () => {
  const names = golden.map((c) => c.name).join("\n");
  for (const want of [
    /DST spring/,
    /DST fall/,
    /dom OR dow/,
    /leap day/,
    /exact boundary/,
    /invalid cron/,
    /unknown timezone/,
    /disabled/,
    /future timestamp/,
  ])
    assert.match(names, want);
});

for (const c of golden) {
  test(`golden: ${c.name}`, () => {
    const r = latestSlot(c.cron, c.tz, ms(c.after), ms(c.now));
    if (c.error) {
      assert.ok("error" in r, JSON.stringify(r));
      assert.equal(staleness(c.now, { cron: c.cron, timezone: c.tz }, ms(c.now) + 1).state, "unknown");
      return;
    }
    assert.ok(!("error" in r), JSON.stringify(r));
    if (c.enabled === false) {
      // The cron has a slot, but a disabled schedule has no cadence: staleness is unknown, never fresh or stale.
      assert.notEqual(r.slot, null);
      const s = staleness(c.after, { cron: c.cron, timezone: c.tz, enabled: false }, ms(c.now) + 30 * 86_400_000);
      assert.deepEqual(s, { state: "unknown", reason: "schedule disabled: no cadence" });
      return;
    }
    assert.equal(iso(r), c.want);
    if (c.next) assert.equal(iso(nextSlot(c.cron, c.tz, ms(c.now))), c.next);
  });
}

test("golden: a future observation is unknown, never fresh or stale", () => {
  const c = golden.find((x) => /future timestamp/.test(x.name));
  assert.deepEqual(staleness(c.after, { cron: c.cron, timezone: c.tz }, ms(c.now)), {
    state: "unknown",
    reason: "observation time in the future",
  });
});

test("staleness brackets the observation with the server's slots (DST fall overlap included)", () => {
  // Observed 2026-10-25 01:40Z, just after the CET 02:30 slot (01:30Z): the period runs to the next day's 02:30 CET.
  const s = staleness(
    "2026-10-25T01:40:00Z",
    { cron: "30 2 * * *", timezone: "Europe/Warsaw" },
    ms("2026-10-25T02:00:00Z"),
  );
  assert.deepEqual(s, { state: "fresh", periodMs: 24 * 3_600_000 });
  // Observed between the two 02:30s: the previous slot is 10-24 02:30 CEST (00:30Z), the next 10-25 02:30 CET (01:30Z).
  const between = staleness(
    "2026-10-25T00:45:00Z",
    { cron: "30 2 * * *", timezone: "Europe/Warsaw" },
    ms("2026-10-25T01:00:00Z"),
  );
  assert.deepEqual(between, { state: "fresh", periodMs: 25 * 3_600_000 });
});

test("staleness of a row without an observation (documented only) is unknown, not stale", () => {
  // observed_last_at is absent for an operation only a specification documented: its import time never counts.
  for (const last of [undefined, null, ""])
    assert.deepEqual(staleness(last, { cron: "0 2 * * *", timezone: "UTC" }, ms("2026-12-10T00:00:00Z")), {
      state: "unknown",
      reason: "no observation time",
    });
});

test("staleness is bounded: many rows of an every-minute schedule stay cheap and agree with a cold evaluation", () => {
  const sched = { cron: "* * * * *", timezone: "Europe/Warsaw" };
  const now = ms("2026-12-10T00:00:00Z");
  const t0 = performance.now();
  let stale = 0;
  for (let i = 0; i < 5000; i++) {
    // 5000 rows over 50 distinct observation minutes: the cadence is evaluated once per distinct minute.
    const seen = new Date(now - (i % 50) * 60_000 - 90_000).toISOString();
    if (staleness(seen, sched, now).state === "stale") stale++;
  }
  const elapsed = performance.now() - t0;
  assert.equal(stale, 5000); // older than one minute
  assert.ok(elapsed < 5000, `${elapsed} ms`);
  // A slot near the end of a day with a minute cron needs no full-day scan either.
  assert.equal(iso(latestSlot("* * * * *", "UTC", null, ms("2026-12-10T00:00:30Z"))), "2026-12-10T00:00:00Z");
});
