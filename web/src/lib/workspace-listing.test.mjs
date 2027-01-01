import { listingTruncationNotice } from "./workspace-listing.ts";
import assert from "node:assert/strict";
import test from "node:test";

const entries = (n) =>
  Array.from({ length: n }, (_, i) => ({ name: `f${i}`, path: `d/f${i}`, dir: false, size: 0, mtime: 0 }));

test("a whole listing and a listing from an older server show no notice", () => {
  assert.equal(listingTruncationNotice({ path: "d", entries: entries(3) }), null);
  assert.equal(
    listingTruncationNotice({ path: "d", entries: entries(3), truncated: false, total_seen: 3, total_exact: true }),
    null,
  );
  assert.equal(listingTruncationNotice(null), null);
});

test("a truncated first page says which entries are shown and how many were seen", () => {
  const l = {
    path: "d",
    entries: entries(5000),
    truncated: true,
    total_seen: 12000,
    total_exact: true,
    next_after: "Zg",
  };
  assert.equal(listingTruncationNotice(l), "Listing truncated: showing entries 1–5000 of 12000.");
});

test("later pages count from the page start; a capped scan says at least", () => {
  const l = { path: "d", entries: entries(10), truncated: true, total_seen: 200000, total_exact: false };
  assert.equal(listingTruncationNotice(l, 5000), "Listing truncated: showing entries 5001–5010 of at least 200000.");
});

test("an empty truncated page still explains itself", () => {
  const l = { path: "d", entries: [], truncated: true, total_seen: 4, total_exact: true };
  assert.equal(listingTruncationNotice(l, 4), "Listing truncated: no entries on this page of 4.");
});
