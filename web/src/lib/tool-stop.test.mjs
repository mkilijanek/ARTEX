import { toolStopText, toolStopTone, toolStopWarns } from "./tool-stop.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("no tool stop in required mode says nothing", () => {
  assert.equal(toolStopText(undefined), undefined);
  assert.equal(toolStopWarns(undefined), false);
});

test("none_found is not presented as a confirmation", () => {
  assert.match(toolStopText({ state: "none_found" }), /not a confirmation/);
  assert.equal(toolStopWarns({ state: "none_found" }), false);
});

test("not_confirmed, and any unknown state, warns", () => {
  for (const state of ["not_confirmed", "confirmed"]) {
    assert.match(toolStopText({ state }), /NOT confirmed/);
    assert.equal(toolStopWarns({ state }), true);
  }
});

test("no outcome is shown as a success", () => {
  assert.equal(toolStopTone({ state: "none_found" }), "info");
  assert.equal(toolStopTone({ state: "not_confirmed" }), "warning");
  assert.equal(toolStopTone(undefined), "success");
});
