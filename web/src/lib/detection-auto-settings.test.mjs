import { autoAttemptLabel, autoMode, autoModeNote, parseAutoMax } from "./detection-auto-settings.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("parseAutoMax accepts 1 to 4 only", () => {
  assert.equal(parseAutoMax("1"), 1);
  assert.equal(parseAutoMax(" 4 "), 4);
  for (const bad of ["0", "5", "-1", "1.5", "", "abc", "2e0", "10"]) assert.equal(parseAutoMax(bad), null, bad);
});

test("autoMode applies after-retest alone when both are on", () => {
  assert.equal(autoMode({}), "off");
  assert.equal(autoMode({ detection_auto: true }), "creation");
  assert.equal(autoMode({ detection_auto_after_retest: true }), "after_retest");
  assert.equal(autoMode({ detection_auto: true, detection_auto_after_retest: true }), "after_retest");
});

test("autoModeNote states the precedence and the idle retry", () => {
  assert.match(autoModeNote({ detection_auto: true, detection_auto_after_retest: true }), /only the after-retest/);
  assert.match(autoModeNote({ detection_auto: true }), /each new finding/);
  assert.match(autoModeNote({ detection_auto_after_retest: true }), /reproduced/);
  assert.match(autoModeNote({ detection_auto_retry: true }), /no effect/);
  assert.doesNotMatch(autoModeNote({ detection_auto: true, detection_auto_retry: true }), /no effect/);
});

test("autoAttemptLabel only labels automatic runs with an attempt number", () => {
  assert.equal(autoAttemptLabel({ trigger_kind: "auto", auto_attempt: 2 }), "attempt 2 of 10");
  assert.equal(autoAttemptLabel({ trigger_kind: "manual", auto_attempt: 0 }), "");
  assert.equal(autoAttemptLabel({ trigger_kind: "auto" }), "");
  assert.equal(autoAttemptLabel({ trigger_kind: "auto", auto_attempt: 0 }), "");
});
