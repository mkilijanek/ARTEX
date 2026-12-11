import { agentDetail } from "./mock/data.ts";
import assert from "node:assert/strict";
import test from "node:test";

// Issue 97, decision 2: Agent management shows the detector's fixed tool profile read-only. Other agents have none.
test("the detector has a read-only profile of exactly six detection tools and no bindings", () => {
  const p = agentDetail("detector").tool_profile;
  assert.ok(p);
  assert.equal(p.restricted, true);
  assert.equal(p.read_only, true);
  assert.deepEqual(p.tools, [
    "get_detection_trace",
    "get_detection_traffic",
    "get_finding_detection_context",
    "record_detection_result",
    "record_detection_rule",
    "run_detection_query",
  ]);
  assert.deepEqual(p.ignored_bindings, []);
  for (const forbidden of ["Bash", "WebFetch", "WebSearch", "Read", "Write", "Edit", "Skill"]) {
    assert.ok(!p.tools.includes(forbidden), forbidden);
  }
});

test("an agent without a profile has no profile view", () => {
  assert.equal(agentDetail("planner").tool_profile, undefined);
  assert.equal(agentDetail("retester").tool_profile, undefined);
});
