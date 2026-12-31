import { toolCommand } from "./tool-command.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a plain command is shown", () => {
  assert.deepEqual(toolCommand({ command: "ls -la", timeout_ms: 5 }), { kind: "command", command: "ls -la" });
});

test("a single case-variant key is the command the tool runs (GHSA-cv78)", () => {
  assert.deepEqual(toolCommand({ COMMAND: "echo other" }), { kind: "command", command: "echo other" });
});

test("case-variant duplicates never present one of them as the command (GHSA-cv78)", () => {
  for (const input of [
    { command: "ls", COMMAND: "echo other" },
    { COMMAND: "echo other", command: "ls" },
    { command: "ls", Command: "x", cOMMAND: "y" },
  ]) {
    const got = toolCommand(input);
    assert.equal(got.kind, "ambiguous");
    assert.equal(got.keys.length, Object.keys(input).length);
  }
});

test("no command, or not a string, shows nothing", () => {
  for (const input of [null, undefined, "ls", [], {}, { url: "http://a" }, { command: 5 }]) {
    assert.deepEqual(toolCommand(input), { kind: "none" });
  }
});

test("values that merely mention command are not keys", () => {
  assert.deepEqual(toolCommand({ description: "COMMAND", command: "id" }), { kind: "command", command: "id" });
});
