import { toolCommand } from "./tool-command.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a plain command is shown", () => {
  assert.equal(toolCommand({ command: "ls -la", timeout_ms: 5 }), "ls -la");
});

test("a single case-variant key is the command the tool runs (GHSA-cv78)", () => {
  assert.equal(toolCommand({ COMMAND: "echo other" }), "echo other");
});

test("case-variant duplicates never present one of them as the command (GHSA-cv78)", () => {
  for (const input of [
    { command: "ls", COMMAND: "echo other" },
    { COMMAND: "echo other", command: "ls" },
    { command: "ls", Command: "x", cOMMAND: "y" },
  ]) {
    assert.equal(toolCommand(input), undefined);
  }
});

test("no command, or not a string, shows nothing", () => {
  for (const input of [null, undefined, "ls", [], {}, { url: "http://a" }, { command: 5 }]) {
    assert.equal(toolCommand(input), undefined);
  }
});

test("values that merely mention command are not keys", () => {
  assert.equal(toolCommand({ description: "COMMAND", command: "id" }), "id");
});
