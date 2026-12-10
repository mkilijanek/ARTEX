import { addAllowedID, initialTransport, invalidSignalIDs, isSignalUUID, parseIDs, shortUUID } from "./chat-bridge.ts";
import assert from "node:assert/strict";
import test from "node:test";

const A = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";
const B = "cccccccc-3333-4333-8333-cccccccccccc";

test("Telegram is shown first unless only Signal is switched on", () => {
  assert.equal(initialTransport([]), "telegram");
  assert.equal(
    initialTransport([
      { kind: "telegram", enabled: false },
      { kind: "signal", enabled: false },
    ]),
    "telegram",
  );
  assert.equal(
    initialTransport([
      { kind: "telegram", enabled: true },
      { kind: "signal", enabled: false },
    ]),
    "telegram",
  );
  assert.equal(
    initialTransport([
      { kind: "telegram", enabled: true },
      { kind: "signal", enabled: true },
    ]),
    "telegram",
  );
  assert.equal(
    initialTransport([
      { kind: "telegram", enabled: false },
      { kind: "signal", enabled: true },
    ]),
    "signal",
  );
  assert.equal(initialTransport([{ kind: "signal", enabled: true }]), "signal");
});

test("an allowlist is split on lines, spaces and commas", () => {
  assert.deepEqual(parseIDs(` ${A}\n${B},  ${A}\n`), [A, B, A]);
  assert.deepEqual(parseIDs(""), []);
});

test("adding a sender keeps the list and never duplicates", () => {
  assert.equal(addAllowedID("", A), A);
  assert.equal(addAllowedID(A, B), `${A}\n${B}`);
  assert.equal(addAllowedID(`${A}\n`, A), `${A}\n`);
});

test("only lower-case account UUIDs are valid Signal chats", () => {
  assert.equal(isSignalUUID(A), true);
  assert.equal(isSignalUUID(A.toUpperCase()), false);
  assert.equal(isSignalUUID("+15555550102"), false);
  assert.equal(isSignalUUID("123456789"), false);
  assert.equal(isSignalUUID(`${A} `), false);
  assert.deepEqual(invalidSignalIDs(`${A}\n+15555550102\n123`), ["+15555550102", "123"]);
  assert.deepEqual(invalidSignalIDs(""), []);
});

test("a UUID is shortened for a list", () => {
  assert.equal(shortUUID(A), "bbbbbbbb…bbbb");
  assert.equal(shortUUID("abc"), "abc");
});
