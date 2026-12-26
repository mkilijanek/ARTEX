import { newRequestId } from "./request-id.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

/** Run fn with Math.random made unusable and crypto.randomUUID optionally removed, then restore both. */
function withEnv({ uuid }, fn) {
  const realRandom = Math.random;
  const realUUID = globalThis.crypto.randomUUID;
  Math.random = () => {
    throw new Error("Math.random must not be used for request ids");
  };
  if (!uuid) Object.defineProperty(globalThis.crypto, "randomUUID", { value: undefined, configurable: true });
  try {
    return fn();
  } finally {
    Math.random = realRandom;
    Object.defineProperty(globalThis.crypto, "randomUUID", { value: realUUID, configurable: true });
  }
}

test("secure context: uses crypto.randomUUID and never Math.random", () => {
  withEnv({ uuid: true }, () => {
    assert.match(
      newRequestId("worker-message"),
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });
});

test("no randomUUID (plain http): falls back to getRandomValues, prefixed, unique, no Math.random", () => {
  withEnv({ uuid: false }, () => {
    const ids = Array.from({ length: 200 }, () => newRequestId("worker-message"));
    for (const id of ids) assert.match(id, /^worker-message-[0-9a-z]+-[0-9a-z]+$/);
    assert.equal(new Set(ids).size, ids.length);
  });
});
