// GHSA-69mv-fq27-cmv9: the settings page claimed that all target traffic egresses through the global proxy,
// while sandboxed task commands connect directly through the task's egress proxy. These tests pin the
// documented scope and catch the old claim coming back on the page.
import {
  GLOBAL_PROXY_COVERS,
  GLOBAL_PROXY_SANDBOX_EXCEPTION,
  GLOBAL_PROXY_STATUS_SET,
  GLOBAL_PROXY_STATUS_UNSET,
} from "./global-proxy-scope.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("../app/(main)/system/settings/page.tsx", import.meta.url), "utf8");

test("the sandbox exception names the worker path and says it bypasses the proxy", () => {
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /ARTEX_SANDBOX=required/);
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /Bash/);
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /do not use this proxy/);
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /directly/);
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /traffic capture does not record them/);
});

test("the covered traffic is listed path by path, not as a category", () => {
  assert.match(GLOBAL_PROXY_COVERS, /^Covered: WebFetch, http custom tools with "use recording proxy" on/);
  assert.match(GLOBAL_PROXY_COVERS, /ARTEX_SANDBOX=off only/);
  for (const s of [GLOBAL_PROXY_COVERS, GLOBAL_PROXY_STATUS_SET]) {
    assert.doesNotMatch(s, /\ball\b/i);
    assert.doesNotMatch(s, /server-side/i);
    assert.doesNotMatch(s, /agents'/i);
  }
});

test("the paths that bypass the proxy are named", () => {
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /http custom tools without "use recording proxy" connect directly/);
  assert.match(GLOBAL_PROXY_SANDBOX_EXCEPTION, /Monitor commands never use this proxy/);
});

test("the configured status does not promise that all target traffic is proxied", () => {
  assert.match(GLOBAL_PROXY_STATUS_SET, /only the traffic listed as covered/);
  assert.match(GLOBAL_PROXY_STATUS_SET, /sandboxed task commands connect directly/);
  assert.match(GLOBAL_PROXY_STATUS_UNSET, /directly/);
});

test("the settings page shows the scope strings and no longer claims all target traffic", () => {
  for (const name of [
    "GLOBAL_PROXY_COVERS",
    "GLOBAL_PROXY_SANDBOX_EXCEPTION",
    "GLOBAL_PROXY_STATUS_SET",
    "GLOBAL_PROXY_STATUS_UNSET",
  ]) {
    assert.match(page, new RegExp(`\\{${name}\\}|\\? ${name}|: ${name}`), `${name} is not rendered`);
  }
  assert.doesNotMatch(page, /[Aa]ll target traffic egresses/);
  assert.doesNotMatch(page, /All agents' <b>target traffic<\/b>/);
});
