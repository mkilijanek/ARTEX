// GHSA-8rf2-rphq-f7j4 (#842): the extension keeps only requests to the
// capture hosts and never ARTEX's own. Run with: node --test extension/test/*.test.js
// Synthetic hosts and placeholder tokens only; nothing leaves the process.
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const scope = require("../scope.js");

const TOKEN = "placeholder-artex-token-0123456789";
const SERVER = "http://artex.local:8787";

test("captureHosts takes the tab host and the listed hosts", () => {
  assert.deepEqual(scope.captureHosts("https://App.Target.example:8443/login", "api.target.example, *.cdn.target.example\nhttps://sso.target.example/x"),
    ["app.target.example", "api.target.example", "cdn.target.example", "sso.target.example"]);
  assert.deepEqual(scope.captureHosts("chrome://newtab/", ""), []);
  assert.deepEqual(scope.captureHosts("about:blank", "target.example"), ["target.example"]);
});

test("inCaptureScope accepts the hosts and their subdomains only", () => {
  const hosts = ["target.example", "10.0.0.5"];
  const cases = {
    "https://target.example/": true,
    "https://a.b.target.example/x": true,
    "http://10.0.0.5:8080/": true,
    "https://TARGET.example./": true,
    // the bypass class: look-alike and unrelated hosts
    "https://nottarget.example/": false,
    "https://target.example.evil.test/": false,
    "https://target.exampl/": false,
    "https://unrelated.test/login": false,
    "http://10.0.0.50/": false,
    "data:text/plain,x": false,
    "not a url": false,
  };
  for (const [url, want] of Object.entries(cases)) {
    assert.equal(scope.inCaptureScope(url, hosts), want, url);
  }
  assert.equal(scope.inCaptureScope("https://target.example/", []), false);
});

test("isArtexRequest recognises the ARTEX origin and the token", () => {
  assert.equal(scope.isArtexRequest(SERVER + "/api/tasks", {}, SERVER, TOKEN), true);
  assert.equal(scope.isArtexRequest("http://artex.local:9999/api", {}, SERVER, TOKEN), false);
  assert.equal(scope.isArtexRequest("https://target.example/", { Authorization: "Bearer " + TOKEN }, SERVER, TOKEN), true);
  assert.equal(scope.isArtexRequest("https://target.example/?t=" + TOKEN, {}, SERVER, TOKEN), true);
  assert.equal(scope.isArtexRequest("https://target.example/", { Authorization: "Bearer other" }, SERVER, TOKEN), false);
  // the ARTEX host in scope does not make its own requests capturable
  const cfg = { hosts: ["artex.local"], serverUrl: SERVER, token: TOKEN };
  assert.equal(scope.shouldCapture(SERVER + "/api/me", {}, cfg), false);
  assert.equal(scope.shouldCapture("http://artex.local:3000/app", {}, cfg), true);
  assert.equal(scope.shouldCapture("http://artex.local:3000/app", {}, null), false);
});

// loadBackground runs background.js in a vm with a stubbed chrome API.
function loadBackground({ tabUrl, taskId = "7", extraHosts = "", ingestStatus = 200 }) {
  const listeners = {};
  const posted = [];
  const storage = { serverUrl: SERVER, token: TOKEN, taskId, extraHosts };
  const event = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
  const chrome = {
    storage: {
      local: { get: async (keys) => Object.fromEntries(keys.filter((k) => k in storage).map((k) => [k, storage[k]])) },
      session: { set: async () => {} },
    },
    tabs: { query: async () => [{ id: 1, url: tabUrl }] },
    debugger: {
      attach: async () => {},
      detach: async () => {},
      sendCommand: async (_t, method) => (method === "Network.getResponseBody" ? { body: "resp", base64Encoded: false } : {}),
      onEvent: event("onEvent"),
      onDetach: event("onDetach"),
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    runtime: { onMessage: event("onMessage") },
  };
  const fetch = async (url, init) => {
    posted.push({ url, body: JSON.parse(init.body) });
    return {
      ok: ingestStatus === 200,
      status: ingestStatus,
      text: async () => "refused",
      json: async () => ({ ingested: JSON.parse(init.body).exchanges.length, failed: 0, rejected: 0 }),
    };
  };
  const dir = path.join(__dirname, "..");
  const ctx = vm.createContext({ chrome, fetch, URL, console, setTimeout });
  ctx.importScripts = (file) => vm.runInContext(fs.readFileSync(path.join(dir, file), "utf8"), ctx, { filename: file });
  vm.runInContext(fs.readFileSync(path.join(dir, "background.js"), "utf8"), ctx, { filename: "background.js" });
  const send = (msg) => new Promise((resolve) => listeners.onMessage(msg, {}, resolve));
  let n = 0;
  const request = async (url, headers = {}) => {
    const requestId = String(++n);
    const ev = listeners.onEvent;
    ev({ tabId: 1 }, "Network.requestWillBeSent", { requestId, request: { method: "GET", url, headers } });
    ev({ tabId: 1 }, "Network.responseReceived", { requestId, response: { status: 200, headers: [] } });
    ev({ tabId: 1 }, "Network.loadingFinished", { requestId });
    await new Promise((r) => setTimeout(r, 0));
  };
  return { send, request, posted };
}

test("a capture queues only in-scope requests and never ARTEX's own", async () => {
  const bg = loadBackground({ tabUrl: "https://app.target.example/home", extraHosts: "api.target.example" });
  assert.equal((await bg.send({ type: "start" })).ok, true);
  await bg.request("https://app.target.example/a");
  await bg.request("https://api.target.example/b");
  await bg.request("https://unrelated.test/login");
  await bg.request("https://app.target.example.evil.test/c");
  await bg.request(SERVER + "/api/tasks", { Authorization: "Bearer " + TOKEN });
  await bg.request("https://app.target.example/d", { "X-Leak": TOKEN });
  await bg.send({ type: "flushNow" });
  assert.equal(bg.posted.length, 1);
  assert.equal(bg.posted[0].body.task_id, 7);
  assert.deepEqual(bg.posted[0].body.exchanges.map((e) => e.url), ["https://app.target.example/a", "https://api.target.example/b"]);
});

test("start refuses without a task, on the ARTEX tab, or on a non-web tab", async () => {
  assert.equal((await loadBackground({ tabUrl: "https://app.target.example/", taskId: "" }).send({ type: "start" })).ok, false);
  assert.equal((await loadBackground({ tabUrl: "https://app.target.example/", taskId: "7x" }).send({ type: "start" })).ok, false);
  assert.equal((await loadBackground({ tabUrl: SERVER + "/tasks" }).send({ type: "start" })).ok, false);
  assert.equal((await loadBackground({ tabUrl: "chrome://newtab/" }).send({ type: "start" })).ok, false);
});

test("a server refusal (capture off) stops the capture and keeps nothing", async () => {
  const bg = loadBackground({ tabUrl: "https://app.target.example/", ingestStatus: 409 });
  assert.equal((await bg.send({ type: "start" })).ok, true);
  await bg.request("https://app.target.example/a");
  const st = await bg.send({ type: "flushNow" });
  assert.equal(st.capturing, false);
  assert.equal(st.queued, 0);
  assert.match(st.lastError, /409/);
  await bg.request("https://app.target.example/b");
  assert.equal((await bg.send({ type: "getState" })).queued, 0);
});
