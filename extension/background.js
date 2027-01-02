// ARTEX Traffic Capture — background service worker.
//
// Captures the network activity of one tab through the chrome.debugger API
// (Network domain) and pushes text request/response pairs to the ARTEX
// ingest endpoint in batches. State lives in chrome.storage.session so the
// popup and the (short-lived) service worker share one view; the queue is
// deliberately in-memory — a browser restart drops unsent entries, which is
// the acceptable failure mode for a manual capture session.
//
// Capture scope (GHSA-8rf2-rphq-f7j4): a capture belongs to one ARTEX task and
// keeps only requests to the tab's host at Start plus the hosts listed in the
// popup (scope.js); ARTEX's own requests are never kept. The server checks the
// task's scope again, redacts credentials, and refuses everything while
// traffic capture is off, which stops the capture here.

importScripts("scope.js");

const FLUSH_AT = 10; // entries per batch
const MAX_BODY = 256 * 1024; // matches the server-side ingest cap
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];

let session = {
  capturing: false,
  tabId: null,
  taskId: 0,
  scope: null, // { hosts, serverUrl, token } fixed at Start (scope.js)
  queue: [], // pending ExternalExchange objects
  requests: new Map(), // debugger requestId -> partial request info
  ingested: 0,
  failed: 0,
  lastError: "",
};

function snapshot() {
  return {
    capturing: session.capturing,
    tabId: session.tabId,
    taskId: session.taskId,
    hosts: session.scope ? session.scope.hosts : [],
    ingested: session.ingested,
    failed: session.failed,
    queued: session.queue.length,
    lastError: session.lastError,
  };
}

async function saveState() {
  await chrome.storage.session.set(snapshot());
}

async function getConfig() {
  const { serverUrl = "", token = "", taskId = "", extraHosts = "" } =
    await chrome.storage.local.get(["serverUrl", "token", "taskId", "extraHosts"]);
  const id = Number(String(taskId).trim());
  return {
    serverUrl: serverUrl.replace(/\/+$/, ""),
    token,
    taskId: Number.isSafeInteger(id) && id > 0 ? id : 0,
    extraHosts,
  };
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function start() {
  if (session.capturing) return { ok: true };
  const { serverUrl, token, taskId, extraHosts } = await getConfig();
  if (!serverUrl || !token) {
    return { ok: false, error: "Set the ARTEX URL and token first." };
  }
  if (!taskId) return { ok: false, error: "Set the ARTEX task ID the capture is for." };
  const tab = await getActiveTab();
  if (!tab || tab.id == null) return { ok: false, error: "No active tab." };
  if (ArtexScope.isArtexRequest(tab.url || "", {}, serverUrl, token)) {
    return { ok: false, error: "This tab is ARTEX itself; open the target in the tab first." };
  }
  const hosts = ArtexScope.captureHosts(tab.url || "", extraHosts);
  if (hosts.length === 0) {
    return { ok: false, error: "No capture host: open the target in the tab or list its hosts." };
  }
  const tabId = tab.id;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  session = {
    ...session,
    capturing: true,
    tabId,
    taskId,
    scope: { hosts, serverUrl, token },
    queue: [],
    requests: new Map(),
    ingested: 0,
    failed: 0,
    lastError: "",
  };
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  await saveState();
  return { ok: true };
}

async function detach() {
  try {
    await chrome.debugger.sendCommand({ tabId: session.tabId }, "Network.disable", {});
    await chrome.debugger.detach({ tabId: session.tabId });
  } catch (_) {
    // tab may already be gone; nothing to do
  }
}

function ended(lastError) {
  session.capturing = false;
  session.tabId = null;
  session.scope = null;
  if (lastError !== undefined) session.lastError = lastError;
  chrome.action.setBadgeText({ text: "" });
}

async function stop() {
  if (session.capturing && session.tabId != null) {
    await flush();
    await detach();
  }
  ended();
  await saveState();
  return { ok: true };
}

// halt ends the capture and drops what is pending: the server refused the
// batch for a reason more entries cannot fix (capture off, no task, no scope).
async function halt(reason) {
  if (session.capturing && session.tabId != null) await detach();
  session.queue = [];
  session.requests = new Map();
  ended(reason);
  await saveState();
}

function skipBody(mimeType) {
  const mt = (mimeType || "").toLowerCase();
  return SKIP_MIME.some((p) => mt.startsWith(p));
}

function truncate(s) {
  if (s.length <= MAX_BODY) return s;
  return s.slice(0, MAX_BODY) + "\n... [truncated by extension]";
}

async function queueExchange(info, response) {
  const respHeaders = {};
  for (const h of response.headers || []) respHeaders[h.name.toLowerCase()] = h.value;
  const mime = respHeaders["content-type"] || "";

  let reqBody = info.postData || "";
  let respBody = "";
  if (!skipBody(mime)) {
    try {
      const body = await chrome.debugger.sendCommand(
        { tabId: session.tabId },
        "Network.getResponseBody",
        { requestId: info.requestId }
      );
      if (body && !body.base64Encoded) {
        reqBody = truncate(reqBody);
        respBody = truncate(body.body || "");
      }
    } catch (_) {
      // body already discarded by the browser; capture the pair without bodies
    }
  }

  session.queue.push({
    method: info.method,
    url: info.url,
    status: response.status || 0,
    requestHeaders: info.headers || {},
    requestBody: reqBody,
    responseHeaders: respHeaders,
    responseBody: respBody,
  });
  if (session.queue.length >= FLUSH_AT) await flush();
}

async function flush() {
  if (session.queue.length === 0) return;
  const { serverUrl, token } = await getConfig();
  if (!serverUrl || !token) {
    session.lastError = "missing server URL or token";
    await saveState();
    return;
  }
  const batch = session.queue.splice(0, FLUSH_AT);
  let res;
  try {
    res = await fetch(`${serverUrl}/api/traffic/ingest`, {
      method: "POST",
      headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: session.taskId, exchanges: batch }),
    });
  } catch (e) {
    // put the batch back (oldest first) but cap the queue so a dead server
    // cannot grow memory unbounded
    session.queue = batch.concat(session.queue).slice(0, 200);
    session.lastError = e.message;
    await saveState();
    return;
  }
  if (res.status === 400 || res.status === 409) {
    await halt(`capture stopped: HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    return;
  }
  try {
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const out = await res.json();
    const refused = (out.failed || 0) + (out.rejected || 0);
    session.ingested += out.ingested || 0;
    session.failed += refused;
    session.lastError = refused ? `${refused} entries rejected by the server` : "";
  } catch (e) {
    session.queue = batch.concat(session.queue).slice(0, 200);
    session.lastError = e.message;
  }
  await saveState();
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
    if (!ArtexScope.shouldCapture(params.request.url, params.request.headers, session.scope)) {
      // Out of scope or ARTEX's own; a redirect out of scope ends the chain here.
      session.requests.delete(params.requestId);
      return;
    }
    session.requests.set(params.requestId, {
      requestId: params.requestId,
      method: params.request.method,
      url: params.request.url,
      headers: params.request.headers,
      postData: params.request.postData || "",
    });
  } else if (method === "Network.responseReceived") {
    const info = session.requests.get(params.requestId);
    if (info) info.response = params.response;
  } else if (method === "Network.loadingFinished") {
    const info = session.requests.get(params.requestId);
    session.requests.delete(params.requestId);
    if (!info || !info.response) return;
    queueExchange(info, info.response).catch((e) => {
      session.lastError = e.message;
      saveState();
    });
  }
});

chrome.debugger.onDetach.addListener((source) => {
  if (session.capturing && source.tabId === session.tabId) {
    // DevTools opened, or the tab navigated somewhere undebaggable: stop
    // cleanly instead of silently dropping events.
    ended("debugger detached (DevTools opened?)");
    saveState();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "getState": {
        sendResponse({ ...snapshot(), configured: !!(await getConfig()).serverUrl });
        return;
      }
      case "start":
        sendResponse(await start());
        return;
      case "stop":
        sendResponse(await stop());
        return;
      case "flushNow":
        await flush();
        sendResponse(snapshot());
        return;
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});
