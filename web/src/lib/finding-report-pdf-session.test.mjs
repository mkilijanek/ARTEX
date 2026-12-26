import {
  assertPdfDownloadCurrent,
  isPdfExportRunning,
  MAX_RESULT_BYTES,
  PDF_DEADLINE_MS,
  PdfExportError,
  runPdfExport,
} from "./finding-report-pdf-session.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

const payload = { report: "# x", findingId: "f-1", title: "t", severity: "high", stale: false };

/** A fake Worker: records messages, lets the test answer or stay silent, tracks terminate(). */
function fakeWorker() {
  const listeners = { message: new Set(), error: new Set(), messageerror: new Set() };
  const w = {
    sent: [],
    terminated: 0,
    postMessage(m) {
      w.sent.push(m);
    },
    terminate() {
      w.terminated++;
    },
    addEventListener(t, fn) {
      listeners[t].add(fn);
    },
    removeEventListener(t, fn) {
      listeners[t].delete(fn);
    },
    emit(t, data) {
      for (const fn of [...listeners[t]]) fn({ data });
    },
    listenerCount: () => Object.values(listeners).reduce((a, s) => a + s.size, 0),
  };
  return w;
}
const pdfBytes = () => new TextEncoder().encode("%PDF-1.3 fake %%EOF").buffer;
const run = (w, extra = {}) => runPdfExport({ createWorker: () => w, payload, ...extra });
const tick = () => new Promise((r) => setTimeout(r, 5));

test("the deadline and limits are the approved ones", () => {
  assert.equal(PDF_DEADLINE_MS, 30_000);
  assert.equal(MAX_RESULT_BYTES, 48 * 1024 * 1024);
});

test("success: one typed request with a fresh id, result delivered, worker terminated, busy released", async () => {
  const w = fakeWorker();
  const p = run(w);
  assert.equal(isPdfExportRunning(), true);
  assert.equal(w.sent.length, 1);
  const req = w.sent[0];
  assert.equal(req.type, "render");
  assert.match(req.id, /^pdf-/);
  assert.equal(req.findingId, "f-1");
  w.emit("message", { type: "result", id: req.id, bytes: pdfBytes(), pages: 2 });
  const res = await p;
  assert.equal(res.pages, 2);
  assert.ok(res.bytes instanceof Uint8Array);
  assert.equal(w.terminated, 1);
  assert.equal(w.listenerCount(), 0);
  assert.equal(isPdfExportRunning(), false);
});

test("a hung worker is terminated at the deadline and the busy state is released", async () => {
  const w = fakeWorker();
  const p = run(w, { timeoutMs: 40 });
  await assert.rejects(p, (e) => e instanceof PdfExportError && e.code === "timeout");
  assert.equal(w.terminated, 1);
  assert.equal(isPdfExportRunning(), false);
});

test("the deadline counts from the click, not from the worker start", async () => {
  const w = fakeWorker();
  const startedAt = performance.now() - 100; // the click was 100 ms ago; 120 ms budget -> about 20 ms left
  const t0 = performance.now();
  await assert.rejects(run(w, { timeoutMs: 120, startedAt }), (e) => e.code === "timeout");
  assert.ok(performance.now() - t0 < 100, `timed out after ${performance.now() - t0} ms`);
  // already over budget when the worker would start: it never starts
  const w2 = fakeWorker();
  await assert.rejects(run(w2, { timeoutMs: 50, startedAt: performance.now() - 1000 }), (e) => e.code === "timeout");
  assert.equal(w2.sent.length, 0);
  assert.equal(isPdfExportRunning(), false);
});

test("a late result after the timeout is ignored (no resolve, no second terminate)", async () => {
  const w = fakeWorker();
  const p = run(w, { timeoutMs: 30 });
  const id = w.sent[0].id;
  await assert.rejects(p, /did not finish/);
  w.emit("message", { type: "result", id, bytes: pdfBytes(), pages: 1 });
  await tick();
  assert.equal(w.terminated, 1);
  assert.equal(isPdfExportRunning(), false);
});

test("replies with another id, of unknown shape or from a previous export are ignored", async () => {
  const w = fakeWorker();
  const p = run(w, { timeoutMs: 2000 });
  const id = w.sent[0].id;
  w.emit("message", { type: "result", id: "pdf-other", bytes: pdfBytes(), pages: 1 });
  w.emit("message", { type: "result", bytes: pdfBytes(), pages: 1 });
  w.emit("message", "garbage");
  w.emit("message", null);
  w.emit("message", { type: "error", id: "pdf-other", message: "x" });
  await tick();
  assert.equal(isPdfExportRunning(), true, "still waiting for the real answer");
  w.emit("message", { type: "result", id, bytes: pdfBytes(), pages: 1 });
  assert.equal((await p).pages, 1);
});

test("a second click while one export runs is refused and does not touch the running one", async () => {
  const w = fakeWorker();
  const first = run(w, { timeoutMs: 2000 });
  const w2 = fakeWorker();
  await assert.rejects(run(w2), (e) => e.code === "busy");
  assert.equal(w2.sent.length, 0);
  assert.equal(w.terminated, 0);
  w.emit("message", { type: "result", id: w.sent[0].id, bytes: pdfBytes(), pages: 1 });
  await first;
  // free again
  const w3 = fakeWorker();
  const third = run(w3);
  w3.emit("message", { type: "result", id: w3.sent[0].id, bytes: pdfBytes(), pages: 1 });
  await third;
});

test("cancel (unmount, navigation, other finding, account change) terminates the worker and downloads nothing", async () => {
  const w = fakeWorker();
  const ctl = new AbortController();
  const p = run(w, { signal: ctl.signal, timeoutMs: 5000 });
  ctl.abort();
  await assert.rejects(p, (e) => e.code === "aborted");
  assert.equal(w.terminated, 1);
  assert.equal(isPdfExportRunning(), false);
  // aborted before start: the worker is never created
  const ctl2 = new AbortController();
  ctl2.abort();
  let created = 0;
  await assert.rejects(
    runPdfExport({ createWorker: () => (created++, fakeWorker()), payload, signal: ctl2.signal }),
    (e) => e.code === "aborted",
  );
  assert.equal(created, 0);
});

test("a result for a context that changed in the meantime is discarded (no download)", async () => {
  const w = fakeWorker();
  let current = true;
  const p = run(w, { isCurrent: () => current, timeoutMs: 5000 });
  current = false;
  w.emit("message", { type: "result", id: w.sent[0].id, bytes: pdfBytes(), pages: 1 });
  await assert.rejects(p, (e) => e.code === "stale");
  assert.equal(w.terminated, 1);
  assert.equal(isPdfExportRunning(), false);
});

test("worker errors, crashes and invalid results release the busy state and reject", async () => {
  for (const [emit, code] of [
    [(w, id) => w.emit("message", { type: "error", id, message: "boom", kind: "failed" }), "worker"],
    [(w, id) => w.emit("message", { type: "error", id, message: "too long", kind: "limit" }), "limit"],
    [(w) => w.emit("error", {}), "worker"],
    [(w) => w.emit("messageerror", {}), "worker"],
    [(w, id) => w.emit("message", { type: "result", id, bytes: new ArrayBuffer(0), pages: 1 }), "invalid"],
    [(w, id) => w.emit("message", { type: "result", id, bytes: pdfBytes(), pages: 1.5 }), "invalid"],
    [(w, id) => w.emit("message", { type: "result", id, bytes: "pdf", pages: 1 }), "invalid"],
  ]) {
    const w = fakeWorker();
    const p = run(w, { timeoutMs: 2000 });
    emit(w, w.sent[0].id);
    await assert.rejects(p, (e) => e.code === code, code);
    assert.equal(w.terminated, 1);
    assert.equal(isPdfExportRunning(), false);
  }
});

test("a worker that cannot be created releases the busy state", async () => {
  await assert.rejects(
    runPdfExport({
      createWorker: () => {
        throw new Error("no worker support");
      },
      payload,
    }),
    /no worker support/,
  );
  assert.equal(isPdfExportRunning(), false);
});

test("elapsed deadline rejects even when the timer has not run", async () => {
  const w = fakeWorker();
  let time = 10;
  const p = run(w, { startedAt: time, now: () => time });
  time += PDF_DEADLINE_MS;
  w.emit("message", { type: "result", id: w.sent[0].id, bytes: pdfBytes(), pages: 1 });
  await assert.rejects(p, (e) => e.code === "timeout");
  assert.equal(w.terminated, 1);
  assert.equal(isPdfExportRunning(), false);
});

test("rejects out-of-range pages and malformed PDF envelope", async () => {
  for (const [pages, bytes] of [
    [0, pdfBytes()],
    [301, pdfBytes()],
    [1, new TextEncoder().encode("not pdf %%EOF")],
    [1, new TextEncoder().encode("%PDF-1.7 truncated")],
  ]) {
    const w = fakeWorker();
    const p = run(w);
    w.emit("message", { type: "result", id: w.sent[0].id, bytes, pages });
    await assert.rejects(p, (e) => e.code === "invalid");
    assert.equal(w.terminated, 1);
  }
});

test("final download boundary checks both elapsed time and context", () => {
  assert.doesNotThrow(() => assertPdfDownloadCurrent({ startedAt: 0, now: () => 29999 }));
  assert.throws(
    () => assertPdfDownloadCurrent({ startedAt: 0, now: () => 30000 }),
    (e) => e.code === "timeout",
  );
  assert.throws(
    () => assertPdfDownloadCurrent({ startedAt: 0, now: () => 1, isCurrent: () => false }),
    (e) => e.code === "stale",
  );
});
