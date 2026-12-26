// Lifecycle of ONE PDF export (issue #311), independent of the DOM and of the PDF code, so it runs under node --test.
//
// The page starts a dedicated Web Worker only when the user picked PDF, sends it one typed request with a fresh request
// id and waits for the reply. One deadline of 30 s counts from the click (worker start, font download, parse, layout and
// serialisation all fall inside it). The worker is terminated on timeout, cancel (AbortSignal: unmount, navigation,
// another finding, account change) and after the answer. A reply with another id, a message of an unknown shape or one
// that arrives after the end is ignored. Only one export may run; the guard is released in `finally`.
export const PDF_DEADLINE_MS = 30_000;
export const MAX_PDF_PAGES = 300;
export const MAX_RESULT_BYTES = 48 * 1024 * 1024;

export class PdfExportError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "PdfExportError";
    this.code = code; // "busy" | "timeout" | "aborted" | "stale" | "worker" | "limit" | "invalid"
  }
}

// Both callers and the worker receiver use the same monotonic clock on the main thread.
export function assertPdfDownloadCurrent({
  startedAt,
  now = () => performance.now(),
  timeoutMs = PDF_DEADLINE_MS,
  signal,
  isCurrent = () => true,
}) {
  if (signal?.aborted || !isCurrent())
    throw new PdfExportError("The page changed while the PDF was being generated; nothing was downloaded.", "stale");
  if (now() - startedAt >= timeoutMs) throw new PdfExportError("The PDF export timed out.", "timeout");
}

function validPdfEnvelope(bytes) {
  return (
    String.fromCharCode(...bytes.subarray(0, 5)) === "%PDF-" &&
    /%%EOF[\r\n\t ]*$/.test(String.fromCharCode(...bytes.subarray(-32)))
  );
}

let running = false;
let counter = 0;
export const isPdfExportRunning = () => running;

// The id only correlates replies of this page's own worker; it is not a secret. It still comes from the platform
// CSPRNG so that no Math.random value is used for an identifier (code scanning js/insecure-randomness).
const randomTag = () => {
  const b = new Uint32Array(2);
  globalThis.crypto.getRandomValues(b);
  return b[0].toString(36) + b[1].toString(36);
};
const newRequestId = () => `pdf-${Date.now().toString(36)}-${++counter}-${randomTag()}`;

/**
 * @param {object} o
 * @param {() => {postMessage: Function, terminate: Function, addEventListener: Function, removeEventListener: Function}} o.createWorker
 * @param {{report: string, findingId: string, title: string, severity: string, stale: boolean}} o.payload
 * @param {AbortSignal} [o.signal] cancels the export (and terminates the worker)
 * @param {() => boolean} [o.isCurrent] false when the page context changed; the result is then discarded
 * @param {number} [o.startedAt] time of the click (ms since epoch); the deadline counts from here
 * @param {number} [o.timeoutMs]
 * @returns {Promise<{bytes: Uint8Array, pages: number}>}
 */
export function runPdfExport({
  createWorker,
  payload,
  signal,
  isCurrent = () => true,
  startedAt = performance.now(),
  timeoutMs = PDF_DEADLINE_MS,
  now = () => performance.now(),
}) {
  if (running) return Promise.reject(new PdfExportError("Another export is still running.", "busy"));
  running = true;
  return new Promise((resolve, reject) => {
    let worker = null;
    let timer = null;
    let finished = false;
    const id = newRequestId();

    const finish = (fn, value) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      if (worker) {
        worker.removeEventListener("message", onMessage);
        worker.removeEventListener("error", onError);
        worker.removeEventListener("messageerror", onError);
        try {
          worker.terminate();
        } catch {
          // already gone
        }
      }
      running = false;
      fn(value);
    };
    const fail = (message, code) => finish(reject, new PdfExportError(message, code));

    function onAbort() {
      fail("The export was cancelled.", "aborted");
    }
    function onError() {
      fail("The PDF generator stopped unexpectedly.", "worker");
    }
    function onMessage(ev) {
      const m = ev?.data;
      if (!m || typeof m !== "object" || m.id !== id) return; // late or foreign reply: ignored
      if (m.type === "error") {
        fail(
          typeof m.message === "string" ? m.message.slice(0, 300) : "The PDF could not be generated.",
          m.kind === "limit" ? "limit" : "worker",
        );
      } else if (m.type === "result") {
        const bytes = m.bytes instanceof ArrayBuffer ? new Uint8Array(m.bytes) : m.bytes;
        if (
          !(bytes instanceof Uint8Array) ||
          bytes.byteLength === 0 ||
          bytes.byteLength > MAX_RESULT_BYTES ||
          !Number.isInteger(m.pages) ||
          m.pages < 1 ||
          m.pages > MAX_PDF_PAGES ||
          !validPdfEnvelope(bytes)
        ) {
          fail("The PDF generator returned an invalid result.", "invalid");
        } else {
          try {
            assertPdfDownloadCurrent({ startedAt, now, timeoutMs, signal, isCurrent });
          } catch (e) {
            return finish(reject, e);
          }
          finish(resolve, { bytes, pages: m.pages });
        }
      }
    }

    try {
      if (signal?.aborted) return fail("The export was cancelled.", "aborted");
      const left = timeoutMs - (now() - startedAt);
      if (left <= 0) return fail("The PDF export timed out.", "timeout");
      timer = setTimeout(
        () =>
          fail(
            `The PDF export did not finish within ${Math.round(timeoutMs / 1000)} seconds and was stopped.`,
            "timeout",
          ),
        left,
      );
      signal?.addEventListener("abort", onAbort, { once: true });
      worker = createWorker();
      worker.addEventListener("message", onMessage);
      worker.addEventListener("error", onError);
      worker.addEventListener("messageerror", onError);
      worker.postMessage({ type: "render", id, ...payload });
    } catch (e) {
      fail(e instanceof Error ? e.message : "The PDF generator could not be started.", "worker");
    }
  });
}
