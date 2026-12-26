// Bounded loader of the three fixed PDF fonts (issue #311). Only the same-origin paths of FONT_SPECS can be fetched
// (no argument names a URL); the response is read as a stream with a cumulative byte cap, redirects are an error, the
// caller's AbortSignal stops every request, and every file must have exactly the recorded size and SHA-256.
import { FONT_SPECS } from "./finding-report-font-metrics.mjs";

export const MAX_FONT_BYTES_TOTAL = 524_288; // 512 KiB on disk for all PDF fonts (owner-approved ceiling, issue #288)

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function readCapped(res, cap, signal, spec) {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > cap) throw new Error(`PDF font ${spec.path} is larger than allowed`);
  if (!res.body) throw new Error(`PDF font ${spec.path} has no readable body`);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      if (signal?.aborted) throw new Error("aborted");
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) throw new Error(`PDF font ${spec.path} is larger than allowed`);
      chunks.push(value);
    }
  } catch (e) {
    try {
      await reader.cancel();
    } catch {
      // the stream is already closed
    }
    throw e;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

/**
 * Loads {regular, bold, mono} as Uint8Array. `fetchImpl`, `specs` and `subtle` can be replaced in tests; production
 * callers pass only `signal`. Rejects, with no partial result, on any HTTP error, redirect, oversize, abort or mismatch.
 */
export async function loadPdfFonts({
  signal,
  fetchImpl = globalThis.fetch,
  specs = FONT_SPECS,
  subtle = globalThis.crypto?.subtle,
  maxTotal = MAX_FONT_BYTES_TOTAL,
} = {}) {
  if (typeof subtle?.digest !== "function")
    throw new Error("PDF font integrity verification requires Web Crypto (HTTPS or localhost).");
  const budget = { left: maxTotal };
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  if (signal?.aborted) throw new Error("aborted");
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    const entries = await Promise.all(
      Object.entries(specs).map(async ([slot, spec]) => {
        const res = await fetchImpl(spec.path, {
          credentials: "same-origin",
          cache: "force-cache",
          redirect: "error",
          signal: controller.signal,
        });
        if (!res.ok) throw new Error(`PDF font ${spec.path} could not be loaded (HTTP ${res.status})`);
        const cap = Math.min(spec.bytes, budget.left);
        budget.left -= spec.bytes; // reserve: three exact sizes must fit the total
        if (budget.left < 0) throw new Error("PDF fonts exceed the allowed total size");
        const bytes = await readCapped(res, cap, controller.signal, spec);
        if (bytes.byteLength !== spec.bytes) throw new Error(`PDF font ${spec.path} has an unexpected size`);
        const digest = hex(await subtle.digest("SHA-256", bytes));
        if (digest !== spec.sha256) throw new Error(`PDF font ${spec.path} does not match its recorded checksum`);
        return [slot, bytes];
      }),
    );
    return Object.fromEntries(entries);
  } catch (e) {
    controller.abort(); // stop the other font requests at once
    throw e;
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}
