import { FONT_SPECS } from "./finding-report-font-metrics.mjs";
import { loadPdfFonts, MAX_FONT_BYTES_TOTAL } from "./finding-report-fonts.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("../../public/fonts/pdf/", import.meta.url));
const real = Object.fromEntries(
  Object.entries(FONT_SPECS).map(([slot, s]) => [s.path, readFileSync(join(dir, s.path.split("/").pop()))]),
);

/** A fetch that serves the real files in `chunk` byte pieces; `hooks` can change one answer. */
function fakeFetch({ chunk = 4096, override = {}, calls = [] } = {}) {
  const fn = async (url, init) => {
    calls.push({ url, init });
    const o = override[url];
    if (o?.hang) {
      return new Promise((_, reject) =>
        init.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true }),
      );
    }
    if (o?.status) return { ok: false, status: o.status, headers: new Headers(), body: null };
    const data = o?.bytes ?? real[url];
    let at = 0;
    const body = new ReadableStream({
      pull(controller) {
        if (init.signal.aborted) return controller.error(new Error("aborted"));
        if (at >= data.length) return controller.close();
        controller.enqueue(data.subarray(at, at + chunk));
        at += chunk;
      },
    });
    return { ok: true, status: 200, headers: new Headers(o?.headers ?? {}), body };
  };
  fn.calls = calls;
  return fn;
}

test("the sizes in FONT_SPECS fit the approved 512 KiB font budget in total", () => {
  const total = Object.values(FONT_SPECS).reduce((a, s) => a + s.bytes, 0);
  assert.ok(total <= MAX_FONT_BYTES_TOTAL, `${total} <= ${MAX_FONT_BYTES_TOTAL}`);
  assert.equal(MAX_FONT_BYTES_TOTAL, 524_288);
});

test("loads the three fixed fonts with same-origin, no-redirect, abortable requests and verifies size and SHA-256", async () => {
  const f = fakeFetch();
  const fonts = await loadPdfFonts({ fetchImpl: f });
  assert.deepEqual(Object.keys(fonts).sort(), ["bold", "mono", "regular"]);
  assert.equal(f.calls.length, 3);
  for (const c of f.calls) {
    assert.match(c.url, /^\/fonts\/pdf\/[A-Za-z-]+\.ttf$/);
    assert.equal(c.init.redirect, "error");
    assert.equal(c.init.credentials, "same-origin");
    assert.ok(c.init.signal instanceof AbortSignal);
  }
  for (const [slot, spec] of Object.entries(FONT_SPECS)) {
    assert.equal(createHash("sha256").update(fonts[slot]).digest("hex"), spec.sha256);
  }
});

test("a font that grows beyond its recorded size is cut off while streaming (cumulative cap)", async () => {
  const slot = Object.keys(FONT_SPECS)[0];
  const spec = FONT_SPECS[slot];
  const big = new Uint8Array(spec.bytes + 100_000);
  let pulled = 0;
  const f = fakeFetch({ chunk: 8192, override: { [spec.path]: { bytes: big } } });
  const wrapped = async (url, init) => {
    const res = await f(url, init);
    if (url === spec.path) {
      const reader = res.body.getReader();
      res.body = new ReadableStream({
        async pull(c) {
          const r = await reader.read();
          if (r.done) return c.close();
          pulled += r.value.length;
          c.enqueue(r.value);
        },
      });
    }
    return res;
  };
  await assert.rejects(loadPdfFonts({ fetchImpl: wrapped }), /larger than allowed/);
  assert.ok(pulled <= spec.bytes + 8192, `stopped reading after ${pulled} bytes`);
});

test("a declared Content-Length above the cap is refused before any byte is read", async () => {
  const spec = Object.values(FONT_SPECS)[1];
  const f = fakeFetch({ override: { [spec.path]: { headers: { "content-length": String(spec.bytes * 10) } } } });
  await assert.rejects(loadPdfFonts({ fetchImpl: f }), /larger than allowed/);
});

test("a truncated or altered font is rejected (size and checksum)", async () => {
  const spec = Object.values(FONT_SPECS)[0];
  const short = real[spec.path].subarray(0, spec.bytes - 10);
  await assert.rejects(
    loadPdfFonts({ fetchImpl: fakeFetch({ override: { [spec.path]: { bytes: short } } }) }),
    /unexpected size/,
  );
  const flipped = Uint8Array.from(real[spec.path]);
  flipped[1000] ^= 0xff;
  await assert.rejects(
    loadPdfFonts({ fetchImpl: fakeFetch({ override: { [spec.path]: { bytes: flipped } } }) }),
    /checksum/,
  );
});

test("HTTP errors and redirects fail the whole load", async () => {
  const spec = Object.values(FONT_SPECS)[2];
  await assert.rejects(
    loadPdfFonts({ fetchImpl: fakeFetch({ override: { [spec.path]: { status: 500 } } }) }),
    /HTTP 500/,
  );
  const redirecting = async (url, init) => {
    assert.equal(init.redirect, "error");
    throw new TypeError("redirect mode is set to error");
  };
  await assert.rejects(loadPdfFonts({ fetchImpl: redirecting }), /redirect/);
});

test("a hung font request is stopped by the abort signal and the other requests are aborted too", async () => {
  const spec = Object.values(FONT_SPECS)[0];
  const calls = [];
  const f = fakeFetch({ override: { [spec.path]: { hang: true } }, calls });
  const ctl = new AbortController();
  const p = loadPdfFonts({ fetchImpl: f, signal: ctl.signal });
  await new Promise((r) => setTimeout(r, 30));
  ctl.abort();
  await assert.rejects(p, /aborted/);
  assert.ok(
    calls.every((c) => c.init.signal.aborted),
    "every request signal is aborted",
  );
  await assert.rejects(loadPdfFonts({ fetchImpl: f, signal: ctl.signal }), /aborted/); // already aborted: no request at all
});

test("without crypto.subtle (plain http page) the exact size still has to match", async () => {
  const fonts = await loadPdfFonts({ fetchImpl: fakeFetch(), subtle: null });
  assert.equal(fonts.regular.length, FONT_SPECS.regular.bytes);
});
