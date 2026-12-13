// Measurement helper for the PDF export exception (issue #311 / #288). Run after `npm run build:static`:
//   node scripts/pdf-asset-report.mjs [outDir]
// It reads the Turbopack worker loader that the page chunk contains (`.f("static/chunks/turbopack-worker-*.js",
// [chunk, ...])`), which names the worker entry and EVERY chunk the dedicated worker loads, and classifies each of
// them: a file is PDF-exclusive only if no exported HTML page references it and no chunk outside the worker's own list
// references it (the single `.f(...)` literal that creates the worker does not count as a reference, it is lazy). A
// file that fails the test is reported as ordinary. It reports raw and gzip sizes and the font bytes and gates nothing:
// the gate belongs to the #288 benchmark policy. Output is raw evidence for the PR description.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv[2] ?? join(root, "out");
const gzipOf = (buf) => gzipSync(buf, { level: 9 }).length;
const WORKER_LOADER = /\.f\("(static\/chunks\/turbopack-worker-[^"]+)",\[([^\]]*)\]\)/g;

const files = [];
const walk = (d) => {
  for (const e of readdirSync(join(out, d), { withFileTypes: true })) {
    const rel = `${d}/${e.name}`;
    if (e.isDirectory()) walk(rel);
    else files.push(rel);
  }
};
walk("_next/static");
const js = files.filter((f) => f.endsWith(".js"));
const body = Object.fromEntries(js.map((f) => [f, readFileSync(join(out, f), "utf8")]));
const size = Object.fromEntries(
  js.map((f) => [f, { raw: statSync(join(out, f)).size, gzip: gzipOf(readFileSync(join(out, f))) }]),
);

const htmlText = [];
const html = (d) => {
  for (const e of readdirSync(join(out, d), { withFileTypes: true })) {
    const p = join(d, e.name);
    if (e.isDirectory()) {
      if (e.name !== "_next") html(p);
    } else if (e.name.endsWith(".html")) htmlText.push(readFileSync(join(out, p), "utf8"));
  }
};
html(".");
const referencedByHtml = (name) => htmlText.some((t) => t.includes(name));

// 1. the worker loader literals (entry + chunk list)
const workerFiles = new Set();
const stripped = {};
for (const f of js) {
  const text = body[f];
  for (const m of text.matchAll(WORKER_LOADER)) {
    workerFiles.add(`_next/${m[1]}`);
    for (const c of m[2].matchAll(/"([^"]+)"/g)) workerFiles.add(`_next/${c[1]}`);
  }
  stripped[f] = text.replace(WORKER_LOADER, "");
}
// 2. classification
const classified = [...workerFiles].map((f) => {
  const name = f.split("/").pop();
  const evidence = [];
  if (!(f in size)) evidence.push("not emitted");
  if (referencedByHtml(name)) evidence.push("referenced by an exported HTML page");
  for (const other of js) {
    if (!workerFiles.has(other) && stripped[other].includes(name)) evidence.push(`referenced by ${other}`);
  }
  return { file: f, ...(size[f] ?? { raw: 0, gzip: 0 }), exclusive: evidence.length === 0, ordinaryBecause: evidence };
});
const exclusive = classified.filter((c) => c.exclusive);
const sum = (list, k) => list.reduce((a, c) => a + c[k], 0);

const fontDir = join(out, "fonts", "pdf");
let fontBytes = 0;
try {
  for (const e of readdirSync(fontDir)) if (e.endsWith(".ttf")) fontBytes += statSync(join(fontDir, e)).size;
} catch {
  // no fonts directory
}
const totalGzip = js.reduce((a, f) => a + size[f].gzip, 0);
const totalRaw = js.reduce((a, f) => a + size[f].raw, 0);
const exclusiveGzip = sum(exclusive, "gzip");
console.log(
  JSON.stringify(
    {
      totalJsFiles: js.length,
      totalJsGzip: totalGzip,
      totalJsRaw: totalRaw,
      workerChunks: classified,
      pdfExclusiveJsGzip: exclusiveGzip,
      pdfExclusiveJsRaw: sum(exclusive, "raw"),
      ordinaryJsGzip: totalGzip - exclusiveGzip,
      workerChunksCountedAsOrdinary: classified.filter((c) => !c.exclusive).map((c) => c.file),
      pdfFontBytesOnDisk: fontBytes,
      strayRawWorkerSourceAssets: files.filter((f) => /finding-report-pdf\.worker\..*\.ts$/.test(f)),
    },
    null,
    2,
  ),
);
