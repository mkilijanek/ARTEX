// Bundle-size budget for the static export (issue #288, UX-025). Run after `npm run build:static`:
//   node scripts/bundle-size.mjs            measure web/out and compare with bench/bundle-baseline.json
//   node scripts/bundle-size.mjs --write    record the measurement as the new baseline (review the diff)
// Sizes are gzip level 9 bytes of the JS and CSS files each route's HTML references, plus the site-wide totals.
// Chunk file names carry content hashes, so everything is keyed by route, not by file name.
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "out");
const baselinePath = join(root, "bench", "bundle-baseline.json");

const gz = new Map();
const gzSize = (file) => {
  if (!gz.has(file)) gz.set(file, gzipSync(readFileSync(join(out, file)), { level: 9 }).length);
  return gz.get(file);
};

function htmlFiles(dir, acc = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== "_next") htmlFiles(p, acc);
    } else if (e.name === "index.html") acc.push(p);
  }
  return acc;
}

export function measure() {
  statSync(out); // throws a clear ENOENT when build:static has not run
  const routes = {};
  for (const f of htmlFiles(out).sort()) {
    const html = readFileSync(f, "utf8");
    const files = new Set([...html.matchAll(/(?:src|href)="\/(_next\/static\/[^"?]+\.(?:js|css))"/g)].map((m) => m[1]));
    const route = `/${f.slice(out.length + 1, -"index.html".length)}`.replace(/\/$/, "") || "/";
    let bytes = 0;
    for (const x of [...files].sort()) bytes += gzSize(x);
    routes[route] = bytes;
  }
  let js = 0;
  let css = 0;
  const walk = (d) => {
    for (const e of readdirSync(join(out, d), { withFileTypes: true })) {
      const rel = `${d}/${e.name}`;
      if (e.isDirectory()) walk(rel);
      else if (e.name.endsWith(".js")) js += gzSize(rel);
      else if (e.name.endsWith(".css")) css += gzSize(rel);
    }
  };
  walk("_next/static");
  return {
    totalJsGzip: js,
    totalCssGzip: css,
    routeFirstLoadGzip: Object.fromEntries(Object.entries(routes).sort(([a], [b]) => (a < b ? -1 : 1))),
  };
}

export const TOLERANCE = 0.05; // provisional: 5 percent growth allowed until the owner freezes thresholds

/** Returns the list of regressions of `cur` against `base` (growth beyond tolerance, or a missing route). */
export function compare(base, cur, tol = TOLERANCE) {
  const bad = [];
  const chk = (name, b, c) => {
    if (c === undefined) bad.push(`${name}: route/metric disappeared (baseline ${b})`);
    else if (c > b * (1 + tol))
      bad.push(`${name}: ${b} -> ${c} gzip bytes (> ${Math.round(tol * 100)}% over baseline)`);
  };
  chk("totalJsGzip", base.totalJsGzip, cur.totalJsGzip);
  chk("totalCssGzip", base.totalCssGzip, cur.totalCssGzip);
  for (const [r, b] of Object.entries(base.routeFirstLoadGzip)) chk(`route ${r}`, b, cur.routeFirstLoadGzip[r]);
  for (const r of Object.keys(cur.routeFirstLoadGzip))
    if (!(r in base.routeFirstLoadGzip))
      bad.push(`route ${r}: new route has no baseline (run with --write and review)`);
  return bad;
}

// ---------------------------------------------------------------------------------------------------------------
// Scoped PDF export exception (issue #288, owner decision on PR #312 for #311). Everything below is additive: without
// an exception config, or while the approved module is not in the build, `compare` alone decides and nothing changes.
// The ceilings are hard-coded here on purpose: the config can only restate them, never raise them, and the baseline,
// the 5 percent tolerance and the route/CSS checks stay exactly as above.
//
// Attribution. Production Turbopack chunks carry no module paths, and no build artifact that was inspected maps a lazily
// imported module to its chunks (the client-reference-manifest lists eager client modules only, route-bundle-stats lists
// route first-load chunks, and there are no client source maps; the per-page react-loadable-manifest was not inspected).
// The approved worker entry therefore embeds a unique marker string (config.entryMarker), used at runtime so minification
// keeps it, and the one chunk containing it is the anchor; the main-thread adapter must not contain it. Everything else is decided by the emitted load graph, not by file names: chunk path literals in one array
// (Promise.all([...]), a worker's chunk list) are a load group that loads together. An asset is PDF-exclusive only if it
// is in a load group that contains the anchor, is not eager (referenced by any HTML, preload and prefetch included, or in
// the route first-load stats) and is in no load group held by a chunk outside the PDF set. Shared, eager, prefetched,
// unknown or ambiguous assets stay ordinary JS and never receive the exception (fail closed).
export const PDF_APPROVED = Object.freeze({
  schema: "ux-pdf-exception/1",
  version: 1,
  module: "web/src/lib/finding-report-pdf.worker.ts",
  exclusiveJsGzip: 768000, // 750 KiB gzip: lazy worker, bootstrap, renderer and dependencies
  fontsDiskBytes: 524288, // 512 KiB on disk: PDF-only fonts
});
export const exceptionPath = join(root, "bench", "bundle-exception-pdf.json");
const JS_EXT = /\.(?:js|mjs|cjs)$/;

/** Returns the problems of an exception config; an empty list means it restates exactly the approved exception. */
export function validateException(cfg) {
  if (!cfg || typeof cfg !== "object") return ["exception config is not an object"];
  const bad = [];
  if (cfg.schema !== PDF_APPROVED.schema) bad.push(`schema must be ${PDF_APPROVED.schema}`);
  if (cfg.version !== PDF_APPROVED.version) bad.push(`version must be ${PDF_APPROVED.version}`);
  if (cfg.module !== PDF_APPROVED.module) bad.push(`only the approved module ${PDF_APPROVED.module} may be excepted`);
  if (typeof cfg.entryMarker !== "string" || cfg.entryMarker.length < 16)
    bad.push("entryMarker must be a unique string of at least 16 characters");
  const lim = cfg.limits ?? {};
  for (const k of ["exclusiveJsGzip", "fontsDiskBytes"])
    if (lim[k] !== PDF_APPROVED[k])
      bad.push(`limits.${k} must equal the approved ${PDF_APPROVED[k]} (a config cannot raise a ceiling)`);
  for (const k of Object.keys(cfg))
    if (!["schema", "version", "module", "entryMarker", "limits", "approval"].includes(k)) bad.push(`unknown key ${k}`);
  return bad;
}

/** Normalizes a reference ("/_next/static/x.js", "static/x.js", ".next/static/x.js", with query or hash) to an out/-relative path. */
export function normalizeAsset(p) {
  let s = String(p)
    .split(/[?#]/)[0]
    .replace(/^\/+/, "")
    .replace(/^\.next\//, "_next/");
  if (s.startsWith("static/")) s = `_next/${s}`;
  return s;
}

// Require explicit comma separators; disallow escaped or nested bracket literals in load arrays.
// Ambiguous expressions are not treated as load groups. No optional repeated string/space pattern.
const REF =
  /["'`(]((?:\/?_next\/|\.next\/)?static\/(?:chunks|media)\/[^"'\`)\s\\,\]]+?\.(?:js|css|woff2?|ttf|otf|ts)|\/?fonts\/pdf\/[A-Za-z0-9._-]+\.(?:ttf|otf|woff2?))["'`)]/g;
const ARRAY = /\[\s*"[^"\\[\]]*"(?:\s*,\s*"[^"\\[\]]*")*\s*,?\s*\]/g;

/** Extracts literal load groups; scan covered ranges in order rather than rescanning them for each reference. */
export function loadGroups(holder, text, known) {
  const groups = [];
  const covered = [];
  const add = (members) => {
    const m = [...new Set(members.map(normalizeAsset))].filter((x) => known.has(x) && x !== holder);
    if (m.length) groups.push({ holder, members: m.sort() });
  };
  for (const a of text.matchAll(ARRAY)) {
    const lits = [...a[0].matchAll(/"([^"]*)"/g)].map((x) => x[1]);
    const before = text.slice(Math.max(0, a.index - 200), a.index).match(/"([^"]+\.js)"\s*,\s*$/);
    add(before ? [before[1], ...lits] : lits);
    covered.push([before ? a.index - before[0].length : a.index, a.index + a[0].length]);
  }
  let i = 0;
  for (const r of text.matchAll(REF)) {
    while (i < covered.length && covered[i][1] <= r.index) i++;
    if (i === covered.length || r.index < covered[i][0]) add([r[1]]);
  }
  return groups;
}

/** Reads the export (and web/.next when present) into the normalized build model used by `classify`. */
export function collectBuild(outDir = out, nextDir = join(root, ".next"), marker = null) {
  const files = {};
  const texts = {};
  const eager = new Set();
  const anyRef =
    /\/?fonts\/pdf\/[A-Za-z0-9._-]+\.(?:ttf|otf|woff2?)|(?:\/?_next\/|\.next\/)?static\/(?:chunks|media)\/[^"'`)\s\\,\]<>]+?\.(?:js|css|woff2?|ttf|otf)/g;
  const walkAll = (d) => {
    for (const e of readdirSync(join(outDir, d), { withFileTypes: true })) {
      const rel = d ? `${d}/${e.name}` : e.name;
      if (e.isDirectory()) walkAll(rel);
      else if (e.name.endsWith(".html"))
        for (const m of readFileSync(join(outDir, rel), "utf8").matchAll(anyRef)) eager.add(normalizeAsset(m[0]));
      else if (/\.(?:js|mjs|cjs|css|woff2?|ttf|otf)$/.test(e.name)) {
        const buf = readFileSync(join(outDir, rel));
        const kind = JS_EXT.test(e.name) ? "js" : e.name.endsWith(".css") ? "css" : "font";
        files[rel] = { gzip: gzipSync(buf, { level: 9 }).length, raw: buf.length, kind };
        if (kind !== "font") texts[rel] = buf.toString("latin1");
      }
    }
  };
  walkAll("");
  const known = new Set(Object.keys(files));
  const stats = join(nextDir, "diagnostics", "route-bundle-stats.json");
  if (existsSync(stats))
    for (const r of JSON.parse(readFileSync(stats, "utf8")))
      for (const p of r.firstLoadChunkPaths ?? []) eager.add(normalizeAsset(p));
  const groups = Object.entries(texts).flatMap(([holder, text]) => loadGroups(holder, text, known));
  const anchors = marker
    ? Object.keys(texts)
        .filter((f) => files[f].kind === "js" && texts[f].includes(marker))
        .sort()
    : [];
  return { files, eager: [...eager].filter((x) => known.has(x)).sort(), groups, anchors };
}

/**
 * Pure classifier over a normalized build model { files: {path: {gzip, raw, kind}}, eager: [path], groups: [{holder, members}],
 * anchors: [path] }. Returns { active, notes, pdfJs, pdfFonts, pdfJsGzip, pdfFontBytes }; inactive means nothing is excepted.
 */
export function classify(model, cfg) {
  const reservedFonts = Object.keys(model.files)
    .filter((p) => p.startsWith("fonts/pdf/") && model.files[p].kind === "font")
    .sort();
  const none = (notes) => ({
    active: false,
    notes,
    pdfJs: [],
    pdfFonts: [],
    reservedFonts,
    unattributedFonts: [],
    ordinaryWorkerJs: [],
    pdfJsGzip: 0,
    pdfFontBytes: 0,
  });
  if (!cfg) return none(["exception config absent"]);
  const anchors = [...new Set(model.anchors ?? [])].filter((a) => model.files[a]);
  if (anchors.length === 0) return none(["approved PDF module not found in the build"]);
  if (anchors.length > 1)
    return none([
      `entry marker found in ${anchors.length} chunks (${anchors.join(", ")}): ambiguous, nothing is excepted`,
    ]);
  const [anchor] = anchors;
  const eager = new Set(model.eager);
  if (eager.has(anchor)) return none([`PDF entry chunk ${anchor} is eager or prefetched: nothing is excepted`]);
  const S = new Set([anchor]);
  const rejected = new Set();
  for (let changed = true; changed; ) {
    changed = false;
    // candidates: the other members of the anchor's load groups and everything a PDF chunk loads (worker descendants, fonts)
    for (const g of model.groups) {
      if (!g.members.includes(anchor) && !S.has(g.holder)) continue;
      for (const m of g.members) if (!eager.has(m) && !rejected.has(m) && !S.has(m)) S.add(m), (changed = true);
    }
    for (const m of [...S]) {
      if (m === anchor) continue;
      // also loaded by a group that is neither held by the PDF set nor an entry group of the anchor: shared, so ordinary
      if (model.groups.some((g) => g.members.includes(m) && !S.has(g.holder) && !g.members.includes(anchor))) {
        S.delete(m);
        rejected.add(m);
        changed = true;
      }
    }
  }
  // Exactly one loader outside the PDF set may load the anchor. Several unrelated holders mean the anchor chunk is shared.
  const loaders = [
    ...new Set(model.groups.filter((g) => g.members.includes(anchor) && !S.has(g.holder)).map((g) => g.holder)),
  ];
  if (loaders.length !== 1)
    return none([
      `PDF entry chunk ${anchor} is loaded by ${loaders.length} chunks outside the PDF set (${loaders.join(", ")}): shared or unreachable, nothing is excepted`,
    ]);
  // Entry-loader siblings excluded as shared/eager remain ordinary; the browser can request these
  // on the PDF choice, but their bytes are never subtracted from the ordinary budget.
  const ordinaryWorkerJs = [
    ...new Set(model.groups.filter((g) => g.members.includes(anchor) || S.has(g.holder)).flatMap((g) => g.members)),
  ]
    .filter((p) => !S.has(p) && model.files[p].kind === "js")
    .sort();
  const pdfJs = [...S].filter((p) => model.files[p].kind === "js").sort();
  const pdfFonts = [...S].filter((p) => model.files[p].kind === "font").sort();
  // Fonts have no ordinary bucket in the baseline, so a deployed font that is neither eager nor referenced by a stylesheet
  // and that the graph cannot attribute to the PDF set still counts toward the PDF font cap (fail closed).
  const cssHeld = new Set(model.groups.filter((g) => model.files[g.holder]?.kind === "css").flatMap((g) => g.members));
  const unattributedFonts = Object.keys(model.files)
    .filter(
      (p) =>
        model.files[p].kind === "font" &&
        !S.has(p) &&
        (reservedFonts.includes(p) || (!eager.has(p) && !cssHeld.has(p))),
    )
    .sort();
  const raw = (list) => list.reduce((n, p) => n + model.files[p].raw, 0);
  return {
    active: true,
    notes: [`approved PDF module anchored in ${anchor}, loaded by ${loaders[0]}`],
    pdfJs,
    pdfFonts,
    reservedFonts,
    ordinaryWorkerJs,
    unattributedFonts,
    pdfJsGzip: pdfJs.reduce((n, p) => n + model.files[p].gzip, 0),
    pdfFontBytes: raw(pdfFonts) + raw(unattributedFonts),
  };
}

/** Gate with the exception. `cur.totalJsGzip` is the unique deployable JS total: every asset once, worker descendants included. */
export function compareWithException(base, cur, cls) {
  if (!cls?.active) return compare(base, cur); // no exception: exactly the old behaviour
  const ordinary = cur.totalJsGzip - cls.pdfJsGzip;
  const bad = compare(base, { ...cur, totalJsGzip: ordinary }).map((m) =>
    m.startsWith("totalJsGzip") ? `ordinary JS ${m}` : m,
  );
  const rawCap = Math.floor(base.totalJsGzip * (1 + TOLERANCE)) + PDF_APPROVED.exclusiveJsGzip;
  if (cur.totalJsGzip > rawCap)
    bad.push(
      `raw total JS: ${cur.totalJsGzip} gzip bytes > baseline*1.05 + ${PDF_APPROVED.exclusiveJsGzip} = ${rawCap}`,
    );
  if (cls.pdfJsGzip > PDF_APPROVED.exclusiveJsGzip)
    bad.push(`PDF-exclusive lazy JS: ${cls.pdfJsGzip} gzip bytes > ${PDF_APPROVED.exclusiveJsGzip}`);
  if (cls.pdfFontBytes > PDF_APPROVED.fontsDiskBytes)
    bad.push(`PDF-only fonts: ${cls.pdfFontBytes} bytes on disk > ${PDF_APPROVED.fontsDiskBytes}`);
  return bad;
}

/** Browser request validation: a scenario that did not choose PDF may not request any PDF-exclusive asset. */
export function validateRequests(cls, requested, { allowPdf = false } = {}) {
  if (allowPdf) return [];
  const pdf = new Set([...cls.pdfJs, ...cls.pdfFonts, ...(cls.reservedFonts ?? [])]);
  return [...new Set(requested.map(normalizeAsset))]
    .filter((p) => pdf.has(p))
    .map((p) => `PDF asset requested outside the PDF choice: ${p}`);
}

/** Unique deployable JS (gzip) of a build model: each path once, however many chunks or routes reference it. */
export const deployableJsGzip = (model) =>
  Object.values(model.files)
    .filter((f) => f.kind === "js")
    .reduce((n, f) => n + f.gzip, 0);

export function loadException() {
  if (!existsSync(exceptionPath)) return null;
  const cfg = JSON.parse(readFileSync(exceptionPath, "utf8"));
  const bad = validateException(cfg);
  if (bad.length) throw new Error(`invalid ${exceptionPath}:\n${bad.join("\n")}`);
  return cfg;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cur = measure();
  if (process.argv.includes("--write")) {
    const doc = {
      schema: "ux-bundle-baseline/1",
      toleranceProvisional: TOLERANCE,
      environment: {
        node: process.version,
        platform: process.platform,
        next: JSON.parse(readFileSync(join(root, "node_modules/next/package.json"), "utf8")).version,
      },
      ...cur,
    };
    writeFileSync(baselinePath, `${JSON.stringify(doc, null, 2)}\n`);
    console.log(`baseline written: ${Object.keys(cur.routeFirstLoadGzip).length} routes`);
  } else {
    const base = JSON.parse(readFileSync(baselinePath, "utf8"));
    const cfg = loadException();
    const model = collectBuild(out, join(root, ".next"), cfg?.entryMarker ?? null);
    const cls = classify(model, cfg);
    const total = deployableJsGzip(model);
    // `cur.totalJsGzip` walks _next/static only; the unique deployable total covers every .js in the export. The larger counts.
    const effective = cls.active ? Math.max(cur.totalJsGzip, total) : cur.totalJsGzip; // inactive: exactly the old measurement
    const bad = compareWithException(base, { ...cur, totalJsGzip: effective }, cls);
    if (existsSync(join(root, "..", PDF_APPROVED.module)) && !cls.active)
      bad.push("PDF export is present but its assets cannot be attributed");
    console.log(
      `raw measurements: unique deployable JS ${total} gzip bytes (_next/static only ${cur.totalJsGzip}), CSS ${cur.totalCssGzip}`,
    );
    console.log(`PDF exception ${cls.active ? "active" : "inactive"}: ${cls.notes.join("; ")}`);
    if (cls.active) {
      console.log(
        `  PDF-exclusive lazy JS ${cls.pdfJsGzip} gzip bytes (limit ${PDF_APPROVED.exclusiveJsGzip}); ordinary JS ${effective - cls.pdfJsGzip} (limit ${Math.floor(base.totalJsGzip * (1 + TOLERANCE))})`,
      );
      for (const p of cls.pdfJs) console.log(`    js   ${model.files[p].gzip} gzip bytes  ${p}`);
      console.log(`  PDF-only fonts ${cls.pdfFontBytes} bytes on disk (limit ${PDF_APPROVED.fontsDiskBytes})`);
      for (const p of cls.pdfFonts) console.log(`    font ${model.files[p].raw} bytes  ${p}`);
      for (const p of cls.unattributedFonts)
        console.log(`    font ${model.files[p].raw} bytes  ${p} (unattributed, counted toward the cap)`);
    }
    if (bad.length) {
      console.error(`bundle budget exceeded:\n${bad.join("\n")}`);
      process.exit(1);
    }
    console.log(
      `bundle budget ok: ${Object.keys(cur.routeFirstLoadGzip).length} routes, js ${cur.totalJsGzip} css ${cur.totalCssGzip} gzip bytes`,
    );
  }
}
