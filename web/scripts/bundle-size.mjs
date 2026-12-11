// Bundle-size budget for the static export (issue #288, UX-025). Run after `npm run build:static`:
//   node scripts/bundle-size.mjs            measure web/out and compare with bench/bundle-baseline.json
//   node scripts/bundle-size.mjs --write    record the measurement as the new baseline (review the diff)
// Sizes are gzip level 9 bytes of the JS and CSS files each route's HTML references, plus the site-wide totals.
// Chunk file names carry content hashes, so everything is keyed by route, not by file name.
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";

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
  return { totalJsGzip: js, totalCssGzip: css, routeFirstLoadGzip: Object.fromEntries(Object.entries(routes).sort(([a], [b]) => (a < b ? -1 : 1))) };
}

export const TOLERANCE = 0.05; // provisional: 5 percent growth allowed until the owner freezes thresholds

/** Returns the list of regressions of `cur` against `base` (growth beyond tolerance, or a missing route). */
export function compare(base, cur, tol = TOLERANCE) {
  const bad = [];
  const chk = (name, b, c) => {
    if (c === undefined) bad.push(`${name}: route/metric disappeared (baseline ${b})`);
    else if (c > b * (1 + tol)) bad.push(`${name}: ${b} -> ${c} gzip bytes (> ${Math.round(tol * 100)}% over baseline)`);
  };
  chk("totalJsGzip", base.totalJsGzip, cur.totalJsGzip);
  chk("totalCssGzip", base.totalCssGzip, cur.totalCssGzip);
  for (const [r, b] of Object.entries(base.routeFirstLoadGzip)) chk(`route ${r}`, b, cur.routeFirstLoadGzip[r]);
  for (const r of Object.keys(cur.routeFirstLoadGzip)) if (!(r in base.routeFirstLoadGzip)) bad.push(`route ${r}: new route has no baseline (run with --write and review)`);
  return bad;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cur = measure();
  if (process.argv.includes("--write")) {
    const doc = {
      schema: "ux-bundle-baseline/1",
      toleranceProvisional: TOLERANCE,
      environment: { node: process.version, platform: process.platform, next: JSON.parse(readFileSync(join(root, "node_modules/next/package.json"), "utf8")).version },
      ...cur,
    };
    writeFileSync(baselinePath, `${JSON.stringify(doc, null, 2)}\n`);
    console.log(`baseline written: ${Object.keys(cur.routeFirstLoadGzip).length} routes`);
  } else {
    const base = JSON.parse(readFileSync(baselinePath, "utf8"));
    const bad = compare(base, cur);
    if (bad.length) {
      console.error(`bundle budget exceeded:\n${bad.join("\n")}`);
      process.exit(1);
    }
    console.log(`bundle budget ok: ${Object.keys(cur.routeFirstLoadGzip).length} routes, js ${cur.totalJsGzip} css ${cur.totalCssGzip} gzip bytes`);
  }
}
