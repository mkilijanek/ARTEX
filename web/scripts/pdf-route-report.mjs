// Raw per-route first-load measurement against the committed baseline (issue #311 / #288), for the PR description.
//   node scripts/pdf-route-report.mjs [outDir] [baselineJson]
// Uses the same measure() as `npm run bench:bundle` and prints, per route, baseline, current, delta and the limit
// (baseline x 1.05), plus CSS and total JS. It changes nothing and never writes a baseline.

import { measure } from "./bundle-size.mjs";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const base = JSON.parse(readFileSync(process.argv[3] ?? join(root, "bench", "bundle-baseline.json"), "utf8"));
const cur = measure();
const rows = Object.entries(base.routeFirstLoadGzip).map(([r, b]) => {
  const c = cur.routeFirstLoadGzip[r];
  return { route: r, baseline: b, current: c, delta: c - b, limit: Math.floor(b * 1.05), ok: c <= b * 1.05 };
});
console.log(
  JSON.stringify(
    {
      totalJsGzip: cur.totalJsGzip,
      baselineTotalJsGzip: base.totalJsGzip,
      totalCssGzip: cur.totalCssGzip,
      baselineTotalCssGzip: base.totalCssGzip,
      routes: rows,
    },
    null,
    1,
  ),
);
console.log(
  `routes over limit: ${rows.filter((r) => !r.ok).length}; largest delta ${Math.max(...rows.map((r) => r.delta))} bytes (${rows.reduce((a, r) => (r.delta > a.delta ? r : a)).route})`,
);
