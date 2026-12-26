// Pure tests for the scoped PDF export exception of the bundle budget (issue #288, owner decision on PR #312 for #311).
// They run against hand-built build models: no browser, no build output needed.
import {
  classify,
  compare,
  compareWithException,
  deployableJsGzip,
  loadGroups,
  normalizeAsset,
  PDF_APPROVED,
  validateException,
  validateRequests,
} from "../../scripts/bundle-size.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const BASE = { totalJsGzip: 1_000_000, totalCssGzip: 40_000, routeFirstLoadGzip: { "/a": 500_000, "/b": 600_000 } };
const CFG = {
  schema: "ux-pdf-exception/1",
  version: 1,
  module: PDF_APPROVED.module,
  entryMarker: "artex-pdf-export-entry/v1",
  limits: { exclusiveJsGzip: 768000, fontsDiskBytes: 524288 },
};
const p = (n) => `_next/static/chunks/${n}.js`;
const font = (n) => `_next/static/media/${n}.ttf`;

/** Ordinary JS fixed at `ordinary` gzip bytes; the PDF anchor + worker bootstrap sum to `pdf` gzip bytes; optional font. */
function model({
  ordinary = 1_000_000,
  pdf = 768_000,
  fontBytes = 0,
  eager = [],
  extraGroups = [],
  extraFiles = {},
} = {}) {
  const files = {
    [p("main")]: { gzip: ordinary, raw: ordinary * 3, kind: "js" },
    [p("anchor")]: { gzip: pdf - 1000, raw: pdf * 3, kind: "js" },
    [p("worker")]: { gzip: 1000, raw: 2000, kind: "js" },
    ...extraFiles,
  };
  if (fontBytes) files[font("pdf")] = { gzip: fontBytes, raw: fontBytes, kind: "font" };
  const groups = [
    // the lazy loader, held by the ordinary main chunk, loads the worker bootstrap together with the worker module
    { holder: p("main"), members: [p("anchor"), p("worker")] },
    ...(fontBytes ? [{ holder: p("anchor"), members: [font("pdf")] }] : []),
    ...extraGroups,
  ];
  return { files, eager: [p("main"), ...eager], groups, anchors: [p("anchor")] };
}
const cur = (m, over = {}) => ({ ...BASE, totalJsGzip: deployableJsGzip(m), ...over });
const gate = (m, over, cfg = CFG) => compareWithException(BASE, cur(m, over), classify(m, cfg));

test("exactly on the PDF limit passes, one byte over fails", () => {
  assert.deepEqual(gate(model({ pdf: 768_000 })), []);
  const bad = gate(model({ pdf: 768_001 }));
  assert.equal(bad.length >= 1, true);
  assert.match(bad.join("\n"), /PDF-exclusive lazy JS: 768001/);
});

test("ordinary JS keeps the 5 percent tolerance, raw total keeps +768000", () => {
  assert.deepEqual(gate(model({ ordinary: 1_050_000 })), []);
  assert.match(gate(model({ ordinary: 1_050_001 })).join("\n"), /ordinary JS totalJsGzip/);
  const m = model({ ordinary: 1_050_000, pdf: 768_000 });
  assert.equal(deployableJsGzip(m), 1_818_000); // baseline*1.05 + 768000, still ok
  assert.deepEqual(gate(m), []);
});

test("an eager asset in the PDF group never receives the exception", () => {
  const m = model({ pdf: 700_000, eager: [p("worker")] });
  const c = classify(m, CFG);
  assert.equal(c.pdfJs.includes(p("worker")), false);
  assert.equal(c.pdfJsGzip, 700_000 - 1000);
  // an eager entry chunk disables the exception: everything is ordinary and the old 5 percent rule fails the total
  const e = model({ pdf: 700_000, eager: [p("anchor")] });
  assert.equal(classify(e, CFG).active, false);
  assert.match(gate(e).join("\n"), /totalJsGzip/);
});

test("an unclassified asset (not in any PDF load group) is ordinary", () => {
  const m = model({ pdf: 700_000, extraFiles: { [p("stray")]: { gzip: 60_000, raw: 1, kind: "js" } } });
  const c = classify(m, CFG);
  assert.equal(c.pdfJs.includes(p("stray")), false);
  assert.match(gate(m).join("\n"), /ordinary JS totalJsGzip/);
});

test("growth of shared JS is rejected even if it sits in the PDF group", () => {
  // the worker chunk is also loaded by a non-PDF lazy group: shared, so ordinary
  const m = model({
    pdf: 700_000,
    extraGroups: [{ holder: p("main"), members: [p("worker"), p("other")] }],
    extraFiles: { [p("other")]: { gzip: 1, raw: 1, kind: "js" } },
  });
  const c = classify(m, CFG);
  assert.equal(c.pdfJs.includes(p("worker")), false);
  const big = { ...m, files: { ...m.files, [p("worker")]: { gzip: 60_000, raw: 1, kind: "js" } } };
  assert.match(compareWithException(BASE, cur(big), classify(big, CFG)).join("\n"), /ordinary JS totalJsGzip/);
});

test("a duplicated reference counts the asset once", () => {
  const dup = model({
    pdf: 700_000,
    extraGroups: [
      { holder: p("main"), members: [p("anchor"), p("worker")] },
      { holder: p("anchor"), members: [p("worker")] },
    ],
  });
  const single = model({ pdf: 700_000 });
  assert.equal(classify(dup, CFG).pdfJsGzip, classify(single, CFG).pdfJsGzip);
  assert.equal(deployableJsGzip(dup), deployableJsGzip(single));
  const text = 'a=["/_next/static/chunks/x.js","static/chunks/x.js","static/chunks/x.js?v=1"]';
  const g = loadGroups("h.js", text, new Set(["_next/static/chunks/x.js"]));
  assert.deepEqual(g, [{ holder: "h.js", members: ["_next/static/chunks/x.js"] }]);
  assert.equal(normalizeAsset(".next/static/chunks/x.js"), "_next/static/chunks/x.js");
});

test("a missing or new route fails with the exception active", () => {
  const m = model();
  const c = classify(m, CFG);
  assert.equal(c.active, true);
  assert.equal(compareWithException(BASE, { ...cur(m), routeFirstLoadGzip: { "/a": 500_000 } }, c).length, 1);
  assert.equal(
    compareWithException(BASE, { ...cur(m), routeFirstLoadGzip: { ...BASE.routeFirstLoadGzip, "/c": 1 } }, c).length,
    1,
  );
  assert.equal(compareWithException(BASE, { ...cur(m), totalCssGzip: 42_001 }, c).length, 1);
  assert.equal(
    compareWithException(BASE, { ...cur(m), routeFirstLoadGzip: { "/a": 525_001, "/b": 600_000 } }, c).length,
    1,
  );
});

test("PDF-only font limit is enforced on disk bytes", () => {
  assert.deepEqual(gate(model({ pdf: 700_000, fontBytes: 524_288 })), []);
  assert.match(gate(model({ pdf: 700_000, fontBytes: 524_289 })).join("\n"), /PDF-only fonts: 524289/);
  // a font also referenced by a stylesheet is not PDF-only and does not count toward the font cap
  const m = model({
    pdf: 700_000,
    fontBytes: 600_000,
    extraGroups: [{ holder: "_next/static/chunks/site.css", members: [font("pdf")] }],
    extraFiles: { "_next/static/chunks/site.css": { gzip: 1, raw: 1, kind: "css" } },
  });
  assert.equal(classify(m, CFG).pdfFonts.length, 0);
});

test("without an exception config the behaviour is the old one", () => {
  const m = model({ pdf: 768_000 });
  const c = classify(m, null);
  assert.equal(c.active, false);
  assert.deepEqual(compareWithException(BASE, cur(m), c), compare(BASE, cur(m)));
  assert.equal(compareWithException(BASE, cur(m), c).length, 1); // 1.768M > 1.05M
  // the approved module absent from the build (main before #312): inactive, old rules
  const none = { ...model(), anchors: [] };
  assert.equal(classify(none, CFG).active, false);
  // ambiguous marker: fail closed
  assert.equal(classify({ ...model(), anchors: [p("anchor"), p("main")] }, CFG).active, false);
});

test("an anchor chunk loaded by two unrelated holders is shared: nothing is excepted", () => {
  const m = model({
    pdf: 768_000,
    extraGroups: [{ holder: p("other-lazy"), members: [p("anchor"), p("sibling")] }],
    extraFiles: { [p("other-lazy")]: { gzip: 1, raw: 1, kind: "js" }, [p("sibling")]: { gzip: 1, raw: 1, kind: "js" } },
  });
  const c = classify(m, CFG);
  assert.equal(c.active, false);
  assert.match(c.notes.join(), /2 chunks outside the PDF set/);
  assert.match(gate(m).join("\n"), /totalJsGzip/); // old 5 percent rule fails the total
});

test("a font referenced only by a non-PDF lazy chunk still counts toward the font cap", () => {
  const m = model({
    pdf: 700_000,
    extraGroups: [{ holder: p("lazy-other"), members: [font("stray")] }],
    extraFiles: {
      [p("lazy-other")]: { gzip: 1, raw: 1, kind: "js" },
      [font("stray")]: { gzip: 1, raw: 524_289, kind: "font" },
    },
  });
  const c = classify(m, CFG);
  assert.deepEqual(c.unattributedFonts, [font("stray")]);
  assert.match(gate(m).join("\n"), /PDF-only fonts: 524289/);
  // site fonts referenced from a stylesheet or eager do not count
  const site = model({
    pdf: 700_000,
    extraGroups: [{ holder: "_next/static/chunks/site.css", members: [font("site")] }],
    extraFiles: {
      "_next/static/chunks/site.css": { gzip: 1, raw: 1, kind: "css" },
      [font("site")]: { gzip: 1, raw: 900_000, kind: "font" },
    },
  });
  assert.deepEqual(gate(site), []);
});

test("a config cannot raise a ceiling or add a module", () => {
  assert.deepEqual(validateException(CFG), []);
  assert.equal(validateException({ ...CFG, limits: { ...CFG.limits, exclusiveJsGzip: 768001 } }).length, 1);
  assert.equal(validateException({ ...CFG, limits: { ...CFG.limits, fontsDiskBytes: 600_000 } }).length, 1);
  assert.equal(validateException({ ...CFG, module: "web/src/lib/other.ts" }).length, 1);
  assert.equal(validateException({ ...CFG, modules: ["x"] }).length, 1);
  assert.equal(validateException({ ...CFG, entryMarker: "short" }).length, 1);
});

test("browser request validation flags PDF assets outside the PDF choice", () => {
  const c = classify(model({ fontBytes: 1000 }), CFG);
  assert.deepEqual(validateRequests(c, ["/_next/static/chunks/main.js", "/dashboard/"]), []);
  assert.equal(validateRequests(c, ["/_next/static/chunks/worker.js", `/${font("pdf")}`]).length, 2);
  assert.deepEqual(validateRequests(c, ["/_next/static/chunks/worker.js"], { allowPdf: true }), []);
});

test("malformed string arrays do not create an attributed load group", () => {
  const known = new Set([p("anchor"), p("worker")]);
  const malformed = '[""' + ' ""'.repeat(20000) + ' "' + p("anchor") + '"';
  const groups = loadGroups(p("main"), malformed, known);
  assert.deepEqual(groups, [{ holder: p("main"), members: [p("anchor")] }]);
  assert.deepEqual(loadGroups(p("main"), '["' + p("anchor") + '" "' + p("worker") + '"]', known), [
    { holder: p("main"), members: [p("anchor")] },
    { holder: p("main"), members: [p("worker")] },
  ]);
});

test("reserved local PDF fonts count and cannot be requested during ordinary navigation", () => {
  const path = "fonts/pdf/Geist-Regular.ttf";
  const m = model({ pdf: 700_000, extraFiles: { [path]: { kind: "font", raw: 524289, gzip: 1 } }, eager: [path] });
  const c = classify(m, CFG);
  assert.deepEqual(c.reservedFonts, [path]);
  assert.match(gate(m).join("\n"), /PDF-only fonts: 524289/);
  assert.equal(validateRequests(c, ["/" + path]).length, 1);
  assert.deepEqual(loadGroups(p("anchor"), 'fetch("/' + path + '")', new Set([path])), [
    { holder: p("anchor"), members: [path] },
  ]);
});

test("shared worker siblings stay ordinary and are reported separately", () => {
  const m = model({ pdf: 700_000, eager: [p("worker")] });
  const c = classify(m, CFG);
  assert.deepEqual(c.ordinaryWorkerJs, [p("worker")]);
  assert.ok(!c.pdfJs.includes(p("worker")));
});
