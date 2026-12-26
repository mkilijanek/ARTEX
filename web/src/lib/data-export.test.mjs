import { assetExportRecord, assetsCsv, assetsJson } from "./assets-export.ts";
import { coverageCsv, coverageJson } from "./coverage-export.ts";
import {
  buildCsv,
  buildGraphSvg,
  buildJson,
  csvField,
  escapeXml,
  exportFileName,
  fetchAllPages,
} from "./data-export.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("csvField quotes commas, quotes and newlines per RFC 4180", () => {
  assert.equal(csvField("plain"), "plain");
  assert.equal(csvField("a,b"), '"a,b"');
  assert.equal(csvField('say "hi"'), '"say ""hi"""');
  assert.equal(csvField("l1\nl2"), '"l1\nl2"');
  assert.equal(csvField("l1\r\nl2"), '"l1\r\nl2"');
  assert.equal(csvField(null), "");
  assert.equal(csvField(undefined), "");
  assert.equal(csvField(true), "true");
  assert.equal(csvField(["a", "b"]), "a; b");
});

test("csvField neutralises formula injection", () => {
  for (const v of ["=1+1", "+1", "-1+2", "@SUM(A1)", "\tx", "\rx"]) {
    assert.ok(csvField(v).replace(/^"/, "").startsWith("'"), v);
  }
  assert.equal(csvField("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
  assert.equal(csvField(-5), "-5"); // real numbers are not text formulas
  assert.equal(csvField("a=b"), "a=b");
});

test("buildCsv uses CRLF, header, optional BOM", () => {
  assert.equal(buildCsv(["a", "b"], [[1, "x,y"]]), 'a,b\r\n1,"x,y"\r\n');
  assert.ok(buildCsv(["a"], [], { bom: true }).startsWith("﻿a"));
});

test("buildJson is indented", () => {
  assert.equal(buildJson({ a: [1] }), '{\n  "a": [\n    1\n  ]\n}\n');
});

test("exportFileName is date stamped and sanitised", () => {
  const d = new Date("2026-03-04T10:00:00Z");
  assert.equal(exportFileName("task-12-coverage", "csv", d), "task-12-coverage-20260304.csv");
  assert.equal(exportFileName("../../etc/x y", "json", d), "etc-x-y-20260304.json");
});

test("escapeXml escapes markup and drops control characters", () => {
  assert.equal(
    escapeXml('<script>alert("x")&\'</script>'),
    "&lt;script&gt;alert(&quot;x&quot;)&amp;&#39;&lt;/script&gt;",
  );
  assert.equal(escapeXml("a\u0000b\u0008c"), "abc");
});

test("buildGraphSvg is standalone and escapes hostile labels", () => {
  const svg = buildGraphSvg(
    [
      { id: "a", x: 0, y: 0, size: 30, fill: "#3b82f6", stroke: "#000", label: '<script>alert("x")</script> & "q"' },
      { id: "b", x: 100, y: 50, size: 20, fill: 'red" onload="x', stroke: "#64748b", dashed: true, label: "b" },
    ],
    [
      { source: "a", target: "b" },
      { source: "a", target: "missing" },
    ],
    { title: "T <x>" },
  );
  assert.ok(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(!svg.includes("<script"));
  assert.ok(svg.includes("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &quot;q&quot;"));
  assert.ok(!svg.includes("onload"));
  assert.ok(!/href|<image|url\(/.test(svg));
  assert.equal((svg.match(/<line /g) ?? []).length, 1);
  assert.equal((svg.match(/<circle /g) ?? []).length, 2);
  assert.ok(svg.includes("<title>T &lt;x&gt;</title>"));
});

test("buildGraphSvg handles an empty graph", () => {
  const svg = buildGraphSvg([], []);
  assert.ok(svg.includes("viewBox"));
  assert.ok(svg.trimEnd().endsWith("</svg>"));
});

const nodes = [
  { key: "c1", kind: "company", label: "=Evil, Inc", tested: false, in_scope: true, company_id: 1 },
  {
    key: "d1",
    kind: "root_domain",
    label: "example.com",
    tested: true,
    in_scope: true,
    asset_id: 7,
    domain: "example.com",
  },
];
const edges = [{ src: "d1", dst: "c1" }];

test("coverageCsv emits node and edge rows with the same column count", () => {
  const csv = coverageCsv(nodes, edges);
  const lines = csv.trimEnd().split("\r\n");
  assert.equal(lines.length, 4);
  assert.ok(lines[0].startsWith("record_type,key,kind,label,tested,in_scope"));
  assert.ok(lines[1].startsWith('node,c1,company,"\'=Evil, Inc",false,true'));
  assert.ok(lines[3].startsWith("edge,"));
  assert.ok(lines[3].endsWith(",d1,c1"));
  const cols = (l) => l.split(",").length;
  assert.equal(cols(lines[3]), cols(lines[0]));
});

test("coverageJson contains exactly nodes and edges", () => {
  const parsed = JSON.parse(coverageJson("12", nodes, edges, new Date("2026-01-01T00:00:00Z")));
  assert.deepEqual(Object.keys(parsed), ["task_id", "exported_at", "nodes", "edges"]);
  assert.deepEqual(parsed.edges, edges);
  assert.equal(parsed.nodes.length, 2);
});

test("assetExportRecord drops auth secrets and extra", () => {
  const rec = assetExportRecord({
    id: 1,
    type: "service",
    task_ids: [1],
    last_seen: "x",
    auth: [{ type: "basic", username: "u", password: "SECRET" }],
    extra: { token: "SECRET" },
    open_ports: [{ port: 80, service: "http" }, { port: 22 }],
    params: [{ name: "q", in: "query" }],
  });
  assert.equal(JSON.stringify(rec).includes("SECRET"), false);
  assert.deepEqual(rec.auth, ["basic"]);
  assert.deepEqual(rec.open_ports, ["80/http", "22"]);
  assert.deepEqual(rec.params, ["q(query)"]);
});

test("assetsCsv / assetsJson export every row with escaping", () => {
  const rows = [
    { id: 1, type: "app", task_ids: [], last_seen: "t", app_name: "=HYPERLINK(1)", technologies: ["a", "b"] },
    { id: 2, type: "app", task_ids: [], last_seen: "t", page_title: 'a "b", c' },
  ];
  const csv = assetsCsv(rows, { bom: true });
  assert.ok(csv.startsWith("﻿id,type"));
  assert.ok(csv.includes("'=HYPERLINK(1)"));
  assert.ok(csv.includes('"a ""b"", c"'));
  assert.equal(csv.trimEnd().split("\r\n").length, 3);
  assert.equal(JSON.parse(assetsJson(rows)).length, 2);
});

test("fetchAllPages walks all pages and reports progress", async () => {
  const all = Array.from({ length: 450 }, (_, i) => ({ id: i }));
  const calls = [];
  const progress = [];
  const res = await fetchAllPages(
    async (limit, offset) => {
      calls.push([limit, offset]);
      return { assets: all.slice(offset, offset + limit), total: all.length };
    },
    { pageSize: 200, onProgress: (l, t) => progress.push([l, t]) },
  );
  assert.equal(res.rows.length, 450);
  assert.equal(res.truncated, false);
  assert.deepEqual(calls, [
    [200, 0],
    [200, 200],
    [200, 400],
  ]);
  assert.deepEqual(progress.at(-1), [450, 450]);
});

test("fetchAllPages truncates at maxRows, stops on empty page, propagates errors, honours abort", async () => {
  const mk = (n) => async (limit, offset) => ({
    assets: Array.from({ length: Math.max(0, Math.min(limit, n - offset)) }, (_, i) => ({ id: offset + i })),
    total: 1000,
  });
  const cut = await fetchAllPages(mk(1000), { pageSize: 100, maxRows: 250 });
  assert.equal(cut.rows.length, 250);
  assert.equal(cut.truncated, true);
  const short = await fetchAllPages(mk(120), { pageSize: 100 });
  assert.equal(short.rows.length, 120);
  assert.equal(short.truncated, false);
  await assert.rejects(
    fetchAllPages(async () => {
      throw new Error("boom");
    }),
    /boom/,
  );
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(fetchAllPages(mk(10), { signal: ac.signal }), { name: "AbortError" });
});
