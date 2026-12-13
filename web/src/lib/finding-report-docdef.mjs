// Document model -> pdfmake document definition (issue #311). The definition is built ONLY from the data-only model of
// finding-report-model.mjs and a fixed whitelist of keys: no images, attachments, SVG, QR codes, links, link targets,
// watermarks, passwords, URLs or remote resources can appear in it (a test walks the result and enforces the key set).
import { LIMITS, ReportLimitError, textWidth } from "./finding-report-model.mjs";

export const PAGE = Object.freeze({ width: 595.28, height: 841.89, left: 56, right: 56, top: 56, bottom: 62 });
export const CONTENT_WIDTH = PAGE.width - PAGE.left - PAGE.right; // 483.28 pt
export const CONTENT_HEIGHT = PAGE.height - PAGE.top - PAGE.bottom;

export const FONT_NAMES = { sans: "Geist", mono: "GeistMono" };
const FEATURES = { liga: false, dlig: false, clig: false, calt: false, ccmp: false };

const BODY = 10.5;
const CODE = 8.5;
const CELL = 9;
const HEADING = { 1: 18, 2: 15, 3: 13, 4: 11.5, 5: 10.5, 6: 10.5 };
const PAD = 4;
const SAFETY = 1.12;
const MIN_COL = 24;

const SPECIAL = /(->|<-)/;
const SPECIAL_ALL = /(->|<-)/g;

// Plain glyphs where it matters: the default shaping would draw "->" and "<-" as arrow ligatures. Those few segments
// take the library's slow path with ligatures switched off; everything else keeps the fast cached path (ordinary
// ligatures fi, ff, fl, tt stay: their text layer is still the original characters). Combining marks never reach the
// library, the model writes them out as [U+XXXX].
function inline(run, size) {
  const base = {};
  if (run.font === "mono") {
    base.font = FONT_NAMES.mono;
    base.fontSize = run.esc ? size * 0.85 : run.code ? size * 0.92 : size;
    base.preserveLeadingSpaces = true;
    if (run.esc) {
      base.background = "#f5d28a";
      base.color = "#5b2a00";
    }
  } else if (run.font === "bold") {
    base.bold = true;
  }
  if (run.esc || !SPECIAL.test(run.text)) return [{ text: run.text, ...base }];
  return run.text
    .split(SPECIAL_ALL)
    .filter((t) => t !== "")
    .map((t) => (SPECIAL.test(t) ? { text: t, ...base, fontFeatures: FEATURES } : { text: t, ...base }));
}
const inlines = (runs, size) => runs.flatMap((r) => inline(r, size));

// ---------------------------------------------------------------------------------------------------------------
// Tables: a grid only when every token provably fits its column; otherwise a vertical key/value layout, which is
// plain paragraphs and therefore wraps and paginates without limits. Nothing is clipped or dropped either way.

function tokensWidth(runs, size) {
  // widest unbreakable token and natural (single line) width across the runs of one cell
  let widest = 0;
  let cur = 0;
  let natural = 0;
  for (const r of runs) {
    const slot = r.font;
    const s = r.font === "mono" ? (r.esc ? size * 0.85 : r.code ? size * 0.92 : size) : size;
    const parts = r.text.split(/( +|\n)/);
    for (const p of parts) {
      if (p === "") continue;
      if (/^( +|\n)$/.test(p)) {
        widest = Math.max(widest, cur);
        cur = 0;
        natural += textWidth(" ", "regular", s) * p.length;
      } else {
        const w = textWidth(p, slot, s);
        cur += w;
        natural += w;
      }
    }
  }
  widest = Math.max(widest, cur);
  return { widest: widest * SAFETY, natural: natural * SAFETY };
}

function planTable(t) {
  const cols = Math.max(t.head.length, ...t.rows.map((r) => r.length));
  if (cols === 0 || cols > LIMITS.maxGridColumns) return null;
  const all = [t.head, ...t.rows];
  const min = new Array(cols).fill(MIN_COL);
  const nat = new Array(cols).fill(MIN_COL);
  for (const row of all) {
    for (let c = 0; c < cols; c++) {
      const { widest, natural } = tokensWidth(row[c] ?? [], CELL);
      min[c] = Math.max(min[c], widest + 2 * PAD + 2);
      nat[c] = Math.max(nat[c], natural + 2 * PAD + 2);
    }
  }
  const minSum = min.reduce((a, b) => a + b, 0);
  if (minSum > CONTENT_WIDTH) return null;
  // spread the remaining width in proportion to what the columns would like beyond their minimum
  const want = nat.map((n, i) => Math.max(0, n - min[i]));
  const wantSum = want.reduce((a, b) => a + b, 0);
  const spare = CONTENT_WIDTH - minSum;
  const widths = min.map((m, i) => m + (wantSum === 0 ? spare / cols : Math.min(want[i], (spare * want[i]) / wantSum)));
  const used = widths.reduce((a, b) => a + b, 0);
  const scale = used > CONTENT_WIDTH ? CONTENT_WIDTH / used : 1;
  const fixed = widths.map((w) => Math.floor(w * scale * 100) / 100);
  // estimated height of the tallest row: a tall header is repeated on every page and must stay small
  const height = (row) =>
    Math.max(
      ...fixed.map(
        (w, c) => Math.ceil((tokensWidth(row[c] ?? [], CELL).natural + 1) / Math.max(1, w - 2 * PAD - 2)) * CELL * 1.45,
      ),
    );
  if (height(t.head) > 120) return null;
  for (const r of t.rows) if (height(r) > 420) return null;
  return fixed;
}

function tableNode(t) {
  const widths = planTable(t);
  const align = (c) => t.align?.[c] ?? undefined;
  if (widths) {
    const cell = (runs, c, head) => ({
      text: inlines(runs, CELL),
      alignment: align(c) ?? "left",
      fillColor: head ? "#eeeeee" : undefined,
    });
    const pad = (row) => widths.map((_, c) => cell(row[c] ?? [], c, false));
    return {
      table: {
        headerRows: 1,
        widths,
        body: [widths.map((_, c) => cell(t.head[c] ?? [], c, true)), ...t.rows.map(pad)],
      },
      layout: {
        hLineColor: () => "#999999",
        vLineColor: () => "#999999",
        hLineWidth: () => 0.6,
        vLineWidth: () => 0.6,
        paddingLeft: () => PAD,
        paddingRight: () => PAD,
        paddingTop: () => 2,
        paddingBottom: () => 2,
      },
      margin: [0, 2, 0, 8],
    };
  }
  // Vertical layout: one block per row, "Column: value" lines. The first line says why.
  const out = [
    {
      text: "Table shown as rows of Column: value (too wide or too tall for a grid on this page).",
      fontSize: 8.5,
      color: "#555555",
      margin: [0, 2, 0, 4],
    },
  ];
  t.rows.forEach((row, i) => {
    const lines = [
      { text: `Row ${i + 1} of ${t.rows.length}`, bold: true, fontSize: 8.5, color: "#555555", margin: [0, 0, 0, 1] },
    ];
    const cols = Math.max(t.head.length, row.length);
    for (let c = 0; c < cols; c++) {
      const key = t.head[c] ?? [{ text: `Column ${c + 1}`, font: "bold" }];
      lines.push({
        text: [
          ...inlines(key, BODY).map((x) => ({ ...x, bold: true })),
          { text: ": " },
          ...inlines(row[c] ?? [], BODY),
        ],
        margin: [8, 0, 0, 1],
      });
    }
    out.push({ stack: lines, margin: [0, 0, 0, 6] });
  });
  if (t.rows.length === 0)
    out.push({
      text: [
        { text: "Header: " },
        ...t.head.flatMap((h, i) => [...inlines(h, BODY), { text: i < t.head.length - 1 ? " | " : "" }]),
      ],
    });
  return { stack: out, margin: [0, 2, 0, 8] };
}

// ---------------------------------------------------------------------------------------------------------------

function codeNode(b) {
  const parts = [];
  b.lines.forEach((runs, i) => {
    if (i > 0) parts.push({ text: "\n" });
    if (runs.length === 0) parts.push({ text: " ", preserveLeadingSpaces: true });
    for (const r of runs) parts.push(...inline(r, CODE));
  });
  return {
    text: parts,
    font: FONT_NAMES.mono,
    fontSize: CODE,
    preserveLeadingSpaces: true,
    lineHeight: 1.2,
    margin: [6, 2, 0, 8],
  };
}

function blockNodes(list) {
  return list.map(blockNode);
}

function blockNode(b) {
  switch (b.t) {
    case "heading":
      return {
        text: inlines(b.runs, HEADING[b.level]),
        bold: true,
        fontSize: HEADING[b.level],
        margin: [0, b.level <= 2 ? 10 : 6, 0, 4],
      };
    case "para":
      return { text: inlines(b.runs, BODY), margin: [0, 0, 0, 6] };
    case "code":
      return codeNode(b);
    case "quote":
      return {
        stack: [{ text: "Quoted:", fontSize: 8.5, color: "#555555" }, ...blockNodes(b.blocks)],
        margin: [14, 0, 0, 6],
        color: "#333333",
      };
    case "hr":
      return {
        canvas: [{ type: "line", x1: 0, y1: 0, x2: CONTENT_WIDTH, y2: 0, lineWidth: 0.6, lineColor: "#999999" }],
        margin: [0, 6, 0, 8],
      };
    case "list": {
      const items = b.items.map((kids) => ({ stack: blockNodes(kids) }));
      return b.ordered ? { ol: items, start: b.start, margin: [0, 0, 0, 6] } : { ul: items, margin: [0, 0, 0, 6] };
    }
    case "table":
      return tableNode(b);
    default:
      throw new Error(`unknown block ${b.t}`);
  }
}

/** The complete, whitelisted pdfmake definition of one report. `warnings` come from the model. */
export function buildDocDefinition(model, maxPages = LIMITS.maxPages) {
  const { meta, notices } = model;
  const sev = meta.severity.toUpperCase();
  const idText = meta.id.map((r) => r.text).join("");
  const titleText = meta.title.map((r) => r.text).join("");
  const front = [
    {
      text: [{ text: `Severity: ${sev}`, bold: true }, { text: " | Finding ID: " }, ...inlines(meta.id, 9)],
      fontSize: 9,
      color: "#4d4d4d",
      margin: [0, 0, 0, 4],
    },
    { text: inlines(meta.title, 18), fontSize: 18, bold: true, margin: [0, 0, 0, 4] },
  ];
  if (meta.stale) {
    front.push({
      text: "Note: traffic evidence has changed since this report was generated. This is the stored report, not a regenerated or re-verified one.",
      fontSize: 9,
      color: "#404040",
      margin: [0, 0, 0, 4],
    });
  }
  front.push({
    text: "Rendered from the stored Markdown report. Emphasis and strikethrough are not styled; links, images and raw HTML are shown as literal text; nothing is fetched or executed.",
    fontSize: 8,
    color: "#666666",
    margin: [0, 0, 0, 4],
  });
  for (const n of notices)
    front.push({ text: n, fontSize: 8.5, color: "#5b2a00", background: "#fdf0d5", margin: [0, 0, 0, 4] });
  front.push({
    canvas: [{ type: "line", x1: 0, y1: 0, x2: CONTENT_WIDTH, y2: 0, lineWidth: 0.8, lineColor: "#808080" }],
    margin: [0, 2, 0, 10],
  });

  const label = `[${sev}] finding-${idText}`;
  const clipped = [...label].length > 56 ? `${[...label].slice(0, 55).join("")}…` : label;
  return {
    pageSize: "A4",
    pageMargins: [PAGE.left, PAGE.top, PAGE.right, PAGE.bottom],
    info: {
      title: `[${sev}] finding-${idText} - ${titleText}`.slice(0, 250),
      creator: "ARTEX",
      producer: "ARTEX (pdfmake)",
    },
    defaultStyle: { font: FONT_NAMES.sans, fontSize: BODY, lineHeight: 1.25 },
    content: [...front, ...blockNodes(model.blocks)],
    footer: (currentPage, pageCount) => {
      if (pageCount > maxPages)
        throw new ReportLimitError(`The report is too long to export as PDF (${pageCount} pages, limit ${maxPages}).`);
      return {
        columns: [
          { text: toAscii(clipped), alignment: "left" },
          { text: `Page ${currentPage} of ${pageCount}`, alignment: "right" },
        ],
        margin: [PAGE.left, 30, PAGE.right, 0],
        fontSize: 8,
        color: "#666666",
      };
    },
    pageBreakBefore: (node) => {
      if (node.startPosition.pageNumber > maxPages)
        throw new ReportLimitError(`The report is too long to export as PDF (more than ${maxPages} pages).`);
      return false;
    },
  };
}

// Footer text only: the id and the severity are already escaped in the model, so anything left is drawable.
function toAscii(s) {
  return s;
}

// The keys a definition may contain; used by the whitelist test and by the worker before it hands the definition over.
export const ALLOWED_DOC_KEYS = [
  "pageSize",
  "pageMargins",
  "info",
  "defaultStyle",
  "content",
  "footer",
  "pageBreakBefore",
];
