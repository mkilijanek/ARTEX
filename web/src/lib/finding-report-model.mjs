// Markdown report -> strict, data-only document model for the PDF export (issue #311). Pure functions, no DOM and no
// PDF library, so they run under node --test and inside the export worker.
//
// The report is UNTRUSTED text. The parser output (mdast) is mapped onto a handful of block and run kinds: headings,
// paragraphs, lists, block quotes, tables, literal code and plain text. Raw HTML, link and image URLs, footnotes and
// definitions become plain text; nothing here can name a URL, a font, an action, an attachment, an image or a script.
// Markdown stays the authoritative export: the PDF is a rendering of it and says so where it cannot be faithful.
//
// Characters: nothing is normalised, stripped or collapsed inside code. Every character that the PDF fonts cannot draw
// faithfully (control and format characters, invisible and bidirectional controls, unassigned and private-use code
// points, lone surrogates, space separators other than U+0020, code points the font lacks, code points that share a
// glyph with another one) is written as a visible ASCII marker [U+XXXX] on a highlighted background, once per
// occurrence, and counted. A literal "[U+XXXX]" typed in the report is not highlighted; the notice says so.
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import { unified } from "unified";

import { MAX_REPORT_BYTES, utf8Length } from "./finding-report-export.mjs";
import { FONT_METRICS } from "./finding-report-font-metrics.mjs";

export const LIMITS = Object.freeze({
  maxInputBytes: MAX_REPORT_BYTES, // 1 MiB of UTF-8
  maxPages: 300,
  maxAstNodes: 150_000,
  maxTableCells: 20_000,
  maxEstimatedLines: 30_000, // lower bound of laid out lines; far above what 300 pages can hold
  maxOutputBytes: 48 * 1024 * 1024,
  maxNesting: 8, // block nesting (lists, quotes) rendered with indentation; deeper content is flattened to text
  maxGridColumns: 6,
});

export class ReportLimitError extends Error {
  constructor(message) {
    super(message);
    this.name = "ReportLimitError";
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Code points.

// U+0020 is the only space that is drawn. Combining marks are written out too: the library would compose "e" + U+0301
// into one glyph whose text layer says U+00E9, so NFC and NFD text would become indistinguishable.
const FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}\p{M}]/u;
const fontSets = {};
for (const [slot, m] of Object.entries(FONT_METRICS)) {
  const supported = new Map();
  let i = 0;
  for (const [start, len] of m.ranges) for (let k = 0; k < len; k++) supported.set(start + k, m.advances[i++]);
  fontSets[slot] = { supported, aliases: new Set(m.aliases), upm: m.unitsPerEm };
}

/** True when `slot` ("regular" | "bold" | "mono") can draw `cp` so that it is selectable and unambiguous. */
export function isDrawable(slot, cp) {
  const f = fontSets[slot];
  if (!f.supported.has(cp) || f.aliases.has(cp)) return false;
  return cp === 0x20 || !FORBIDDEN.test(String.fromCodePoint(cp));
}

/** Width in points of `text` (all characters assumed drawable; others count as a full em) at `size`. */
export function textWidth(text, slot, size) {
  const f = fontSets[slot];
  let w = 0;
  for (const ch of text) w += f.supported.get(ch.codePointAt(0)) ?? f.upm;
  return (w / f.upm) * size;
}

export const marker = (cp) => `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;

/**
 * Splits text into runs of drawable text and escape markers. `stats.escaped` counts occurrences,
 * `stats.byCodePoint` counts per code point. Never changes a drawable character.
 */
export function toRuns(text, slot, stats, extra = {}) {
  const runs = [];
  let buf = "";
  const flush = () => {
    if (buf !== "") runs.push({ text: buf, font: slot, ...extra });
    buf = "";
  };
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (isDrawable(slot, cp)) {
      buf += ch;
    } else {
      flush();
      runs.push({ text: marker(cp), font: "mono", esc: true });
      stats.escaped++;
      stats.byCodePoint.set(cp, (stats.byCodePoint.get(cp) ?? 0) + 1);
    }
  }
  flush();
  return runs;
}

// ---------------------------------------------------------------------------------------------------------------
// mdast -> model.

const newStats = () => ({
  limits: LIMITS,
  escaped: 0,
  byCodePoint: new Map(),
  flattened: 0,
  wrapped: 0,
  nodes: 0,
  lines: 0,
  cells: 0,
});

function plainText(node) {
  const out = [];
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    if (typeof n.value === "string") out.push(n.value);
    else if (n.type === "image" || n.type === "imageReference") out.push(n.alt ?? "");
    if (n.children) for (let i = n.children.length - 1; i >= 0; i--) stack.push(n.children[i]);
  }
  return out.join("");
}

function countNodes(tree, limits) {
  let n = 0;
  const stack = [tree];
  while (stack.length) {
    const node = stack.pop();
    if (++n > limits.maxAstNodes)
      throw new ReportLimitError(
        `The report is too complex to export as PDF (more than ${limits.maxAstNodes} Markdown nodes).`,
      );
    if (node.children) for (const c of node.children) stack.push(c);
  }
  return n;
}

// Inline runs. Soft line breaks are spaces, hard breaks are newlines (Markdown semantics); a tab is an escape marker.
function inlineRuns(nodes, slot, stats, out = [], depth = 0) {
  for (const n of nodes) {
    if (depth > LIMITS.maxNesting * 3) {
      out.push(...toRuns(plainText(n).replace(/\r\n|\r|\n/g, " "), slot, stats));
      continue;
    }
    switch (n.type) {
      case "text":
        out.push(...toRuns(n.value.replace(/\r\n|\r|\n/g, " "), slot, stats));
        break;
      case "strong":
        inlineRuns(n.children, "bold", stats, out, depth + 1);
        break;
      case "inlineCode":
        out.push(...toRuns(n.value.replace(/\r\n|\r|\n/g, " "), "mono", stats, { code: true }));
        break;
      case "break":
        out.push({ text: "\n", font: slot });
        break;
      case "link": {
        inlineRuns(n.children, slot, stats, out, depth + 1);
        const label = plainText(n);
        const url = n.url ?? "";
        if (url && url !== label && url !== `mailto:${label}`) out.push(...toRuns(` (${url})`, slot, stats));
        break;
      }
      case "image":
        out.push(...toRuns(`[image: ${n.alt ?? ""}]${n.url ? ` (${n.url})` : ""}`, slot, stats));
        break;
      case "html":
        out.push(...toRuns(n.value.replace(/\r\n|\r|\n/g, " "), "mono", stats, { code: true }));
        break;
      case "footnoteReference":
        out.push(...toRuns(`[^${n.label ?? n.identifier ?? ""}]`, slot, stats));
        break;
      default:
        if (n.children) inlineRuns(n.children, slot, stats, out, depth + 1);
        else if (typeof n.value === "string") out.push(...toRuns(n.value.replace(/\r\n|\r|\n/g, " "), slot, stats));
    }
  }
  return out;
}

const runChars = (runs) => runs.reduce((a, r) => a + r.text.length, 0);

function codeLines(value, stats) {
  const lines = value.split(/\r\n|\r|\n/);
  stats.lines += lines.length;
  return lines.map((l) => toRuns(l, "mono", stats, { code: true }));
}

function blocks(nodes, stats, depth, out = []) {
  for (const n of nodes) block(n, stats, depth, out);
  return out;
}

function block(n, stats, depth, out) {
  if (depth > stats.limits.maxNesting) {
    // Too deep to indent any further: keep the text, drop the structure.
    stats.flattened++;
    const text = plainText(n).replace(/\r\n|\r|\n/g, " ");
    stats.lines += 1 + Math.floor(text.length / 100);
    out.push({ t: "para", runs: toRuns(text, "regular", stats) });
    return;
  }
  switch (n.type) {
    case "heading": {
      const runs = inlineRuns(n.children, "bold", stats);
      stats.lines += 1 + Math.floor(runChars(runs) / 60);
      out.push({ t: "heading", level: Math.min(Math.max(n.depth, 1), 6), runs });
      break;
    }
    case "paragraph": {
      const runs = inlineRuns(n.children, "regular", stats);
      stats.lines += 1 + Math.floor(runChars(runs) / 130);
      out.push({ t: "para", runs });
      break;
    }
    case "code":
      out.push({ t: "code", lines: codeLines(n.value, stats) });
      break;
    case "html":
      out.push({ t: "code", lines: codeLines(n.value, stats) });
      break;
    case "blockquote":
      out.push({ t: "quote", blocks: blocks(n.children, stats, depth + 1) });
      break;
    case "list":
      out.push({
        t: "list",
        ordered: !!n.ordered,
        start: n.start ?? 1,
        items: n.children.map((item) => {
          let kids = blocks(item.children, stats, depth + 1);
          if (typeof item.checked === "boolean") {
            const prefix = { text: item.checked ? "[x] " : "[ ] ", font: "regular" };
            if (kids[0]?.t === "para") kids = [{ ...kids[0], runs: [prefix, ...kids[0].runs] }, ...kids.slice(1)];
            else kids = [{ t: "para", runs: [prefix] }, ...kids];
          }
          return kids;
        }),
      });
      break;
    case "thematicBreak":
      out.push({ t: "hr" });
      break;
    case "table": {
      const [head, ...rest] = n.children;
      const cells = (row) => row.children.map((c) => inlineRuns(c.children, row === head ? "bold" : "regular", stats));
      stats.cells += n.children.reduce((a, r) => a + r.children.length, 0);
      if (stats.cells > stats.limits.maxTableCells)
        throw new ReportLimitError(
          `The report has too many table cells to export as PDF (limit ${stats.limits.maxTableCells}).`,
        );
      const headCells = cells(head);
      const rows = rest.map(cells);
      stats.lines += (rows.length + 1) * 2;
      out.push({ t: "table", align: n.align ?? [], head: headCells, rows });
      break;
    }
    case "definition":
      out.push({
        t: "para",
        runs: toRuns(`[${n.label ?? n.identifier}]: ${n.url ?? ""}${n.title ? ` "${n.title}"` : ""}`, "regular", stats),
      });
      stats.lines++;
      break;
    case "footnoteDefinition":
      out.push({ t: "para", runs: toRuns(`[^${n.label ?? n.identifier}]:`, "bold", stats) });
      stats.lines++;
      blocks(n.children, stats, depth + 1, out);
      break;
    default:
      if (
        n.children &&
        n.children.some((k) => k.type === "text" || k.type === "emphasis" || k.type === "delete" || k.type === "strong")
      ) {
        out.push({ t: "para", runs: inlineRuns(n.children, "regular", stats) });
        stats.lines++;
      } else if (n.children) blocks(n.children, stats, depth + 1, out);
      else if (typeof n.value === "string") {
        out.push({ t: "para", runs: toRuns(n.value.replace(/\r\n|\r|\n/g, " "), "regular", stats) });
        stats.lines++;
      }
  }
}

/**
 * Parses and maps a report. Throws ReportLimitError when a bound is exceeded (nothing is clipped).
 * `meta` = {id, title, severity, stale}. Returns {meta, blocks, stats, notices}.
 */
export function buildReportModel(report, meta, limits = LIMITS) {
  if (typeof report !== "string") throw new Error("report must be a string");
  const bytes = utf8Length(report);
  if (bytes > limits.maxInputBytes)
    throw new ReportLimitError(
      `The detailed report is too large to export (${bytes} bytes, limit ${limits.maxInputBytes}).`,
    );
  const stats = newStats();
  stats.limits = limits;
  const tree = unified().use(remarkParse).use(remarkGfm).parse(report);
  stats.nodes = countNodes(tree, limits);
  const body = blocks(tree.children, stats, 0);
  if (stats.lines > limits.maxEstimatedLines) {
    throw new ReportLimitError(`The report is too long to export as PDF (more than ${limits.maxPages} pages).`);
  }
  // The parser itself replaces U+0000 with U+FFFD (CommonMark); say so instead of hiding it.
  const nul = report.split("\0").length - 1;
  const head = {
    id: toRuns(String(meta.id ?? ""), "regular", stats),
    title: toRuns(String(meta.title ?? "") || "Uncategorized", "bold", stats),
    severity: meta.severity,
    stale: !!meta.stale,
  };
  return { meta: head, blocks: body, stats, notices: buildNotices(stats, nul) };
}

function buildNotices(stats, nul) {
  const notices = [];
  if (stats.escaped > 0) {
    const top = [...stats.byCodePoint.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0]).slice(0, 8);
    const list = top.map(([cp, n]) => `${marker(cp)} x${n}`).join(", ");
    const more = stats.byCodePoint.size > top.length ? `, and ${stats.byCodePoint.size - top.length} more kinds` : "";
    notices.push(
      `${stats.escaped} character(s) in this report cannot be shown faithfully in the PDF fonts (invisible, control, bidirectional, ` +
        `combining marks, unsupported scripts such as Arabic, Hebrew or CJK, or ambiguous characters). Each one is written as its code point ` +
        `[U+XXXX] on a highlighted background, once per occurrence: ${list}${more}. Text that merely looks like [U+XXXX] in ` +
        `the report is not highlighted. The Markdown export keeps the original characters.`,
    );
  }
  if (nul > 0) {
    notices.push(
      `The report contains ${nul} NUL character(s); Markdown parsing turns each into U+FFFD. The Markdown export keeps the original bytes.`,
    );
  }
  if (stats.flattened > 0) {
    notices.push(
      `${stats.flattened} deeply nested block(s) are shown as plain paragraphs without further indentation.`,
    );
  }
  return notices;
}
