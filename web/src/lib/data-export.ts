// Shared helpers for exporting table/graph data from the UI (CSV, JSON, SVG, download).
// Kept free of `@/` alias and DOM imports at module level so they run under node --test.
// Exported data can originate from scanned targets and may be hostile: nothing here is ever
// rendered as HTML, CSV cells are neutralised against formula injection and SVG text is escaped.

const FORMULA_PREFIX = /^[=+\-@\t\r]/;

// Plain text of one cell: arrays join with "; ", objects serialise as JSON.
export function cellText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") return String(value);
  if (Array.isArray(value)) return value.map(cellText).join("; ");
  try {
    return JSON.stringify(value) ?? "";
  } catch {
    return "";
  }
}

// One RFC 4180 field. Text starting with = + - @ TAB or CR gets a leading apostrophe so spreadsheet
// applications do not evaluate it as a formula (CSV/formula injection). Real numbers are left alone.
export function csvField(value: unknown): string {
  let text = cellText(value);
  if (typeof value !== "number" && FORMULA_PREFIX.test(text)) text = `'${text}`;
  if (/[",\r\n]/.test(text)) text = `"${text.replace(/"/g, '""')}"`;
  return text;
}

export function buildCsv(headers: string[], rows: unknown[][], opts: { bom?: boolean } = {}): string {
  const lines = [headers.map(csvField).join(",")];
  for (const row of rows) lines.push(row.map(csvField).join(","));
  return `${opts.bom ? "﻿" : ""}${lines.join("\r\n")}\r\n`;
}

export function buildJson(data: unknown): string {
  return `${JSON.stringify(data, null, 2)}\n`;
}

// Rows keyed by column -> CSV (columns decide the order and the header).
export function buildCsvFromRecords(
  columns: string[],
  records: Record<string, unknown>[],
  opts: { bom?: boolean } = {},
): string {
  return buildCsv(
    columns,
    records.map((r) => columns.map((c) => r[c])),
    opts,
  );
}

// "<prefix>-<yyyymmdd>.<ext>" with a file-system safe prefix.
export function exportFileName(prefix: string, ext: string, now: Date = new Date()): string {
  const safe = prefix.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "") || "export";
  const d = now.toISOString().slice(0, 10).replace(/-/g, "");
  return `${safe}-${d}.${ext.replace(/[^A-Za-z0-9]/g, "")}`;
}

// biome-ignore lint/suspicious/noControlCharactersInRegex: tab, LF and CR are the control characters XML 1.0 allows
const XML_INVALID = /[^\u0009\u000A\u000D -퟿-�\u{10000}-\u{10FFFF}]/gu;

// Escape text for use in XML/SVG text nodes and attribute values; drops characters XML cannot carry.
export function escapeXml(value: unknown): string {
  return cellText(value)
    .replace(XML_INVALID, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export type SvgNode = {
  id: string;
  x: number;
  y: number;
  size: number;
  fill: string;
  stroke: string;
  strokeWidth?: number;
  dashed?: boolean;
  label?: string;
};
export type SvgEdge = { source: string; target: string };

const SAFE_COLOR = /^(#[0-9a-fA-F]{3,8}|[a-zA-Z]{3,20})$/;
const color = (c: string, fallback: string) => (SAFE_COLOR.test(c) ? c : fallback);
const num = (n: number) => (Number.isFinite(n) ? Math.round(n * 100) / 100 : 0);

// Standalone SVG of a node/edge layout: no scripts, no external resources, all text escaped.
export function buildGraphSvg(
  nodes: SvgNode[],
  edges: SvgEdge[],
  opts: { background?: string; title?: string; padding?: number } = {},
): string {
  const pad = opts.padding ?? 40;
  const positioned = nodes.filter((n) => Number.isFinite(n.x) && Number.isFinite(n.y));
  const byId = new Map(positioned.map((n) => [n.id, n]));
  let minX = 0;
  let minY = 0;
  let maxX = 100;
  let maxY = 100;
  if (positioned.length > 0) {
    minX = Math.min(...positioned.map((n) => n.x - n.size / 2 - Math.min((n.label ?? "").length, 40) * 3));
    minY = Math.min(...positioned.map((n) => n.y - n.size / 2));
    maxX = Math.max(...positioned.map((n) => n.x + n.size / 2 + Math.min((n.label ?? "").length, 40) * 3));
    maxY = Math.max(...positioned.map((n) => n.y + n.size / 2 + 18));
  }
  const vx = num(minX - pad);
  const vy = num(minY - pad);
  const w = Math.max(1, num(maxX - minX + 2 * pad));
  const h = Math.max(1, num(maxY - minY + 2 * pad));
  const out: string[] = [];
  out.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="${vx} ${vy} ${w} ${h}" font-family="sans-serif">`,
  );
  if (opts.title) out.push(`<title>${escapeXml(opts.title)}</title>`);
  out.push(
    `<rect x="${vx}" y="${vy}" width="${w}" height="${h}" fill="${color(opts.background ?? "#f0f2f7", "#ffffff")}"/>`,
  );
  out.push('<g stroke="#cbd5e1" stroke-width="1">');
  for (const e of edges) {
    const a = byId.get(e.source);
    const b = byId.get(e.target);
    if (!a || !b) continue;
    out.push(`<line x1="${num(a.x)}" y1="${num(a.y)}" x2="${num(b.x)}" y2="${num(b.y)}"/>`);
  }
  out.push("</g>");
  for (const n of positioned) {
    const dash = n.dashed ? ' stroke-dasharray="3 3"' : "";
    out.push(
      `<circle cx="${num(n.x)}" cy="${num(n.y)}" r="${num(n.size / 2)}" fill="${color(n.fill, "#94a3b8")}" stroke="${color(n.stroke, "#64748b")}" stroke-width="${num(n.strokeWidth ?? 1.5)}"${dash}/>`,
    );
    if (n.label) {
      out.push(
        `<text x="${num(n.x)}" y="${num(n.y + n.size / 2 + 12)}" font-size="10" fill="#475569" text-anchor="middle">${escapeXml(n.label)}</text>`,
      );
    }
  }
  out.push("</svg>");
  return `${out.join("\n")}\n`;
}

// Browser download of a Blob via a temporary a[download]; the object URL is revoked shortly after the click.
export function downloadBlob(blob: Blob, fileName: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Browser download via Blob + a[download]; the object URL is revoked right after the click.
export function downloadText(content: string, fileName: string, mime: string): void {
  downloadBlob(new Blob([content], { type: `${mime};charset=utf-8` }), fileName);
}

export const MIME = { csv: "text/csv", json: "application/json", svg: "image/svg+xml", md: "text/markdown" } as const;

export type PageResult<T> = { assets: T[]; total: number };
export type FetchAllResult<T> = { rows: T[]; total: number; truncated: boolean };

// Pull every page of a server-paginated list, one after another. Stops at maxRows (truncated=true),
// when the server returns an empty page, or when the signal aborts (throws AbortError).
export async function fetchAllPages<T>(
  fetchPage: (limit: number, offset: number) => Promise<PageResult<T>>,
  opts: {
    pageSize?: number;
    maxRows?: number;
    onProgress?: (loaded: number, total: number) => void;
    signal?: AbortSignal;
  } = {},
): Promise<FetchAllResult<T>> {
  const pageSize = opts.pageSize ?? 200;
  const maxRows = opts.maxRows ?? 50_000;
  const rows: T[] = [];
  let total = 0;
  for (;;) {
    if (opts.signal?.aborted) throw new DOMException("Export cancelled", "AbortError");
    const page = await fetchPage(pageSize, rows.length);
    total = page.total;
    rows.push(...page.assets);
    opts.onProgress?.(Math.min(rows.length, total), total);
    if (page.assets.length === 0 || rows.length >= total) break;
    if (rows.length >= maxRows) return { rows: rows.slice(0, maxRows), total, truncated: true };
  }
  return { rows, total, truncated: false };
}
