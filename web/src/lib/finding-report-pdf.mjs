// Local PDF writer for the detailed report of one finding (issue #311).
//
// Why hand-written: every PDF library evaluated (pdf-lib + fontkit 548 KB gzip, jsPDF, pdfmake) is several times the
// whole 5 percent bundle budget (about 79 KB gzip) even when lazily loaded, because `bench:bundle` counts every chunk.
// This module needs only what a Markdown report uses: A4 portrait, an embedded and subsetted TrueType font (Unicode,
// ToUnicode map so text stays selectable and searchable), word wrapping with forced breaks inside long tokens, code,
// tables, lists and quotes, and page numbers. It is ~600 lines, has no dependency except the unified/remark-parse/
// remark-gfm parser that react-markdown already ships, and runs in the browser and under node --test.
//
// The report is UNTRUSTED: nothing is executed or fetched. Raw HTML is drawn as literal text, links and images are
// drawn as text ("label (url)", "[image: alt] (url)") and no link annotation or action is written. Characters the font
// lacks are replaced with "?" and the document says so.
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import { unified } from "unified";

import {
  assertExportableReport,
  charClass,
  INVISIBLE_RANGES,
  LONE_SURROGATE,
  normalizeSeverity,
} from "./finding-report-export.mjs";

export const MAX_PDF_PAGES = 300;
export const MAX_PDF_MILLIS = 30_000;

const PAGE_W = 595.28; // A4 portrait, points
const PAGE_H = 841.89;
const MARGIN_X = 56;
const MARGIN_TOP = 56;
const MARGIN_BOTTOM = 62;
const BODY = 10.5;
const CODE = 8.5;
const CELL = 9;
const LEADING = 1.4;
const MAX_DEPTH = 24;

// ---------------------------------------------------------------------------------------------------------------
// TrueType: parsing, cmap lookup and subsetting (glyphs that are not used are emptied; glyph ids stay stable).

const u16 = (dv, o) => dv.getUint16(o);
const i16 = (dv, o) => dv.getInt16(o);
const u32 = (dv, o) => dv.getUint32(o);

export function parseFont(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const tag = u32(dv, 0);
  if (tag !== 0x00010000 && tag !== 0x74727565) throw new Error("unsupported font: TrueType outlines are required");
  const tables = {};
  const count = u16(dv, 4);
  for (let i = 0; i < count; i++) {
    const o = 12 + 16 * i;
    const name = String.fromCharCode(bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]);
    const off = u32(dv, o + 8);
    const len = u32(dv, o + 12);
    if (off + len > bytes.byteLength) throw new Error("corrupt font table directory");
    tables[name] = { off, len };
  }
  for (const t of ["head", "hhea", "maxp", "hmtx", "cmap", "loca", "glyf"]) {
    if (!tables[t]) throw new Error(`font lacks the ${t} table`);
  }
  const head = tables.head.off;
  const unitsPerEm = u16(dv, head + 18);
  const locaFormat = i16(dv, head + 50);
  const numGlyphs = u16(dv, tables.maxp.off + 4);
  const hhea = tables.hhea.off;
  const numHMetrics = u16(dv, hhea + 34);
  const font = {
    bytes,
    dv,
    tables,
    unitsPerEm,
    locaFormat,
    numGlyphs,
    numHMetrics,
    bbox: [i16(dv, head + 36), i16(dv, head + 38), i16(dv, head + 40), i16(dv, head + 42)],
    ascent: i16(dv, hhea + 4),
    descent: i16(dv, hhea + 6),
    cmap: pickCmap(dv, tables.cmap.off),
    cmapCache: new Map(),
  };
  return font;
}

function pickCmap(dv, base) {
  const n = u16(dv, base + 2);
  let best = null;
  for (let i = 0; i < n; i++) {
    const platform = u16(dv, base + 4 + 8 * i);
    const enc = u16(dv, base + 6 + 8 * i);
    const off = base + u32(dv, base + 8 + 8 * i);
    const format = u16(dv, off);
    let rank = 0;
    if (format === 12 && ((platform === 3 && enc === 10) || platform === 0)) rank = 4;
    else if (format === 4 && platform === 3 && enc === 1) rank = 3;
    else if ((format === 4 || format === 12) && platform === 0) rank = 2;
    if (rank > 0 && (!best || rank > best.rank)) best = { rank, off, format };
  }
  if (!best) throw new Error("font has no usable Unicode cmap");
  return best;
}

function glyphFor(font, cp) {
  const hit = font.cmapCache.get(cp);
  if (hit !== undefined) return hit;
  const { dv } = font;
  const { off, format } = font.cmap;
  let gid = 0;
  if (format === 12) {
    const groups = u32(dv, off + 12);
    for (let i = 0; i < groups; i++) {
      const g = off + 16 + 12 * i;
      const start = u32(dv, g);
      if (cp < start) break;
      if (cp <= u32(dv, g + 4)) {
        gid = u32(dv, g + 8) + (cp - start);
        break;
      }
    }
  } else if (cp <= 0xffff) {
    const segX2 = u16(dv, off + 6);
    const ends = off + 14;
    const starts = ends + segX2 + 2;
    const deltas = starts + segX2;
    const ranges = deltas + segX2;
    for (let s = 0; s < segX2; s += 2) {
      if (cp > u16(dv, ends + s)) continue;
      const start = u16(dv, starts + s);
      if (cp < start) break;
      const delta = u16(dv, deltas + s);
      const ro = u16(dv, ranges + s);
      if (ro === 0) gid = (cp + delta) & 0xffff;
      else {
        const g = u16(dv, ranges + s + ro + 2 * (cp - start));
        gid = g === 0 ? 0 : (g + delta) & 0xffff;
      }
      break;
    }
  }
  if (gid >= font.numGlyphs) gid = 0;
  font.cmapCache.set(cp, gid);
  return gid;
}

function advanceOf(font, gid) {
  const idx = Math.min(gid, font.numHMetrics - 1);
  return u16(font.dv, font.tables.hmtx.off + 4 * idx);
}

function glyphRange(font, gid) {
  const { dv, tables, locaFormat } = font;
  const at = (g) => (locaFormat === 0 ? 2 * u16(dv, tables.loca.off + 2 * g) : u32(dv, tables.loca.off + 4 * g));
  return [at(gid), at(gid + 1)];
}

function checksum(bytes) {
  let sum = 0;
  const padded = bytes.length % 4 === 0 ? bytes : concat([bytes, new Uint8Array(4 - (bytes.length % 4))]);
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  for (let i = 0; i < padded.length; i += 4) sum = (sum + dv.getUint32(i)) >>> 0;
  return sum;
}

function concat(parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// A TrueType file that holds only the glyphs in `gids` (plus .notdef and composite components).
export function subsetFont(font, gids) {
  const { dv, tables } = font;
  const keep = new Set([0]);
  const stack = [...gids];
  while (stack.length) {
    const gid = stack.pop();
    if (keep.has(gid) || gid >= font.numGlyphs) continue;
    keep.add(gid);
    const [start, end] = glyphRange(font, gid);
    if (end - start < 10) continue;
    const g = tables.glyf.off + start;
    if (i16(dv, g) >= 0) continue;
    let p = g + 10;
    for (;;) {
      if (p + 4 > tables.glyf.off + end) break;
      const flags = u16(dv, p);
      stack.push(u16(dv, p + 2));
      p += 4 + (flags & 1 ? 4 : 2);
      if (flags & 8) p += 2;
      else if (flags & 0x40) p += 4;
      else if (flags & 0x80) p += 8;
      if (!(flags & 0x20)) break;
    }
  }
  const glyphs = [];
  const loca = new DataView(new ArrayBuffer(4 * (font.numGlyphs + 1)));
  let pos = 0;
  for (let gid = 0; gid < font.numGlyphs; gid++) {
    loca.setUint32(4 * gid, pos);
    if (!keep.has(gid)) continue;
    const [start, end] = glyphRange(font, gid);
    const data = font.bytes.subarray(tables.glyf.off + start, tables.glyf.off + end);
    const padded = new Uint8Array((data.length + 3) & ~3);
    padded.set(data);
    glyphs.push(padded);
    pos += padded.length;
  }
  loca.setUint32(4 * font.numGlyphs, pos);

  // Uint8Array.from copies (Buffer#slice would return a view of the shared pool).
  const slice = (t) => Uint8Array.from(font.bytes.subarray(tables[t].off, tables[t].off + tables[t].len));
  const head = slice("head");
  const hv = new DataView(head.buffer);
  hv.setUint32(8, 0); // checkSumAdjustment, set below
  hv.setInt16(50, 1); // long loca offsets
  const out = {
    cvt: tables["cvt "] ? slice("cvt ") : null,
    fpgm: tables.fpgm ? slice("fpgm") : null,
    glyf: concat(glyphs),
    head,
    hhea: slice("hhea"),
    hmtx: slice("hmtx"),
    loca: new Uint8Array(loca.buffer),
    maxp: slice("maxp"),
    prep: tables.prep ? slice("prep") : null,
  };
  const names = Object.keys(out)
    .filter((k) => out[k])
    .sort();
  const tag = (k) => (k === "cvt" ? "cvt " : k);
  const dir = new DataView(new ArrayBuffer(12 + 16 * names.length));
  dir.setUint32(0, 0x00010000);
  dir.setUint16(4, names.length);
  let pow = 1;
  let log = 0;
  while (pow * 2 <= names.length) {
    pow *= 2;
    log++;
  }
  dir.setUint16(6, pow * 16);
  dir.setUint16(8, log);
  dir.setUint16(10, names.length * 16 - pow * 16);
  const body = [];
  let off = 12 + 16 * names.length;
  names.forEach((k, i) => {
    const t = tag(k);
    const data = out[k];
    const o = 12 + 16 * i;
    for (let c = 0; c < 4; c++) dir.setUint8(o + c, t.charCodeAt(c));
    dir.setUint32(o + 4, checksum(data));
    dir.setUint32(o + 8, off);
    dir.setUint32(o + 12, data.length);
    const padded = new Uint8Array((data.length + 3) & ~3);
    padded.set(data);
    body.push(padded);
    off += padded.length;
  });
  const file = concat([new Uint8Array(dir.buffer), ...body]);
  const headAt = names.indexOf("head");
  const headOff = new DataView(file.buffer).getUint32(12 + 16 * headAt + 8);
  new DataView(file.buffer).setUint32(headOff + 8, (0xb1b0afba - checksum(file)) >>> 0);
  return file;
}

// ---------------------------------------------------------------------------------------------------------------
// Low level PDF output.

const ascii = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
const num = (x) => String(Math.round(x * 100) / 100);
const hex4 = (n) => n.toString(16).padStart(4, "0");

function utf16Hex(text) {
  let h = "FEFF";
  for (let i = 0; i < text.length; i++) h += hex4(text.charCodeAt(i));
  return `<${h}>`;
}

async function deflate(bytes) {
  const cs = new CompressionStream("deflate");
  const writer = cs.writable.getWriter();
  writer.write(bytes).catch(() => {});
  writer.close().catch(() => {});
  return new Uint8Array(await new Response(cs.readable).arrayBuffer());
}

// ---------------------------------------------------------------------------------------------------------------
// Text cleaning and font bookkeeping.

// Same set as the file name sanitiser, but newline and tab are kept.
const STRIP = charClass([[0x0, 0x8], [0xb, 0x1f], ...INVISIBLE_RANGES.slice(1)]);
const clean = (s) => String(s).replace(/\r\n?/g, "\n").normalize("NFC").replace(STRIP, "").replace(LONE_SURROGATE, "");

class FontSlot {
  constructor(key, name, bytes) {
    this.key = key;
    this.name = name;
    this.font = parseFont(bytes);
    this.used = new Map(); // gid -> code point (first seen)
    this.cache = new Map(); // code point -> {gid, w}
    this.replaced = 0;
    this.q = glyphFor(this.font, 0x3f);
  }
  glyph(cp) {
    let hit = this.cache.get(cp);
    if (hit) return hit;
    let gid = glyphFor(this.font, cp);
    let ucp = cp;
    if (gid === 0) {
      gid = this.q;
      ucp = 0x3f;
      this.replaced++;
    }
    hit = { gid, w: advanceOf(this.font, gid) / this.font.unitsPerEm };
    if (!this.used.has(gid)) this.used.set(gid, ucp);
    this.cache.set(cp, hit);
    return hit;
  }
  width(text, size) {
    let w = 0;
    for (const ch of text) w += this.glyph(ch.codePointAt(0)).w;
    return w * size;
  }
  hex(text) {
    let h = "";
    for (const ch of text) h += hex4(this.glyph(ch.codePointAt(0)).gid);
    return h;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Layout.

class Doc {
  constructor(slots, deadline, maxPages) {
    this.maxPages = maxPages;
    this.slots = slots;
    this.deadline = deadline;
    this.pages = [];
    this.ops = null;
    this.y = 0;
    this.pending = null; // list marker waiting for its first line
    this.newPage();
  }
  newPage() {
    if (this.pages.length >= this.maxPages) {
      throw new Error(`The report is too long for a PDF (more than ${this.maxPages} pages).`);
    }
    if (Date.now() > this.deadline) throw new Error("PDF generation took too long and was stopped.");
    this.ops = [];
    this.pages.push(this.ops);
    this.y = PAGE_H - MARGIN_TOP;
  }
  ensure(h) {
    if (this.y - h < MARGIN_BOTTOM) {
      this.newPage();
      return true;
    }
    return false;
  }
  rect(x, y, w, h, fill, stroke) {
    if (fill !== undefined) this.ops.push(`${num(fill)} g ${num(x)} ${num(y)} ${num(w)} ${num(h)} re f`);
    if (stroke !== undefined) this.ops.push(`${num(stroke)} G 0.5 w ${num(x)} ${num(y)} ${num(w)} ${num(h)} re S`);
  }
  text(slot, size, x, y, text, gray = 0) {
    if (text === "") return;
    this.ops.push(`BT ${num(gray)} g /${slot.key} ${num(size)} Tf ${num(x)} ${num(y)} Td <${slot.hex(text)}> Tj ET`);
  }
  slot(key) {
    return this.slots[key];
  }
}

// Inline model: runs of {font, text, scale}. Newlines in text are hard breaks.
function layoutRuns(doc, runs, width, size, firstIndent = 0) {
  const lines = [];
  let cur = { segs: [], w: 0 };
  let avail = width - firstIndent;
  const flush = () => {
    const last = cur.segs[cur.segs.length - 1];
    if (last) {
      const t = last.text.replace(/ +$/, "");
      if (t !== last.text) {
        last.text = t;
        last.w = doc.slot(last.font).width(t, last.size);
      }
      if (last.text === "") cur.segs.pop();
    }
    cur.w = cur.segs.reduce((a, s) => a + s.w, 0);
    lines.push(cur);
    cur = { segs: [], w: 0 };
    avail = width;
  };
  const push = (font, scale, text, w) => {
    const sz = size * scale;
    const last = cur.segs[cur.segs.length - 1];
    if (last && last.font === font && last.size === sz) {
      last.text += text;
      last.w += w;
    } else cur.segs.push({ font, size: sz, text, w });
    cur.w += w;
  };
  for (const run of runs) {
    const slot = doc.slot(run.font);
    const sz = size * run.scale;
    for (const tok of run.text.split(/(\n|[ \t]+)/)) {
      if (tok === "") continue;
      if (tok === "\n") {
        flush();
        continue;
      }
      if (/^[ \t]+$/.test(tok)) {
        if (cur.w > 0) push(run.font, run.scale, " ", slot.width(" ", sz));
        continue;
      }
      const ww = slot.width(tok, sz);
      if (cur.w + ww <= avail) {
        push(run.font, run.scale, tok, ww);
      } else if (ww <= width - 0.01 && cur.w > 0) {
        flush();
        push(run.font, run.scale, tok, ww);
      } else {
        // Longer than a whole line (long URL, hash, base64): break between characters.
        let piece = "";
        let pw = 0;
        for (const ch of tok) {
          const cw = slot.width(ch, sz);
          if (cur.w + pw + cw > avail && (piece !== "" || cur.w > 0)) {
            if (piece !== "") push(run.font, run.scale, piece, pw);
            flush();
            piece = "";
            pw = 0;
          }
          piece += ch;
          pw += cw;
        }
        if (piece !== "") push(run.font, run.scale, piece, pw);
      }
    }
  }
  if (cur.segs.length > 0 || lines.length === 0) flush();
  return lines;
}

const lineHeight = (line, size) => Math.max(size, ...line.segs.map((s) => s.size)) * LEADING;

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

function inlineRuns(nodes, font, out, depth = 0) {
  for (const n of nodes) {
    if (depth > MAX_DEPTH) {
      out.push({ font, text: clean(plainText(n)), scale: 1 });
      continue;
    }
    switch (n.type) {
      case "text":
        out.push({ font, text: clean(n.value), scale: 1 });
        break;
      case "strong":
        inlineRuns(n.children, "bold", out, depth + 1);
        break;
      case "inlineCode":
        out.push({ font: "mono", text: clean(n.value), scale: 0.92 });
        break;
      case "break":
        out.push({ font, text: "\n", scale: 1 });
        break;
      case "link": {
        inlineRuns(n.children, font, out, depth + 1);
        const label = clean(plainText(n));
        const url = clean(n.url ?? "");
        if (url && url !== label && url !== `mailto:${label}`) out.push({ font, text: ` (${url})`, scale: 1 });
        break;
      }
      case "image":
        out.push({ font, text: `[image: ${clean(n.alt ?? "")}]${n.url ? ` (${clean(n.url)})` : ""}`, scale: 1 });
        break;
      case "html":
        out.push({ font: "mono", text: clean(n.value), scale: 0.92 });
        break;
      case "footnoteReference":
        out.push({ font, text: `[^${clean(n.label ?? n.identifier ?? "")}]`, scale: 1 });
        break;
      default:
        if (n.children) inlineRuns(n.children, font, out, depth + 1);
        else if (typeof n.value === "string") out.push({ font, text: clean(n.value), scale: 1 });
    }
  }
  return out;
}

function takeMarker(doc, baseline, size) {
  if (!doc.pending) return;
  const m = doc.pending;
  doc.pending = null;
  doc.text(doc.slot("regular"), size, m.x(doc.slot("regular").width(m.text, size)), baseline, m.text);
}

// Draws one laid out line at the cursor. `c` carries x, quote bars and the code background.
function emitLine(doc, c, line, size, opts = {}) {
  const lh = lineHeight(line, size);
  doc.ensure(lh);
  const top = doc.y;
  const baseline = top - lh + lh * 0.3;
  for (const bx of c.bars) doc.rect(bx, top - lh, 1.6, lh, 0.75);
  if (opts.bg !== undefined) doc.rect(c.x, top - lh, c.w, lh, opts.bg);
  let x = c.x + (opts.pad ?? 0);
  if (opts.align === "right") x = c.x + c.w - line.w - (opts.pad ?? 0);
  else if (opts.align === "center") x = c.x + (c.w - line.w) / 2;
  takeMarker(doc, baseline, size);
  for (const seg of line.segs) {
    doc.text(doc.slot(seg.font), seg.size, x, baseline, seg.text, opts.gray ?? 0);
    x += seg.w;
  }
  doc.y = top - lh;
}

function gap(doc, h) {
  doc.y -= h;
}

function paragraph(doc, c, runs, size, spaceAfter = 6, opts = {}) {
  const lines = layoutRuns(doc, runs, c.w - (opts.pad ?? 0) * 2, size);
  for (const l of lines) emitLine(doc, c, l, size, opts);
  gap(doc, spaceAfter);
}

function codeBlock(doc, c, value) {
  const slot = doc.slot("mono");
  const maxW = c.w - 12;
  const rows = [];
  for (const raw of clean(value).replace(/\n$/, "").split("\n")) {
    let col = 0;
    let expanded = "";
    for (const ch of raw) {
      if (ch === "\t") {
        const n = 4 - (col % 4);
        expanded += " ".repeat(n);
        col += n;
      } else {
        expanded += ch;
        col++;
      }
    }
    let piece = "";
    let w = 0;
    for (const ch of expanded) {
      const cw = slot.width(ch, CODE);
      if (w + cw > maxW && piece !== "") {
        rows.push(piece);
        piece = "";
        w = 0;
      }
      piece += ch;
      w += cw;
    }
    rows.push(piece);
  }
  const bg = 0.95;
  const lh = CODE * 1.35;
  const blank = { segs: [], w: 0 };
  doc.ensure(lh * 3);
  emitLine(doc, c, blank, CODE * 0.6, { bg });
  for (const r of rows) {
    const line = r === "" ? blank : { segs: [{ font: "mono", size: CODE, text: r, w: slot.width(r, CODE) }], w: 0 };
    line.w = r === "" ? 0 : line.segs[0].w;
    emitLine(doc, c, line, CODE * 0.98, { bg, pad: 6 });
  }
  emitLine(doc, c, blank, CODE * 0.6, { bg });
  gap(doc, 7);
}

const HEADING = [0, 18, 15, 12.5, 11.5, 11, 10.5];

function tableBlock(doc, c, node) {
  const rows = node.children.map((r) => r.children.map((cell) => inlineRuns(cell.children, "regular", [])));
  const cols = Math.max(1, ...rows.map((r) => r.length));
  const pad = 4;
  const slot = (f) => doc.slot(f);
  // Natural (one line) and minimum (longest word) width per column.
  const natural = new Array(cols).fill(0);
  const minimum = new Array(cols).fill(0);
  rows.forEach((row, ri) => {
    row.forEach((runs, ci) => {
      const font = ri === 0 ? "bold" : null;
      let nat = 0;
      let min = 0;
      for (const run of runs) {
        const f = font && run.font === "regular" ? font : run.font;
        const sz = CELL * run.scale;
        for (const part of run.text.split("\n")) {
          nat = Math.max(nat, slot(f).width(part, sz));
          for (const word of part.split(/[ \t]+/)) min = Math.max(min, Math.min(slot(f).width(word, sz), 90));
        }
      }
      natural[ci] = Math.max(natural[ci], nat + 2 * pad);
      minimum[ci] = Math.max(minimum[ci], min + 2 * pad);
    });
  });
  const total = c.w;
  let widths;
  const sumNat = natural.reduce((a, b) => a + b, 0);
  const sumMin = minimum.reduce((a, b) => a + b, 0);
  if (sumNat <= total) widths = natural.map((w) => w + (total - sumNat) / cols);
  else if (sumMin >= total) widths = minimum.map((w) => (w * total) / sumMin);
  else {
    const extra = total - sumMin;
    const want = natural.map((n, i) => n - minimum[i]);
    const sumWant = want.reduce((a, b) => a + b, 0);
    widths = minimum.map((m, i) => m + (extra * want[i]) / sumWant);
  }
  const lh = CELL * LEADING;
  const prepared = rows.map((row, ri) =>
    Array.from({ length: cols }, (_, ci) => {
      const runs = (row[ci] ?? []).map((r) => (ri === 0 && r.font === "regular" ? { ...r, font: "bold" } : r));
      return layoutRuns(doc, runs, widths[ci] - 2 * pad, CELL);
    }),
  );
  const maxLines = Math.floor((PAGE_H - MARGIN_TOP - MARGIN_BOTTOM - 2 * pad) / lh);
  const drawSlice = (cells, from, to, header) => {
    const h = (to - from) * lh + 2 * pad;
    let x = c.x;
    cells.forEach((lines, ci) => {
      doc.rect(x, doc.y - h, widths[ci], h, header ? 0.9 : undefined, 0.55);
      const align = node.align?.[ci] ?? "left";
      let yy = doc.y - pad - lh;
      for (let k = from; k < Math.min(to, lines.length); k++) {
        const line = lines[k];
        let tx = x + pad;
        if (align === "right") tx = x + widths[ci] - pad - line.w;
        else if (align === "center") tx = x + (widths[ci] - line.w) / 2;
        for (const seg of line.segs) {
          doc.text(doc.slot(seg.font), seg.size, tx, yy + lh * 0.3, seg.text);
          tx += seg.w;
        }
        yy -= lh;
      }
      x += widths[ci];
    });
    doc.y -= h;
  };
  doc.pending && flushMarker(doc);
  prepared.forEach((cells, ri) => {
    const header = ri === 0;
    const need = Math.max(1, ...cells.map((l) => l.length));
    const fits = () => Math.floor((doc.y - MARGIN_BOTTOM - 2 * pad) / lh);
    if (need <= fits()) {
      drawSlice(cells, 0, need, header);
      return;
    }
    if (doc.y !== PAGE_H - MARGIN_TOP) {
      doc.newPage();
      if (!header) drawSlice(prepared[0], 0, Math.max(1, ...prepared[0].map((l) => l.length)), true);
    }
    if (need <= fits()) {
      drawSlice(cells, 0, need, header);
      return;
    }
    // Taller than a page: continue the row over several pages.
    let from = 0;
    while (from < need) {
      const take = Math.max(1, Math.min(need - from, fits(), maxLines));
      drawSlice(cells, from, from + take, header);
      from += take;
      if (from < need) doc.newPage();
    }
  });
  gap(doc, 8);
}

function flushMarker(doc) {
  const m = doc.pending;
  doc.pending = null;
  const lh = BODY * LEADING;
  doc.ensure(lh);
  const f = doc.slot("regular");
  doc.text(f, BODY, m.x(f.width(m.text, BODY)), doc.y - lh + lh * 0.3, m.text);
}

function blocks(doc, c, nodes, depth = 0) {
  for (const n of nodes) block(doc, c, n, depth);
}

function block(doc, c, n, depth) {
  if (depth > MAX_DEPTH) {
    paragraph(doc, c, [{ font: "regular", text: clean(plainText(n)), scale: 1 }], BODY);
    return;
  }
  switch (n.type) {
    case "heading": {
      const size = HEADING[Math.min(Math.max(n.depth, 1), 6)];
      doc.ensure(size * LEADING + BODY * LEADING * 2);
      if (doc.y !== PAGE_H - MARGIN_TOP) gap(doc, size * 0.55);
      paragraph(doc, c, inlineRuns(n.children, "bold", []), size, size * 0.3);
      break;
    }
    case "paragraph":
      paragraph(doc, c, inlineRuns(n.children, "regular", []), BODY);
      break;
    case "code":
      codeBlock(doc, c, n.value);
      break;
    case "html":
      codeBlock(doc, c, n.value);
      break;
    case "blockquote": {
      const inner = { ...c, x: c.x + 12, w: c.w - 12, bars: [...c.bars, c.x + 2] };
      blocks(doc, inner, n.children, depth + 1);
      break;
    }
    case "list": {
      const start = n.start ?? 1;
      const indent = n.ordered ? 24 : 16;
      n.children.forEach((item, i) => {
        const text = n.ordered ? `${start + i}.` : depth % 2 === 0 ? "•" : "–";
        const left = c.x + indent;
        doc.pending = { text, x: (w) => left - w - 5 };
        const inner = { ...c, x: left, w: c.w - indent };
        let kids = item.children;
        if (typeof item.checked === "boolean" && kids[0]?.type === "paragraph") {
          const first = {
            ...kids[0],
            children: [{ type: "text", value: item.checked ? "[x] " : "[ ] " }, ...kids[0].children],
          };
          kids = [first, ...kids.slice(1)];
        }
        blocks(doc, inner, kids, depth + 1);
        if (doc.pending) flushMarker(doc);
        gap(doc, 2);
      });
      gap(doc, 4);
      break;
    }
    case "thematicBreak":
      doc.ensure(12);
      doc.rect(c.x, doc.y - 6, c.w, 0.6, 0.7);
      gap(doc, 12);
      break;
    case "table":
      tableBlock(doc, c, n);
      break;
    case "definition":
      paragraph(
        doc,
        c,
        [
          {
            font: "regular",
            text: clean(`[${n.label ?? n.identifier}]: ${n.url ?? ""}${n.title ? ` "${n.title}"` : ""}`),
            scale: 1,
          },
        ],
        BODY,
      );
      break;
    case "footnoteDefinition":
      paragraph(doc, c, [{ font: "bold", text: clean(`[^${n.label ?? n.identifier}]:`), scale: 1 }], BODY, 2);
      blocks(doc, { ...c, x: c.x + 12, w: c.w - 12 }, n.children, depth + 1);
      break;
    default:
      if (n.children && n.children.every((k) => k.type !== "text")) blocks(doc, c, n.children, depth + 1);
      else if (n.children) paragraph(doc, c, inlineRuns(n.children, "regular", []), BODY);
      else if (typeof n.value === "string")
        paragraph(doc, c, [{ font: "regular", text: clean(n.value), scale: 1 }], BODY);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Public entry point.

// Builds the PDF of one finding's stored report. `fonts` = {regular, bold, mono} TrueType bytes (Geist Sans/Mono, SIL
// OFL 1.1). Resolves to {bytes, pages, replacedChars}. Rejects an unknown severity, a blank or oversized report, a
// report over MAX_PDF_PAGES pages or that takes longer than MAX_PDF_MILLIS.
export async function buildFindingReportPdf(
  { report, id, title, severity, stale = false, date = new Date(), maxPages = MAX_PDF_PAGES },
  fonts,
) {
  const sev = normalizeSeverity(severity);
  assertExportableReport(report);
  const slots = {
    regular: new FontSlot("F1", "Geist-Regular", fonts.regular),
    bold: new FontSlot("F2", "Geist-Bold", fonts.bold),
    mono: new FontSlot("F3", "GeistMono-Regular", fonts.mono),
  };
  const doc = new Doc(slots, Date.now() + MAX_PDF_MILLIS, maxPages);
  const c = { x: MARGIN_X, w: PAGE_W - 2 * MARGIN_X, bars: [] };

  const idText = clean(String(id));
  const titleText = clean(String(title ?? "")) || "Uncategorized";
  // Front matter: severity, id, title, stale notice.
  paragraph(
    doc,
    c,
    [
      { font: "bold", text: `Severity: ${sev.toUpperCase()}`, scale: 1 },
      { font: "regular", text: ` | Finding ID: ${idText}`, scale: 1 },
    ],
    9,
    4,
    { gray: 0.3 },
  );
  paragraph(doc, c, [{ font: "bold", text: titleText, scale: 1 }], 18, 4);
  if (stale) {
    paragraph(
      doc,
      c,
      [
        {
          font: "regular",
          text: "Note: traffic evidence has changed since this report was generated. This is the stored report, not a regenerated or re-verified one.",
          scale: 1,
        },
      ],
      9,
      4,
      { gray: 0.25 },
    );
  }
  doc.rect(c.x, doc.y - 4, c.w, 0.8, 0.5);
  gap(doc, 14);

  const tree = unified().use(remarkParse).use(remarkGfm).parse(clean(report));
  blocks(doc, c, tree.children);

  // The renderer replaces glyphs that the font lacks; say so inside the document.
  const replaced = Object.values(slots).reduce((a, s) => a + s.replaced, 0);
  if (replaced > 0) {
    gap(doc, 6);
    paragraph(
      doc,
      c,
      [
        {
          font: "regular",
          text: `Note: ${replaced} character(s) are not available in the PDF font and were replaced with "?". The Markdown export keeps the original text.`,
          scale: 1,
        },
      ],
      8.5,
      0,
      { gray: 0.3 },
    );
  }

  // Footers (need the page count).
  const total = doc.pages.length;
  const reg = slots.regular;
  doc.pages.forEach((ops, i) => {
    doc.ops = ops;
    const right = `Page ${i + 1} of ${total}`;
    const rw = reg.width(right, 8);
    let left = `[${sev.toUpperCase()}] finding-${idText}`;
    while (left.length > 1 && reg.width(left, 8) > c.w - rw - 16) left = `${left.slice(0, -2)}…`;
    doc.text(reg, 8, c.x, 34, left, 0.4);
    doc.text(reg, 8, c.x + c.w - rw, 34, right, 0.4);
  });

  return assemble(doc, slots, titleText, date, total);
}

async function assemble(doc, slots, title, date, total) {
  const chunks = [];
  const offsets = [];
  let length = 0;
  const raw = (bytes) => {
    chunks.push(bytes);
    length += bytes.length;
  };
  raw(concat([ascii("%PDF-1.7\n%"), Uint8Array.of(0xe2, 0xe3, 0xcf, 0xd3), ascii("\n")]));
  const put = (id, dict, stream) => {
    offsets[id] = length;
    if (stream) {
      raw(ascii(`${id} 0 obj\n<< ${dict} /Length ${stream.length} >>\nstream\n`));
      raw(stream);
      raw(ascii("\nendstream\nendobj\n"));
    } else raw(ascii(`${id} 0 obj\n${dict}\nendobj\n`));
  };

  // Object numbers: 1 catalog, 2 pages, 3 info, then fonts (5 objects each), then pages (2 objects each).
  const fontIds = {};
  let next = 4;
  for (const key of Object.keys(slots)) {
    fontIds[key] = next;
    next += 5;
  }
  const firstPage = next;

  put(1, "<< /Type /Catalog /Pages 2 0 R >>");
  const kids = Array.from({ length: total }, (_, i) => `${firstPage + 2 * i} 0 R`).join(" ");
  put(2, `<< /Type /Pages /Count ${total} /Kids [${kids}] >>`);
  const d = date;
  const pd = (n) => String(n).padStart(2, "0");
  const stamp = `D:${d.getUTCFullYear()}${pd(d.getUTCMonth() + 1)}${pd(d.getUTCDate())}${pd(d.getUTCHours())}${pd(d.getUTCMinutes())}${pd(d.getUTCSeconds())}Z`;
  put(
    3,
    `<< /Title ${utf16Hex(title.slice(0, 200))} /Producer (ARTEX) /Creator (ARTEX finding report export) /CreationDate (${stamp}) >>`,
  );

  for (const [key, slot] of Object.entries(slots)) {
    const base = fontIds[key];
    const f = slot.font;
    const tag = `${["AAAAAA", "BAAAAA", "CAAAAA"][Number(slot.key.slice(1)) - 1]}+${slot.name}`;
    const file = subsetFont(f, slot.used.keys());
    const packed = await deflate(file);
    const gids = [...slot.used.keys()].sort((a, b) => a - b);
    const w = gids.map((g) => `${g} [${Math.round((advanceOf(f, g) * 1000) / f.unitsPerEm)}]`).join(" ");
    const scale = 1000 / f.unitsPerEm;
    put(
      base,
      `<< /Type /Font /Subtype /Type0 /BaseFont /${tag} /Encoding /Identity-H /DescendantFonts [${base + 1} 0 R] /ToUnicode ${base + 4} 0 R >>`,
    );
    put(
      base + 1,
      `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /${tag} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor ${base + 2} 0 R /DW 0 /W [${w}] /CIDToGIDMap /Identity >>`,
    );
    put(
      base + 2,
      `<< /Type /FontDescriptor /FontName /${tag} /Flags ${key === "mono" ? 5 : 4} /FontBBox [${f.bbox.map((v) => Math.round(v * scale)).join(" ")}] /ItalicAngle 0 /Ascent ${Math.round(f.ascent * scale)} /Descent ${Math.round(f.descent * scale)} /CapHeight ${Math.round(f.ascent * scale * 0.85)} /StemV 80 /FontFile2 ${base + 3} 0 R >>`,
    );
    put(base + 3, `/Length1 ${file.length} /Filter /FlateDecode`, packed);
    const entries = [...slot.used.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([g, cp]) => `<${hex4(g)}> ${utf16Hex(String.fromCodePoint(cp)).replace("<FEFF", "<")}`);
    let cmap =
      "/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def /CMapType 2 def\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n";
    for (let i = 0; i < entries.length; i += 100) {
      const part = entries.slice(i, i + 100);
      cmap += `${part.length} beginbfchar\n${part.join("\n")}\nendbfchar\n`;
    }
    cmap += "endcmap CMapName currentdict /CMap defineresource pop end end\n";
    put(base + 4, "/Filter /FlateDecode", await deflate(ascii(cmap)));
  }
  const fontRes = Object.entries(slots)
    .map(([key, slot]) => `/${slot.key} ${fontIds[key]} 0 R`)
    .join(" ");
  for (let i = 0; i < total; i++) {
    const pid = firstPage + 2 * i;
    put(
      pid,
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << ${fontRes} >> >> /Contents ${pid + 1} 0 R >>`,
    );
    put(pid + 1, "/Filter /FlateDecode", await deflate(ascii(doc.pages[i].join("\n"))));
  }
  const count = firstPage + 2 * total;
  const xrefAt = length;
  let xref = `xref\n0 ${count}\n0000000000 65535 f \n`;
  for (let i = 1; i < count; i++) xref += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  raw(ascii(`${xref}trailer\n<< /Size ${count} /Root 1 0 R /Info 3 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`));
  return {
    bytes: concat(chunks),
    pages: total,
    replacedChars: Object.values(slots).reduce((a, s) => a + s.replaced, 0),
  };
}
