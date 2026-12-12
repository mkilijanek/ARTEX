// Test-only helper (not imported by production code): a small PDF reader that is independent of the writer. It reads
// objects, Flate streams, the ToUnicode maps and the text shown on each page, straight from the file bytes.
import { inflateSync } from "node:zlib";

export function readPdf(bytes) {
  const text = Buffer.from(bytes).toString("latin1"); // 1:1 bytes, offsets stay valid
  const objects = new Map();
  const re = /(\d+) 0 obj\n/g;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const id = Number(m[1]);
    const start = m.index + m[0].length;
    const end = text.indexOf("endobj", start);
    let body = text.slice(start, end);
    let stream = null;
    const s = body.indexOf("stream\n");
    if (s >= 0) {
      const len = Number(/\/Length (\d+)/.exec(body)[1]);
      const from = start + s + "stream\n".length;
      stream = Buffer.from(bytes).subarray(from, from + len);
      body = body.slice(0, s);
    }
    objects.set(id, { id, offset: m.index, dict: body, stream });
  }
  return { text, objects };
}

function streamText(obj) {
  return obj.dict.includes("/FlateDecode") ? inflateSync(obj.stream) : obj.stream;
}

export function pageTexts(bytes) {
  const { objects } = readPdf(bytes);
  const toUni = {}; // font resource name -> Map(gid -> string)
  for (const o of objects.values()) {
    if (!o.dict.includes("/Subtype /Type0")) continue;
    const cmap = streamText(objects.get(Number(/\/ToUnicode (\d+) 0 R/.exec(o.dict)[1]))).toString("latin1");
    const map = new Map();
    for (const m of cmap.matchAll(/<([0-9a-f]{4})> <([0-9a-f]+)>/g)) {
      let s = "";
      for (let i = 0; i < m[2].length; i += 4) s += String.fromCharCode(Number.parseInt(m[2].slice(i, i + 4), 16));
      map.set(Number.parseInt(m[1], 16), s);
    }
    toUni[o.id] = map;
  }
  const pages = [];
  for (const o of objects.values()) {
    if (!o.dict.includes("/Type /Page ")) continue;
    const res = {};
    for (const m of o.dict.matchAll(/\/(F\d) (\d+) 0 R/g)) res[m[1]] = toUni[Number(m[2])];
    const content = streamText(objects.get(Number(/\/Contents (\d+) 0 R/.exec(o.dict)[1]))).toString("latin1");
    const lines = [];
    for (const m of content.matchAll(/\/(F\d) [\d.]+ Tf [\d.-]+ [\d.-]+ Td <([0-9a-f]*)> Tj/g)) {
      let s = "";
      for (let i = 0; i < m[2].length; i += 4) s += res[m[1]].get(Number.parseInt(m[2].slice(i, i + 4), 16)) ?? "�";
      lines.push(s);
    }
    pages.push({ lines, content, id: o.id });
  }
  return pages.sort((a, b) => a.id - b.id);
}

export const pdfText = (bytes) =>
  pageTexts(bytes)
    .flatMap((p) => p.lines)
    .join("\n");
