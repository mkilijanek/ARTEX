// Dedicated Web Worker of the PDF export (issue #311). It is created only when the user picks PDF (see
// finding-report-download.ts), handles exactly one request and is terminated by the page afterwards or on timeout,
// cancel, unmount, navigation or account change. It is the only module that imports the PDF library, so the library,
// this worker and the fonts it fetches are never requested by navigation, the finding view, the Export menu, the
// Markdown export, route prefetch or an idle page.
import "./finding-report-worker-shim"; // must stay first: gives the Markdown parser the one DOM call it makes at load
import pdfMake from "pdfmake/build/pdfmake";

import { loadPdfFonts } from "./finding-report-fonts.mjs";
import { ReportLimitError } from "./finding-report-model.mjs";
import { renderFindingReportPdf } from "./finding-report-pdf-core.mjs";

// The stand-in is only needed while the parser module is evaluated.
delete (globalThis as unknown as { document?: unknown }).document;

export interface PdfRenderRequest {
  type: "render";
  id: string;
  report: string;
  title: string;
  severity: string;
  stale: boolean;
  findingId: string;
}
// Unique marker of this worker entry, sent with every reply so that minification keeps it: the bundle gate
// (scripts/bundle-size.mjs, bench/bundle-exception-pdf.json) finds the worker chunk by it. Must not appear elsewhere.
const ENTRY_MARKER = "artex-pdf-export-entry/v1";

export type PdfWorkerReply =
  | { type: "result"; id: string; bytes: ArrayBuffer; pages: number; entry: string }
  | { type: "error"; id: string; message: string; kind: "limit" | "failed"; entry: string };

interface WorkerScope {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  addEventListener(type: "message", listener: (ev: MessageEvent) => void): void;
}
const scope = self as unknown as WorkerScope;
let started = false;

function isRequest(m: unknown): m is PdfRenderRequest {
  if (typeof m !== "object" || m === null) return false;
  const r = m as Record<string, unknown>;
  return (
    r.type === "render" &&
    typeof r.id === "string" &&
    typeof r.report === "string" &&
    typeof r.title === "string" &&
    typeof r.severity === "string" &&
    typeof r.stale === "boolean" &&
    typeof r.findingId === "string"
  );
}

scope.addEventListener("message", (ev) => {
  const req = ev.data;
  if (started || !isRequest(req)) return; // one request per worker; anything else is ignored
  started = true;
  void (async () => {
    try {
      const fonts = await loadPdfFonts();
      const { bytes, pages } = await renderFindingReportPdf(
        pdfMake,
        { report: req.report, id: req.findingId, title: req.title, severity: req.severity, stale: req.stale },
        fonts,
      );
      const buffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      scope.postMessage(
        { type: "result", id: req.id, bytes: buffer, pages, entry: ENTRY_MARKER } satisfies PdfWorkerReply,
        [buffer],
      );
    } catch (e) {
      const limit = e instanceof ReportLimitError;
      const message = e instanceof Error ? e.message : "The PDF could not be generated.";
      scope.postMessage({
        type: "error",
        id: req.id,
        message: message.slice(0, 300),
        kind: limit ? "limit" : "failed",
        entry: ENTRY_MARKER,
      } satisfies PdfWorkerReply);
    }
  })();
});
