// Browser side of the single finding report export (issue #311): validates the snapshot, builds the file name and
// downloads either the original Markdown or a locally generated PDF. No request leaves the page except the GET of the
// three same-origin font files under /fonts/pdf/ (static assets of the export, copied from the geist package).
import { downloadBlob, downloadText, MIME } from "@/lib/data-export";
import {
  assertExportableReport,
  findingDisplayTitle,
  findingReportFilename,
  normalizeSeverity,
} from "@/lib/finding-report-export.mjs";

export type FindingReportFormat = "pdf" | "md";

// Everything the export needs, copied from the finding at the moment of the click.
export interface FindingReportSnapshot {
  id: string;
  name?: string;
  vulnclass: string;
  severity: string;
  report: string;
  stale: boolean;
}

const FONT_URLS = {
  regular: "/fonts/pdf/Geist-Regular.ttf",
  bold: "/fonts/pdf/Geist-Bold.ttf",
  mono: "/fonts/pdf/GeistMono-Regular.ttf",
} as const;
const MAX_FONT_BYTES = 1024 * 1024;

async function loadFonts(): Promise<Record<keyof typeof FONT_URLS, Uint8Array>> {
  const entries = await Promise.all(
    Object.entries(FONT_URLS).map(async ([key, url]) => {
      const res = await fetch(url, { credentials: "same-origin", cache: "force-cache" });
      if (!res.ok) throw new Error(`PDF font ${url} could not be loaded (HTTP ${res.status})`);
      const buf = await res.arrayBuffer();
      if (buf.byteLength > MAX_FONT_BYTES) throw new Error(`PDF font ${url} is unexpectedly large`);
      return [key, new Uint8Array(buf)] as const;
    }),
  );
  return Object.fromEntries(entries) as Record<keyof typeof FONT_URLS, Uint8Array>;
}

// Resolves to the saved file name once the download has been initiated. Rejects with a user-facing message on a blank
// or oversized report, an unknown severity or a PDF error; nothing is downloaded in that case.
export async function exportFindingReport(
  snapshot: FindingReportSnapshot,
  format: FindingReportFormat,
): Promise<string> {
  assertExportableReport(snapshot.report);
  const fileName: string = findingReportFilename(snapshot, format);
  if (format === "md") {
    // The original Markdown, UTF-8, no re-formatting, no BOM, no added header.
    downloadText(snapshot.report, fileName, MIME.md);
    return fileName;
  }
  const [{ buildFindingReportPdf }, fonts] = await Promise.all([import("@/lib/finding-report-pdf.mjs"), loadFonts()]);
  const { bytes } = await buildFindingReportPdf(
    {
      report: snapshot.report,
      id: snapshot.id,
      title: findingDisplayTitle(snapshot),
      severity: normalizeSeverity(snapshot.severity),
      stale: snapshot.stale,
    },
    fonts,
  );
  downloadBlob(new Blob([bytes as BlobPart], { type: "application/pdf" }), fileName);
  return fileName;
}
