// Browser side of the single finding report export (issue #311): validates the snapshot, builds the file name and
// downloads either the original Markdown or a PDF generated locally in a dedicated Web Worker.
//
// Markdown never imports anything from the PDF modules. The PDF worker (and with it the PDF library and the three
// same-origin font files under /fonts/pdf/) is created only here, only after the user picked PDF, see
// finding-report-pdf.worker.ts. No request leaves the page for the export.
import { downloadBlob, downloadText, MIME } from "@/lib/data-export";
import {
  assertExportableReport,
  findingDisplayTitle,
  findingReportFilename,
  normalizeSeverity,
} from "@/lib/finding-report-export.mjs";
import { assertPdfDownloadCurrent, runPdfExport } from "@/lib/finding-report-pdf-session.mjs";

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

// Where the export runs: `signal` aborts it (unmount, other finding, other account), `isCurrent` is checked again
// before the file is handed to the browser, `startedAt` is the time of the click (the 30 s deadline counts from it).
export interface FindingReportExportContext {
  signal?: AbortSignal;
  isCurrent?: () => boolean;
  startedAt?: number;
}

// Resolves to the saved file name once the download has been initiated. Rejects with a user-facing message on a blank
// or oversized report, an unknown severity, a PDF error, a timeout or a cancel; nothing is downloaded in that case.
export async function exportFindingReport(
  snapshot: FindingReportSnapshot,
  format: FindingReportFormat,
  context: FindingReportExportContext = {},
): Promise<string> {
  const startedAt = context.startedAt ?? performance.now();
  assertExportableReport(snapshot.report);
  const fileName: string = findingReportFilename(snapshot, format);
  if (format === "md") {
    // The original Markdown, UTF-8, no re-formatting, no BOM, no added header.
    if (context.signal?.aborted || context.isCurrent?.() === false)
      throw new Error("The page changed; nothing was downloaded.");
    downloadText(snapshot.report, fileName, MIME.md);
    return fileName;
  }
  const { bytes } = await runPdfExport({
    createWorker: () => new Worker(new URL("./finding-report-pdf.worker.ts", import.meta.url)),
    payload: {
      report: snapshot.report,
      findingId: snapshot.id,
      title: findingDisplayTitle(snapshot),
      severity: normalizeSeverity(snapshot.severity),
      stale: snapshot.stale,
    },
    signal: context.signal,
    isCurrent: context.isCurrent,
    startedAt,
  });
  const blob = new Blob([bytes as BlobPart], { type: "application/pdf" });
  assertPdfDownloadCurrent({ startedAt, signal: context.signal, isCurrent: context.isCurrent });
  downloadBlob(blob, fileName);
  return fileName;
}
