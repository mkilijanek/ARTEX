"use client";

import * as React from "react";

import { toast } from "sonner";

import { ExportMenu } from "@/components/export-menu";
import { exportFindingReport, type FindingReportFormat } from "@/lib/finding-report-download";
import type { Finding } from "@/lib/types";

// Export menu of the Detailed report card (issue #311): the stored report as PDF or Markdown. Shown only for a
// non-blank report. The snapshot is taken at the click, a second export cannot start while one runs (the ref flips
// synchronously, state would be a render late) and the busy state is released after a success and after an error.
export function FindingReportExport({ finding }: { finding: Finding }) {
  const running = React.useRef(false);
  const [busy, setBusy] = React.useState(false);

  const run = async (format: FindingReportFormat) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    try {
      const fileName = await exportFindingReport(
        {
          id: finding.id,
          name: finding.name,
          vulnclass: finding.vulnclass,
          severity: finding.severity,
          report: finding.report ?? "",
          stale: !!finding.report_stale,
        },
        format,
      );
      if (finding.report_stale) {
        toast.warning(`Exported ${fileName}`, {
          description:
            "This is the stored report. Traffic evidence has changed since it was generated; it was not regenerated.",
        });
      } else {
        toast.success(`Exported ${fileName}`);
      }
    } catch (e) {
      toast.error(`Export failed: ${(e as Error).message}`);
    } finally {
      running.current = false;
      setBusy(false);
    }
  };

  if (!finding.report || finding.report.trim() === "") return null;
  return (
    <ExportMenu
      busy={busy}
      busyLabel="Exporting…"
      items={[
        { label: "PDF (.pdf)", onSelect: () => void run("pdf") },
        { label: "Markdown (.md)", onSelect: () => void run("md") },
      ]}
    />
  );
}
