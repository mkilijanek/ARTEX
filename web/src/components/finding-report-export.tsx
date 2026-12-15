"use client";

import * as React from "react";

import { toast } from "sonner";

import { ExportMenu } from "@/components/export-menu";
import { auth } from "@/lib/auth";
import { exportFindingReport, type FindingReportFormat } from "@/lib/finding-report-download";
import type { Finding } from "@/lib/types";

// Export menu of the Detailed report card (issue #311): the stored report as PDF or Markdown. Shown only for a
// non-blank report. The snapshot is taken at the click and a second export cannot start while one runs (the ref flips
// synchronously, state would be a render late); the busy state is released after a success, an error and a cancel.
// A running export is cancelled, and its PDF worker terminated, when the component unmounts, when another finding is
// shown (the detail route keeps this component mounted while ?id= changes) or when the signed-in account changes; a
// cancelled export never downloads anything and says nothing.
export function FindingReportExport({ finding }: { finding: Finding }) {
  const running = React.useRef(false);
  const controller = React.useRef<AbortController | null>(null);
  const accountAtClick = React.useRef<number | null>(null);
  const [busy, setBusy] = React.useState(false);

  // Cleanup runs on unmount and whenever the finding id changes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: finding.id is the trigger, not a value used inside
  React.useLayoutEffect(() => {
    return () => controller.current?.abort();
  }, [finding.id]);

  React.useEffect(
    () =>
      auth.subscribeMe(() => {
        if (running.current && (auth.getMe()?.id ?? null) !== accountAtClick.current) controller.current?.abort();
      }),
    [],
  );

  const run = async (format: FindingReportFormat) => {
    if (running.current) return;
    running.current = true;
    const startedAt = performance.now();
    const ctl = new AbortController();
    controller.current = ctl;
    accountAtClick.current = auth.getMe()?.id ?? null;
    const account = accountAtClick.current;
    const stale = !!finding.report_stale;
    setBusy(true);
    try {
      const fileName = await exportFindingReport(
        {
          id: finding.id,
          name: finding.name,
          vulnclass: finding.vulnclass,
          severity: finding.severity,
          report: finding.report ?? "",
          stale,
        },
        format,
        {
          signal: ctl.signal,
          startedAt,
          isCurrent: () => !ctl.signal.aborted && (auth.getMe()?.id ?? null) === account,
        },
      );
      if (stale) {
        toast.warning(`Exported ${fileName}`, {
          description:
            "This is the stored report. Traffic evidence has changed since it was generated; it was not regenerated.",
        });
      } else {
        toast.success(`Exported ${fileName}`);
      }
    } catch (e) {
      if (!ctl.signal.aborted) toast.error(`Export failed: ${(e as Error).message}`);
    } finally {
      if (controller.current === ctl) controller.current = null;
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
