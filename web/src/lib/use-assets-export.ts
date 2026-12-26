"use client";

import * as React from "react";

import { toast } from "sonner";

import { assetsCsv, assetsJson } from "./assets-export";
import { downloadText, exportFileName, fetchAllPages, MIME, type PageResult } from "./data-export";
import type { Asset } from "./types";

const MAX_EXPORT_ROWS = 50_000;

// Fetches every row matching the current type/filter (page by page) and downloads it as CSV or JSON.
// Uses the same list endpoints as the table, so the same authorization applies.
export function useAssetsExport(
  fetchPage: (limit: number, offset: number) => Promise<PageResult<Asset>>,
  filePrefix: string,
) {
  const [busy, setBusy] = React.useState(false);
  const [progress, setProgress] = React.useState("");
  const runningRef = React.useRef(false);

  const run = React.useCallback(
    async (format: "csv" | "json") => {
      if (runningRef.current) return;
      runningRef.current = true;
      setBusy(true);
      setProgress("Exporting…");
      try {
        const { rows, total, truncated } = await fetchAllPages(fetchPage, {
          maxRows: MAX_EXPORT_ROWS,
          onProgress: (loaded, all) => setProgress(`Exporting ${loaded}/${all}…`),
        });
        if (rows.length === 0) {
          toast.info("Nothing to export for the current filter");
          return;
        }
        const content = format === "csv" ? assetsCsv(rows, { bom: true }) : assetsJson(rows);
        downloadText(content, exportFileName(filePrefix, format), MIME[format]);
        if (truncated) toast.warning(`Exported the first ${rows.length} of ${total} rows (export limit)`);
        else toast.success(`Exported ${rows.length} rows`);
      } catch (reason) {
        toast.error(`Export failed: ${String((reason as Error)?.message ?? reason)}`);
      } finally {
        runningRef.current = false;
        setBusy(false);
        setProgress("");
      }
    },
    [fetchPage, filePrefix],
  );
  return { busy, progress, run };
}
