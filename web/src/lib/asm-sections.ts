// The section links of one ASM schedule (#514), as a pure function so node --test checks them against the real routes
// and the route guard. Free of `@/` imports.
import { type ASMRun, idHref, runIsActive, runOverview } from "./asm.ts";

export type ASMSection = "schedules" | "runs" | "inventory" | "changes" | "coverage";

export interface ASMSectionLink {
  key: ASMSection | "latest-coverage";
  label: string;
  // A URL object built from a validated id only (idHref), a fixed path, or null when there is nothing to link.
  href: { pathname: string; query?: Record<string, string>; hash?: string } | string | null;
  note?: string; // why there is no link
}

// asmSectionLinks lists the sections of a schedule at their existing URLs, so every old link keeps working:
// Schedules /system/asm, Runs /system/asm?schedule=<id>, Inventory /system/asm/apis?schedule=<id>, Changes
// /system/asm/changes?schedule=<id>, Coverage /system/asm/run?id=<run>#coverage. runs is the schedule's run list, null
// while it loads, "error" when it could not be read (then the coverage is unknown, not "none").
//
// Coverage links the last complete baseline and says so. When the latest run is not that baseline (partial, failed,
// interrupted), its own coverage stays reachable through a second link that says it is not a baseline; a run still
// active or skipped has no coverage yet and gets none. Exposure and Vulnerabilities are not sections (owner decision).
export function asmSectionLinks(scheduleId: number, runs: readonly ASMRun[] | null | "error"): ASMSectionLink[] | null {
  const runsHref = idHref("/system/asm", "schedule", scheduleId);
  if (!runsHref) return null;
  const links: ASMSectionLink[] = [
    { key: "schedules", label: "Schedules", href: "/system/asm" },
    { key: "runs", label: "Runs", href: runsHref },
    { key: "inventory", label: "Inventory", href: idHref("/system/asm/apis", "schedule", scheduleId) },
    { key: "changes", label: "Changes", href: idHref("/system/asm/changes", "schedule", scheduleId) },
  ];
  if (runs === null) return [...links, { key: "coverage", label: "Coverage", href: null, note: "loading" }];
  if (runs === "error")
    return [...links, { key: "coverage", label: "Coverage", href: null, note: "runs not available" }];
  const ov = runOverview(runs);
  const base = ov.lastComplete ? idHref("/system/asm/run", "id", ov.lastComplete.id) : null;
  if (ov.lastComplete && base)
    links.push({
      key: "coverage",
      label: `Coverage: last complete baseline (run #${ov.lastComplete.id})`,
      href: { ...base, hash: "coverage" },
    });
  else links.push({ key: "coverage", label: "Coverage baseline", href: null, note: ov.noBaseline || "none" });
  const latest = ov.latest;
  const skipped = latest?.status === "skipped_overlap" || latest?.status === "skipped_window";
  const latestHref = latest ? idHref("/system/asm/run", "id", latest.id) : null;
  if (latest && latestHref && !ov.latestIsBaseline && !runIsActive(latest.status) && !skipped)
    links.push({
      key: "latest-coverage",
      label: `Coverage of the latest run #${latest.id} (${latest.status}, not a baseline)`,
      href: { ...latestHref, hash: "coverage" },
    });
  return links;
}
