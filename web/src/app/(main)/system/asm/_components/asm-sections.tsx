"use client";

import * as React from "react";

import Link from "next/link";

import { api } from "@/lib/api";
import { ASM_RUNS_LIST_LIMIT, type ASMRun, idHref, runOverview } from "@/lib/asm";
import { cn } from "@/lib/utils";

export type ASMSection = "schedules" | "runs" | "inventory" | "changes" | "coverage";

const LINK =
  "inline-flex min-h-8 items-center rounded-md px-2.5 text-sm underline-offset-4 hover:bg-muted focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50";

// ASMSections is the section navigation of one schedule (#514): Schedules, Runs, Inventory, Changes and Coverage are
// links to the existing pages at their existing URLs, so every old link keeps working. Every href is built from the
// validated schedule or run id (idHref). Coverage opens the coverage of the last complete baseline run; without one it
// says so instead of linking a partial run. Exposure and Vulnerabilities are not sections yet (owner decision).
export function ASMSections({
  scheduleId,
  current,
  runs: given,
}: {
  scheduleId: number;
  current: ASMSection;
  runs?: ASMRun[] | null;
}) {
  const [loaded, setLoaded] = React.useState<ASMRun[] | null>(null);
  React.useEffect(() => {
    setLoaded(null);
    if (given !== undefined || !idHref("/system/asm", "schedule", scheduleId)) return;
    let live = true;
    api
      .asmRuns(scheduleId, ASM_RUNS_LIST_LIMIT)
      .then((r) => {
        if (live) setLoaded(r);
      })
      .catch(() => {
        if (live) setLoaded([]);
      });
    return () => {
      live = false;
    };
  }, [scheduleId, given]);
  // runs given by the page (null while it loads them), or the ones this nav loaded itself.
  const external = given !== undefined;
  const runs = external ? (given as ASMRun[] | null) : loaded;
  const runsHref = idHref("/system/asm", "schedule", scheduleId);
  if (!runsHref) return null;
  const baseline = runs ? runOverview(runs).lastComplete : null;
  const runHref = baseline ? idHref("/system/asm/run", "id", baseline.id) : null;
  const items: {
    key: ASMSection;
    label: string;
    href: React.ComponentProps<typeof Link>["href"] | null;
    note?: string;
  }[] = [
    { key: "schedules", label: "Schedules", href: "/system/asm" },
    { key: "runs", label: "Runs", href: runsHref },
    { key: "inventory", label: "Inventory", href: idHref("/system/asm/apis", "schedule", scheduleId) },
    { key: "changes", label: "Changes", href: idHref("/system/asm/changes", "schedule", scheduleId) },
    {
      key: "coverage",
      label: "Coverage",
      href: runHref ? { ...runHref, hash: "coverage" } : null,
      note: runs === null ? "loading" : "no complete run",
    },
  ];
  return (
    <nav aria-label="ASM sections" className="flex flex-wrap items-center gap-1 border-b pb-2">
      {items.map((it) =>
        it.href ? (
          <Link
            key={it.key}
            href={it.href}
            aria-current={it.key === current ? "page" : undefined}
            className={cn(LINK, it.key === current ? "bg-muted font-medium" : "text-primary")}
          >
            {it.key === "coverage" && baseline ? `Coverage (run #${baseline.id})` : it.label}
          </Link>
        ) : (
          <span key={it.key} className="px-2.5 text-muted-foreground text-sm">
            {it.label} ({it.note})
          </span>
        ),
      )}
    </nav>
  );
}
