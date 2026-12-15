"use client";

import * as React from "react";

import Link from "next/link";

import { api } from "@/lib/api";
import { ASM_RUNS_LIST_LIMIT, type ASMRun, idHref } from "@/lib/asm";
import { type ASMSection, asmSectionLinks } from "@/lib/asm-sections";
import { cn } from "@/lib/utils";

export type { ASMSection } from "@/lib/asm-sections";

const LINK =
  "inline-flex min-h-8 items-center rounded-md px-2.5 text-sm underline-offset-4 hover:bg-muted focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50";

// ASMSections is the section navigation of one schedule (#514): the links of asmSectionLinks (lib/asm-sections.ts) at
// the existing URLs. Coverage names the last complete baseline it opens; the latest run's coverage stays reachable when
// that run is not the baseline. A run list that cannot be read leaves the coverage unknown, never "none".
export function ASMSections({
  scheduleId,
  current,
  runs: given,
}: {
  scheduleId: number;
  current: ASMSection;
  runs?: ASMRun[] | null;
}) {
  const [loaded, setLoaded] = React.useState<ASMRun[] | null | "error">(null);
  React.useEffect(() => {
    setLoaded(null);
    if (given !== undefined || !idHref("/system/asm", "schedule", scheduleId)) return;
    let live = true;
    api
      .asmRuns(scheduleId, ASM_RUNS_LIST_LIMIT)
      .then((r) => {
        if (live) setLoaded(r.filter((x) => x.schedule_id === scheduleId));
      })
      .catch(() => {
        if (live) setLoaded("error");
      });
    return () => {
      live = false;
    };
  }, [scheduleId, given]);
  // runs given by the page (null while it loads them: not "??", which would drop that null), or the ones this nav
  // loaded itself.
  let source: ASMRun[] | null | "error" = loaded;
  if (given !== undefined) source = given;
  const links = asmSectionLinks(scheduleId, source);
  if (!links) return null;
  return (
    <nav aria-label="ASM sections" className="flex flex-wrap items-center gap-1 border-b pb-2">
      {links.map((it) =>
        it.href ? (
          <Link
            key={it.key}
            href={it.href}
            aria-current={it.key === current ? "page" : undefined}
            className={cn(LINK, it.key === current ? "bg-muted font-medium" : "text-primary")}
          >
            {it.label}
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
