"use client";

import type * as React from "react";

import { Badge } from "@/components/ui/badge";
import { formatWhen, type RunTone, runStatus } from "@/lib/asm";
import { cn } from "@/lib/utils";

const TONE: Record<RunTone, string> = {
  ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  // amber-800: amber-700 falls to 4.46:1 on a hovered table row (bg-muted/50 over the tint).
  warn: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
  bad: "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300",
  info: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  muted: "text-muted-foreground",
};

export function RunStatusBadge({ status }: { status: string }) {
  const s = runStatus(status);
  return (
    <Badge variant="outline" className={cn("whitespace-nowrap", TONE[s.tone])}>
      {s.label}
    </Badge>
  );
}

// ToneBadge is a label in one of the run tones (used by the API inventory for coverage and provenance).
export function ToneBadge({ tone, children, title }: { tone: RunTone; children: React.ReactNode; title?: string }) {
  return (
    <Badge variant="outline" className={cn("whitespace-nowrap", TONE[tone])} title={title}>
      {children}
    </Badge>
  );
}

// when shows an instant in the schedule's timezone (or UTC, named), see formatWhen.
export function when(iso: string | null | undefined, timezone?: string | null): string {
  return formatWhen(iso, timezone);
}

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function Field({
  id,
  label,
  hint,
  className,
  children,
}: {
  id: string;
  label: string;
  hint?: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div className={cn("space-y-1.5", className)}>
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      {children}
      {hint ? <p className="text-muted-foreground text-xs">{hint}</p> : null}
    </div>
  );
}
