"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, TaskFindingsPage } from "@/lib/types";
import { cn } from "@/lib/utils";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "Uncategorized";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full items-center gap-3 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium">{findingLabel(f)}</span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  Source #{f.source_task_id} · read-only
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <Badge variant="outline">Traffic evidence {f.traffic_count ?? 0}</Badge>
        {f.assets && f.assets.length > 0 && (
          <div className="hidden shrink-0 flex-wrap justify-end gap-1 sm:flex">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
        )}
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger size="sm" className="h-7 w-28 shrink-0 border-none px-1 shadow-none focus-visible:ring-0">
              <StatusBadge domain="finding" value={f.status} dot />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <StatusBadge domain="finding" value={f.status} dot />
        )}
        <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
          {new Date(f.ts).toLocaleString("zh-CN")}
        </span>
        {f.finding_id && (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}`
            }
            className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
            title="View vulnerability details"
          >
            Details
            <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11">
          <div className="mb-1 text-xs font-medium text-muted-foreground">Evidence / PoC</div>
          <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
        </div>
      )}
    </div>
  );
}

// isNodeless says a row is a finding without a graph node (ASM runs, #772): its id is "f<finding id>".
const isNodeless = (f: Finding) => f.id.startsWith("f");

type LoadState =
  | { kind: "loading" }
  | { kind: "error"; message: string } // the first load failed: nothing to show
  | { kind: "ready" };

// Older pages loaded with "Load older": their rows, the cursor after the last one, and the nodeless_version they were
// read under. They count only while the latest first page has the same version (#772).
type Older = { items: Finding[]; cursor: string | null; version: string };

// FindingsTab is mounted per task (key={taskId} in the detail page), so no response of another task can reach it.
export function FindingsTab({ taskId }: { taskId: string }) {
  const [state, setState] = React.useState<LoadState>({ kind: "loading" });
  const [stale, setStale] = React.useState<{ message: string; since: Date } | null>(null);
  const [first, setFirst] = React.useState<TaskFindingsPage | null>(null);
  const [older, setOlder] = React.useState<Older | null>(null);
  // Local status edits, applied over the loaded rows until the next answer carries them.
  const [edits, setEdits] = React.useState<Record<string, FindingStatus>>({});
  const [loadingOlder, setLoadingOlder] = React.useState(false);
  const [olderError, setOlderError] = React.useState<string | null>(null);
  const [loadedAt, setLoadedAt] = React.useState<Date | null>(null);
  const mounted = React.useRef(true);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    mounted.current = true;
    let ok = false;
    // sent: requests started; shown: the newest one whose answer was applied. An older answer never replaces a newer.
    let sent = 0;
    let shown = 0;
    const load = () => {
      const n = ++sent;
      api
        .taskFindingsPage(taskId)
        .then((page) => {
          if (!mounted.current || n < shown) return;
          shown = n;
          ok = true;
          setFirst(page);
          setEdits({});
          setState({ kind: "ready" });
          setStale(null);
          setLoadedAt(new Date());
        })
        .catch((e) => {
          if (!mounted.current) return;
          const message = (e as Error).message || "request failed";
          // Keep the last successful snapshot during transient refresh failures, and say that it is stale.
          if (ok) setStale((cur) => cur ?? { message, since: new Date() });
          else setState({ kind: "error", message });
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      mounted.current = false;
      clearInterval(t);
    };
  }, [taskId]);

  // Older pages read under another version are not current: they are dropped from view (and said so), and paging
  // starts again from the first page's cursor, so no row is stale, repeated or skipped.
  const olderValid = older && first && older.version === first.nodeless_version ? older : null;
  const nextCursor = olderValid ? olderValid.cursor : (first?.next_cursor ?? null);

  const loadOlder = async () => {
    if (!nextCursor || !first || loadingOlder) return;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      const page = await api.taskFindingsPage(taskId, nextCursor);
      if (!mounted.current) return;
      if (page.nodeless_version !== first.nodeless_version) {
        setOlderError("the findings changed meanwhile; try again");
        return;
      }
      setOlder({
        items: [...(olderValid?.items ?? []), ...page.items],
        cursor: page.next_cursor ?? null,
        version: page.nodeless_version,
      });
    } catch (e) {
      if (mounted.current) setOlderError((e as Error).message || "request failed");
    } finally {
      if (mounted.current) setLoadingOlder(false);
    }
  };

  const rows = new Map<string, Finding>();
  for (const f of [...(first?.items ?? []), ...(olderValid?.items ?? [])]) {
    if (!rows.has(f.id)) rows.set(f.id, edits[f.id] ? { ...f, status: edits[f.id] } : f);
  }

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const put = (status: FindingStatus) => setEdits((cur) => ({ ...cur, [f.id]: status }));
    const prev = f.status;
    put(next);
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(`Marked as "${statusMeta("finding", next).label}"`);
    } catch (e) {
      put(prev);
      toast.error("Update failed: " + (e as Error).message);
    }
  }, []);

  const items = [...rows.values()]
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });
  const nodelessShown = [...rows.values()].filter(isNodeless).length;

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">Vulnerabilities</span>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={`Discovery time currently ${sortPreference.direction === "asc" ? "ascending" : "descending"}, click to toggle sort direction`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>Discovery time</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {stale && (
          <p
            role="status"
            className="border-b bg-amber-50 px-4 py-2 text-xs text-amber-900 dark:bg-amber-950 dark:text-amber-100"
          >
            Refreshing the findings failed ({stale.message}). Showing the results loaded at{" "}
            {loadedAt ? loadedAt.toLocaleTimeString("zh-CN") : "an earlier time"}.
          </p>
        )}
        {older && !olderValid && (
          <p role="status" className="border-b px-4 py-2 text-xs text-muted-foreground">
            The findings changed since older ones were loaded: showing the newest. Load the older findings again.
          </p>
        )}
        {state.kind === "ready" && first?.nodes_limited && (
          <p role="status" className="border-b px-4 py-2 text-xs text-muted-foreground">
            Limited: the findings recorded in the task graph are listed up to the newest 200 per task.
          </p>
        )}
        {items.map((f) => (
          <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />
        ))}
        {state.kind === "loading" && (
          <p role="status" className="px-4 py-8 text-center text-sm text-muted-foreground">
            Loading findings…
          </p>
        )}
        {state.kind === "error" && (
          <p role="alert" className="px-4 py-8 text-center text-sm text-destructive">
            Could not load the findings of this task: {state.message}
          </p>
        )}
        {state.kind === "ready" && items.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">
            No confirmed findings yet for this task or its directly linked tasks.
          </p>
        )}
        {state.kind === "ready" && nextCursor && first && (
          <div className="flex flex-wrap items-center justify-center gap-3 border-t px-4 py-3 text-xs text-muted-foreground">
            <span role="status">
              Limited: showing {nodelessShown} of {first.nodeless_total} findings recorded without the task graph.
            </span>
            <button
              type="button"
              className="rounded-md border px-2 py-1 font-medium text-foreground hover:bg-accent disabled:opacity-50"
              onClick={loadOlder}
              disabled={loadingOlder}
            >
              {loadingOlder ? "Loading…" : "Load older findings"}
            </button>
            {olderError && (
              <span role="alert" className="text-destructive">
                Loading older findings failed: {olderError}
              </span>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
