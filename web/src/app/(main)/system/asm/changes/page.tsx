"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { ASM_RUNS_LIST_LIMIT, type ASMRun, type ASMSchedule, idHref } from "@/lib/asm";
import { scheduleIdParam } from "@/lib/asm-api-inventory";
import {
  ASM_CHANGE_KIND_LABELS,
  ASM_CHANGE_KINDS,
  ASM_CHANGES_ROWS_PAGE,
  ASM_CHANGES_RUNS_PAGE,
  type ASMChangeKind,
  type ASMChangeRecord,
  type ASMRunChanges,
  aggregateChanges,
  changeStatusLabel,
  changesEmptyText,
  changesRunsNotice,
  changesSummary,
  explorerRuns,
  filterChanges,
  mergeRunChanges,
  runChanges,
  runChangesUnavailable,
  runHasNoDiff,
} from "@/lib/asm-changes";

import { errMsg, RunStatusBadge, when } from "../_components/asm-bits";
import { ASMSections } from "../_components/asm-sections";

// Links in table cells are at least 24 px high (WCAG 2.2 target size).
const LINK = "inline-flex min-h-6 items-center text-primary underline-offset-4 hover:underline";

// RunLinks links a run and its coverage only by a validated id (idHref); any other id is shown as text. The coverage
// link carries the fixed fragment #coverage, which makes the run page open its coverage.json.
function RunLinks({ runId }: { runId: number }) {
  const href = idHref("/system/asm/run", "id", runId);
  if (!href) return <span>#{runId}</span>;
  return (
    <span className="flex flex-wrap gap-x-2">
      <Link className={LINK} href={href}>
        run #{runId}
      </Link>
      <Link className={LINK} href={{ ...href, hash: "coverage" }} aria-label={`coverage of run #${runId}`}>
        coverage
      </Link>
    </span>
  );
}

function runIdParam(v: string): number {
  return /^[1-9][0-9]{0,15}$/.test(v) ? Number(v) : 0;
}

// RunStateCell says what the explorer read of one run: its diff qualification, or why it has no records.
function RunStateCell({ r }: { r: ASMRunChanges }) {
  if (r.state === "not_applicable") return <span className="text-muted-foreground">no diff (run {r.run.status})</span>;
  if (r.state === "unavailable")
    return <span className="text-amber-700 dark:text-amber-300">changes.json not available: {r.error}</span>;
  if (r.state === "unreadable")
    return (
      <span className="text-amber-700 dark:text-amber-300">
        changes.json could not be read{r.storedTruncated ? " (cut at its size cap)" : ""}; open the run for the raw
        file. Its changes are unknown, not empty.
      </span>
    );
  const notes: string[] = [];
  if (r.records.length === 0) notes.push("the diff recorded no change");
  if (r.initial) notes.push("first run: everything is new");
  if (!r.complete) notes.push("diff not complete: removals and resolutions not concluded");
  if (r.coverageError) notes.push(`coverage error ${r.coverageError}: nothing removed, closed or resolved`);
  return (
    <span>
      {r.records.length} record{r.records.length === 1 ? "" : "s"}
      {notes.length ? <span className="text-amber-700 dark:text-amber-300">; {notes.join("; ")}</span> : null}
    </span>
  );
}

function ChangesInner() {
  const scheduleId = scheduleIdParam(useSearchParams().get("schedule"));
  const [schedule, setSchedule] = React.useState<ASMSchedule | null>(null);
  const [runs, setRuns] = React.useState<ASMRun[] | null>(null);
  const [loaded, setLoaded] = React.useState<ASMRunChanges[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [kind, setKind] = React.useState<ASMChangeKind | "">("");
  const [asset, setAsset] = React.useState("");
  const [fromRun, setFromRun] = React.useState("");
  const [toRun, setToRun] = React.useState("");
  const [limit, setLimit] = React.useState(ASM_CHANGES_ROWS_PAGE);
  const [foreign, setForeign] = React.useState(0);
  // gen drops the answers of an earlier schedule, so two schedules never mix; busy refuses a second "load more" while
  // one is in flight, and done holds the run ids already read, so a run is never fetched or listed twice.
  const gen = React.useRef(0);
  const busy = React.useRef(false);
  const done = React.useRef(new Set<number>());

  const loadPage = React.useCallback(async (list: ASMRun[], sid: number, g: number) => {
    if (busy.current) return;
    busy.current = true;
    setLoading(true);
    const page = list.filter((r) => !done.current.has(r.id)).slice(0, ASM_CHANGES_RUNS_PAGE);
    const out = await Promise.all(
      page.map(async (run): Promise<ASMRunChanges> => {
        if (runHasNoDiff(run.status)) return runChangesUnavailable(run, "");
        try {
          const { blob, truncated } = await api.asmArtifactBlob(run.id, "changes.json");
          return runChanges(run, await blob.text(), truncated);
        } catch (e) {
          return runChangesUnavailable(run, errMsg(e));
        }
      }),
    );
    if (g !== gen.current) return;
    for (const r of out) done.current.add(r.run.id);
    setLoaded((prev) => mergeRunChanges(prev, out, sid));
    busy.current = false;
    setLoading(false);
  }, []);

  React.useEffect(() => {
    const g = ++gen.current;
    setSchedule(null);
    setRuns(null);
    setLoaded([]);
    setError("");
    setLoading(false);
    setForeign(0);
    // The filters name runs and records of the schedule shown: they start over with another schedule.
    setKind("");
    setAsset("");
    setFromRun("");
    setToRun("");
    setLimit(ASM_CHANGES_ROWS_PAGE);
    busy.current = false;
    done.current = new Set();
    if (!scheduleId) return;
    api
      .asmSchedule(scheduleId)
      .then((s) => {
        if (g === gen.current) setSchedule(s);
      })
      .catch((e) => {
        if (g === gen.current) setError(errMsg(e));
      });
    api
      .asmRuns(scheduleId, ASM_RUNS_LIST_LIMIT)
      .then((list) => {
        if (g !== gen.current) return;
        const own = explorerRuns(list, scheduleId, ASM_RUNS_LIST_LIMIT);
        setRuns(own.runs);
        setForeign(own.foreign);
        void loadPage(own.runs, scheduleId, g);
      })
      .catch((e) => {
        if (g === gen.current) setError(errMsg(e));
      });
  }, [scheduleId, loadPage]);

  const all = React.useMemo(() => aggregateChanges(loaded), [loaded]);
  const matching = React.useMemo(
    () => filterChanges(all, { kind, asset, fromRun: runIdParam(fromRun), toRun: runIdParam(toRun) }),
    [all, kind, asset, fromRun, toRun],
  );
  const shown = matching.slice(0, limit);
  const runById = React.useMemo(() => new Map(loaded.map((r) => [r.run.id, r])), [loaded]);
  const tz = schedule?.timezone ?? "";
  const summary = React.useMemo(() => changesSummary(loaded), [loaded]);
  let emptyText = changesEmptyText(all.length, summary);
  if (loaded.length === 0) emptyText = loading ? "Loading the changes..." : "No run read yet.";

  if (!scheduleId) return <p className="text-sm">No schedule selected.</p>;
  const notice = runs ? changesRunsNotice(runs.length, ASM_RUNS_LIST_LIMIT, loaded.length) : null;
  const reset = () => setLimit(ASM_CHANGES_ROWS_PAGE);

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <Button asChild variant="ghost" size="icon" aria-label="Back to schedules">
          <Link href="/system/asm">
            <ArrowLeftIcon className="size-4" />
            <span className="sr-only">Back to schedules</span>
          </Link>
        </Button>
        <div>
          <h1 className="font-semibold text-xl tracking-tight">
            Changes across runs{schedule ? ` of ${schedule.name}` : ` of schedule #${scheduleId}`}
          </h1>
          <p className="text-muted-foreground text-sm">
            The records each run&apos;s diff wrote to its changes.json, newest run first. Runs are not compared here: a
            removal is listed only when the diff recorded one, and an unverified or pending record is never resolved.
          </p>
        </div>
      </div>

      <ASMSections scheduleId={scheduleId} current="changes" runs={runs} />

      {error ? (
        <Alert variant="destructive">
          <AlertTitle>The changes cannot be loaded</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {runs && runs.length === 0 ? <p className="text-muted-foreground text-sm">No runs yet.</p> : null}

      {runs && runs.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Runs read</CardTitle>
            <CardDescription>
              What was read of each run. A run that is not complete is not a baseline: its absences are not concluded.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-xs" data-testid="asm-changes-history-boundary">
              History boundary: at most the {ASM_RUNS_LIST_LIMIT} newest runs of the schedule are listed here;{" "}
              {runs.length} listed, {loaded.length} read.
              {notice ? ` ${notice}` : " Every listed run is read."}
              {foreign
                ? ` ${foreign} run${foreign === 1 ? "" : "s"} of another schedule in the answer were dropped.`
                : ""}
            </p>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Run</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Started</TableHead>
                  <TableHead>changes.json</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loaded.map((r) => (
                  <TableRow key={r.run.id}>
                    <TableCell className="text-xs">
                      <RunLinks runId={r.run.id} />
                    </TableCell>
                    <TableCell className="space-x-1">
                      <RunStatusBadge status={r.run.status} />
                      <Badge variant="outline">{r.run.complete ? "complete baseline" : "not a baseline"}</Badge>
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs">{when(r.run.started_at, tz)}</TableCell>
                    <TableCell className="break-words text-xs">
                      <RunStateCell r={r} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {loaded.length < runs.length ? (
              <Button
                size="sm"
                variant="outline"
                disabled={loading}
                onClick={() => void loadPage(runs, scheduleId, gen.current)}
              >
                {loading
                  ? "Loading..."
                  : `Load the next ${Math.min(ASM_CHANGES_RUNS_PAGE, runs.length - loaded.length)} older runs`}
              </Button>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {runs && runs.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Change records</CardTitle>
            <CardDescription>
              {matching.length} of {all.length} records of the {loaded.length} runs read match the filters. Findings
              that are still open (existing findings) are not changes and are not listed.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="space-y-1 text-xs">
                <label className="block" htmlFor="asm-changes-kind">
                  Change kind
                </label>
                <NativeSelect
                  id="asm-changes-kind"
                  size="sm"
                  value={kind}
                  onChange={(e) => {
                    setKind(e.target.value as ASMChangeKind | "");
                    reset();
                  }}
                >
                  <NativeSelectOption value="">All kinds</NativeSelectOption>
                  {ASM_CHANGE_KINDS.map((k) => (
                    <NativeSelectOption key={k} value={k}>
                      {ASM_CHANGE_KIND_LABELS[k]}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
              <div className="space-y-1 text-xs">
                <label className="block" htmlFor="asm-changes-asset">
                  Asset or endpoint
                </label>
                <Input
                  id="asm-changes-asset"
                  className="h-8 w-56"
                  value={asset}
                  maxLength={256}
                  onChange={(e) => {
                    setAsset(e.target.value);
                    reset();
                  }}
                />
              </div>
              <div className="space-y-1 text-xs">
                <label className="block" htmlFor="asm-changes-from">
                  From run
                </label>
                <NativeSelect
                  id="asm-changes-from"
                  size="sm"
                  value={fromRun}
                  onChange={(e) => {
                    setFromRun(e.target.value);
                    reset();
                  }}
                >
                  <NativeSelectOption value="">Oldest read</NativeSelectOption>
                  {loaded.map((r) => (
                    <NativeSelectOption key={r.run.id} value={String(r.run.id)}>
                      #{r.run.id}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
              <div className="space-y-1 text-xs">
                <label className="block" htmlFor="asm-changes-to">
                  To run
                </label>
                <NativeSelect
                  id="asm-changes-to"
                  size="sm"
                  value={toRun}
                  onChange={(e) => {
                    setToRun(e.target.value);
                    reset();
                  }}
                >
                  <NativeSelectOption value="">Newest read</NativeSelectOption>
                  {loaded.map((r) => (
                    <NativeSelectOption key={r.run.id} value={String(r.run.id)}>
                      #{r.run.id}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
            </div>
            {matching.length === 0 ? (
              <p className="text-muted-foreground text-sm">{emptyText}</p>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Run</TableHead>
                    <TableHead>Kind</TableHead>
                    <TableHead>Section</TableHead>
                    <TableHead>Record</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {shown.map((rec) => (
                    <ChangeRow key={rec.key} rec={rec} run={runById.get(rec.runId)?.run} />
                  ))}
                </TableBody>
              </Table>
            )}
            {matching.length > 0 ? (
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span data-testid="asm-changes-row-boundary">
                  Display boundary: rows are drawn {ASM_CHANGES_ROWS_PAGE} at a time; {shown.length} of{" "}
                  {matching.length} matching records are shown
                  {shown.length < matching.length ? "." : ", none is left out."}
                </span>
                {shown.length < matching.length ? (
                  <Button size="sm" variant="outline" onClick={() => setLimit((n) => n + ASM_CHANGES_ROWS_PAGE)}>
                    Show {Math.min(ASM_CHANGES_ROWS_PAGE, matching.length - shown.length)} more
                  </Button>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

function ChangeRow({ rec, run }: { rec: ASMChangeRecord; run: ASMRun | undefined }) {
  const status = changeStatusLabel(rec);
  const warn = rec.kind === "unverified" || (rec.kind === "removed" && !rec.concluded);
  return (
    <TableRow>
      <TableCell className="text-xs">
        <RunLinks runId={rec.runId} />
        {run && !run.complete ? <span className="block text-muted-foreground">not a baseline</span> : null}
      </TableCell>
      <TableCell className="text-xs">
        <Badge
          variant="outline"
          className={
            warn ? "border-amber-600/50 text-amber-800 dark:border-amber-400/50 dark:text-amber-200" : undefined
          }
        >
          {status}
        </Badge>
      </TableCell>
      <TableCell className="text-xs">{rec.sectionLabel}</TableCell>
      <TableCell className="whitespace-pre-wrap break-all font-mono text-xs">{rec.text}</TableCell>
    </TableRow>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ASMChangesPage() {
  return (
    <React.Suspense fallback={null}>
      <ChangesInner />
    </React.Suspense>
  );
}
