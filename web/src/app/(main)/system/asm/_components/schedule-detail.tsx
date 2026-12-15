"use client";

import * as React from "react";

import Link from "next/link";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import {
  type ASMRun,
  type ASMSchedule,
  ageText,
  formatBytes,
  idHref,
  inventoryProblem,
  outOfWindowLabel,
  runCounters,
  runDuration,
  runIsActive,
  runOverview,
} from "@/lib/asm";

import { errMsg, RunStatusBadge, when } from "./asm-bits";
import { ASMSections } from "./asm-sections";

// Runs of one schedule and its inventory file. Active runs refresh every 5 s.
export function ScheduleDetail({
  schedule,
  reload,
  refreshKey,
}: {
  schedule: ASMSchedule;
  reload: () => void;
  refreshKey: number;
}) {
  const [runs, setRuns] = React.useState<ASMRun[] | null>(null);
  const [loadedAt, setLoadedAt] = React.useState(() => Date.now());
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const id = schedule.id;
  // The API inventory link is built only from a positive safe integer id, through URLSearchParams, so no text from the
  // response can reach the href as markup or as another URL part.
  const apisHref =
    Number.isSafeInteger(id) && id > 0 ? `/system/asm/apis?${new URLSearchParams({ schedule: String(id) })}` : null;
  const changesHref = idHref("/system/asm/changes", "schedule", id);

  const load = React.useCallback(() => {
    api
      .asmRuns(id)
      .then((r) => {
        setRuns(r);
        setLoadedAt(Date.now());
        setError("");
      })
      .catch((e) => setError(errMsg(e)));
  }, [id]);

  // refreshKey changes when the page started a run, so the new row shows without waiting for the next poll.
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey is only a trigger.
  React.useEffect(() => {
    setRuns(null);
    load();
  }, [load, refreshKey]);

  const active = runs?.some((r) => runIsActive(r.status)) ?? false;
  React.useEffect(() => {
    if (!active) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [active, load]);

  const upload = async (file: File) => {
    setBusy(true);
    try {
      const csv = await file.text();
      const problem = inventoryProblem(csv);
      if (problem) {
        toast.error(`Inventory not uploaded: ${problem}`);
        return;
      }
      await api.asmPutInventory(id, file.name, csv);
      toast.success("Inventory uploaded");
      reload();
    } catch (e) {
      toast.error(`Upload failed: ${errMsg(e)}`);
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = "";
    }
  };

  const removeInventory = async () => {
    setBusy(true);
    try {
      await api.asmDeleteInventory(id);
      toast.success("Inventory removed");
      reload();
    } catch (e) {
      toast.error(`Remove failed: ${errMsg(e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <div className="lg:col-span-3">
        <ASMSections scheduleId={id} current="runs" runs={runs} />
      </div>
      {runs ? <RunOverviewCard schedule={schedule} runs={runs} now={loadedAt} /> : null}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="text-base">Runs of {schedule.name}</CardTitle>
          <CardDescription>
            Newest first. Open a run for its counters and the stored files.
            {apisHref ? (
              <>
                {" "}
                <Link className="text-primary underline-offset-4 hover:underline" href={apisHref}>
                  API inventory
                </Link>
              </>
            ) : null}
            {changesHref ? (
              <>
                {" "}
                <Link className="text-primary underline-offset-4 hover:underline" href={changesHref}>
                  Changes across runs
                </Link>
              </>
            ) : null}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {error ? <p className="text-destructive text-sm">{error}</p> : null}
          {runs === null && !error ? <p className="text-muted-foreground text-sm">Loading...</p> : null}
          {runs && runs.length === 0 ? <p className="text-muted-foreground text-sm">No runs yet.</p> : null}
          {runs && runs.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Run</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Started</TableHead>
                  <TableHead>Duration</TableHead>
                  <TableHead>Counters</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.map((r) => {
                  const counters = runCounters(r.counters)
                    .filter((c) => c.label === "Assets" || c.label === "Findings")
                    .map((c) => `${c.label.toLowerCase()} ${c.value}`)
                    .join(", ");
                  return (
                    <TableRow key={r.id}>
                      <TableCell>
                        <RunLink run={r} label={`#${r.id}`} />
                      </TableCell>
                      <TableCell className="space-x-1">
                        <RunStatusBadge status={r.status} />
                        {r.out_of_window ? (
                          <Badge variant="outline" title={outOfWindowLabel(r)}>
                            out of window
                          </Badge>
                        ) : null}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">
                        {when(r.started_at, schedule.timezone)}
                      </TableCell>
                      <TableCell className="text-xs">{runDuration(r) || "-"}</TableCell>
                      <TableCell className="text-xs">{counters || "-"}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Inventory</CardTitle>
          <CardDescription>
            Your own asset list (CSV with a host or an ip column). It is compared with what a run finds (shadow IT,
            possibly decommissioned) and is never sent to the model.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm">
            {schedule.inventory_name ? (
              <>
                <span className="font-mono">{schedule.inventory_name}</span> ({formatBytes(schedule.inventory_size)})
              </>
            ) : (
              <span className="text-muted-foreground">No inventory uploaded.</span>
            )}
          </p>
          <input
            ref={fileRef}
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void upload(file);
            }}
          />
          <div className="flex gap-2">
            <Button size="sm" variant="outline" disabled={busy} onClick={() => fileRef.current?.click()}>
              {schedule.inventory_name ? "Replace CSV" : "Upload CSV"}
            </Button>
            {schedule.inventory_name ? (
              <Button size="sm" variant="outline" disabled={busy} onClick={removeInventory}>
                Remove
              </Button>
            ) : null}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// RunLink links a run only by a validated id (idHref); any other id is shown as text.
function RunLink({ run, label }: { run: ASMRun; label?: string }) {
  const text = label ?? `run #${run.id}`;
  const href = idHref("/system/asm/run", "id", run.id);
  if (!href) return <span>{text}</span>;
  return (
    <Link className="text-primary underline-offset-4 hover:underline" href={href}>
      {text}
    </Link>
  );
}

// RunOverviewCard keeps the last complete baseline and the latest run apart (#282). Only stored run fields are shown:
// the complete flag, the status, the times and the stop reason as text. A run that is not complete resolves nothing.
function RunOverviewCard({ schedule, runs, now }: { schedule: ASMSchedule; runs: ASMRun[]; now: number }) {
  const o = runOverview(runs);
  const tz = schedule.timezone;
  const latest = o.latest;
  return (
    <Card className="lg:col-span-3">
      <CardHeader>
        <CardTitle className="text-base">Run state of {schedule.name}</CardTitle>
        <CardDescription>
          The last complete baseline and the latest run, kept apart. A run that is not complete is not a baseline:
          nothing it did not check is concluded absent or resolved. Ages are as of the last refresh.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4 text-sm sm:grid-cols-2">
        <section aria-labelledby={`baseline-${schedule.id}`} className="space-y-1">
          <h3 id={`baseline-${schedule.id}`} className="font-medium">
            Last complete baseline
          </h3>
          {o.lastComplete ? (
            <>
              <p className="flex flex-wrap items-center gap-2">
                <RunLink run={o.lastComplete} />
                <Badge variant="outline">complete baseline</Badge>
              </p>
              <p className="text-xs">
                Finished {when(o.lastComplete.finished_at, tz)} ({ageText(o.lastComplete.finished_at, now)})
              </p>
            </>
          ) : (
            <p className="text-amber-700 text-xs dark:text-amber-300">{o.noBaseline}</p>
          )}
        </section>
        <section aria-labelledby={`latest-${schedule.id}`} className="space-y-1">
          <h3 id={`latest-${schedule.id}`} className="font-medium">
            Latest run
          </h3>
          {latest === null ? <p className="text-muted-foreground text-xs">No run yet.</p> : null}
          {latest && o.latestIsBaseline ? (
            <p className="text-xs">
              <RunLink run={latest} /> is the baseline on the left.
            </p>
          ) : null}
          {latest && !o.latestIsBaseline ? (
            <>
              <p className="flex flex-wrap items-center gap-2">
                <RunLink run={latest} />
                <RunStatusBadge status={latest.status} />
                {latest.complete ? null : <Badge variant="outline">not a baseline</Badge>}
                {latest.out_of_window ? <Badge variant="outline">{outOfWindowLabel(latest)}</Badge> : null}
              </p>
              <p className="text-xs">
                {runIsActive(latest.status)
                  ? `In progress since ${when(latest.started_at, tz)} (${ageText(latest.started_at, now)})`
                  : `Finished ${when(latest.finished_at, tz)} (${ageText(latest.finished_at, now)})`}
              </p>
              {latest.stop_reason ? (
                <div className="text-xs">
                  <span className="text-muted-foreground">Stop reason: </span>
                  <span className="whitespace-pre-wrap break-words">{latest.stop_reason}</span>
                </div>
              ) : (
                <p className="text-muted-foreground text-xs">No stop reason recorded.</p>
              )}
              {latest.complete ? null : (
                <p className="text-muted-foreground text-xs">
                  Its absences and resolutions are not concluded; compare against the baseline instead.
                </p>
              )}
            </>
          ) : null}
        </section>
      </CardContent>
    </Card>
  );
}
