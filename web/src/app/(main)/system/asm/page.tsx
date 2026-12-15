"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { PencilIcon, PlayIcon, PlusIcon, RadarIcon, Trash2Icon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import {
  type ASMRun,
  type ASMSchedule,
  authorizationGaps,
  dateInput,
  deleteWarning,
  enableFailure,
  runStatus,
} from "@/lib/asm";
import { scheduleIdParam } from "@/lib/asm-api-inventory";

import { errMsg, RunStatusBadge, ToneBadge, when } from "./_components/asm-bits";
import { ScheduleDetail } from "./_components/schedule-detail";
import { ScheduleFormDialog } from "./_components/schedule-form-dialog";

function SchedulesInner() {
  const [schedules, setSchedules] = React.useState<ASMSchedule[] | null>(null);
  const [lastRuns, setLastRuns] = React.useState<Record<number, ASMRun | null>>({});
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");
  const [selected, setSelected] = React.useState<number | null>(null);
  const [editing, setEditing] = React.useState<ASMSchedule | null>(null);
  const [formOpen, setFormOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState<ASMSchedule | null>(null);
  const [confirmRun, setConfirmRun] = React.useState<{ schedule: ASMSchedule; message: string } | null>(null);
  const [runKey, setRunKey] = React.useState(0);
  const [busyId, setBusyId] = React.useState<number | null>(null);

  const load = React.useCallback(() => {
    api
      .asmSchedules()
      .then(async (list) => {
        setSchedules(list);
        setError("");
        const pairs = await Promise.all(
          list.map(async (s) => [s.id, (await api.asmRuns(s.id, 1).catch(() => []))[0] ?? null] as const),
        );
        setLastRuns(Object.fromEntries(pairs));
      })
      .catch((e) => setError(errMsg(e)));
  }, []);

  React.useEffect(load, [load]);

  const toggle = async (s: ASMSchedule, on: boolean) => {
    setBusyId(s.id);
    setNotice("");
    try {
      await api.asmUpdateSchedule(s.id, { enabled: on });
      load();
    } catch (e) {
      const f = enableFailure(errMsg(e));
      if (f.kind === "scheduler_unavailable" || f.kind === "authorization") setNotice(`${s.name}: ${f.message}`);
      else toast.error(f.message);
    } finally {
      setBusyId(null);
    }
  };

  const runNow = async (s: ASMSchedule, confirm: boolean) => {
    setBusyId(s.id);
    try {
      const r = await api.asmStartRun(s.id, confirm);
      if (r.ok) {
        toast.success(`Run #${r.run.id} started`);
        setSelected(s.id);
        setRunKey((k) => k + 1);
        load();
      } else if (r.needsConfirmation) {
        setConfirmRun({ schedule: s, message: r.error });
      } else if (r.activeRunId !== null) {
        toast.error(`${r.error} (run #${r.activeRunId})`);
      } else {
        toast.error(r.error);
      }
    } catch (e) {
      toast.error(errMsg(e));
    } finally {
      setBusyId(null);
    }
  };

  const remove = async (s: ASMSchedule) => {
    try {
      await api.asmDeleteSchedule(s.id);
      toast.success("Schedule deleted");
      if (selected === s.id) setSelected(null);
      load();
    } catch (e) {
      toast.error(`Delete failed: ${errMsg(e)}`);
    }
  };

  // ?schedule=<id> (the Runs section link, #514) selects that schedule once the list holds it; /system/asm alone is
  // unchanged.
  const wanted = scheduleIdParam(useSearchParams().get("schedule"));
  const picked = React.useRef(0);
  React.useEffect(() => {
    if (!wanted || picked.current === wanted || !schedules?.some((s) => s.id === wanted)) return;
    picked.current = wanted;
    setSelected(wanted);
  }, [wanted, schedules]);

  const current = schedules?.find((s) => s.id === selected) ?? null;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <RadarIcon className="size-5" />
            ASM schedules
          </h1>
          <p className="text-muted-foreground text-sm">
            Scheduled external attack surface management: scope, run window, limits and authorisation. Operator only.
          </p>
        </div>
        <Button
          onClick={() => {
            setEditing(null);
            setFormOpen(true);
          }}
        >
          <PlusIcon className="size-4" />
          New schedule
        </Button>
      </div>

      {notice ? (
        <Alert>
          <AlertTitle>Schedule not enabled</AlertTitle>
          <AlertDescription>{notice}</AlertDescription>
        </Alert>
      ) : null}
      {error ? (
        <Alert variant="destructive">
          <AlertTitle>The schedules cannot be loaded</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Schedules</CardTitle>
          <CardDescription>
            Select a row to see its runs and inventory. Run now ignores the cron but still needs the authorisation
            record; outside the run window it asks for a confirmation and the run is recorded as such.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {schedules === null && !error ? <p className="text-muted-foreground text-sm">Loading...</p> : null}
          {schedules && schedules.length === 0 ? (
            <p className="text-muted-foreground text-sm">No schedules yet.</p>
          ) : null}
          {schedules && schedules.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Cron / window</TableHead>
                  <TableHead>Authorisation</TableHead>
                  <TableHead>Last run</TableHead>
                  <TableHead>Enabled</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {schedules.map((s) => {
                  const gaps = authorizationGaps(s);
                  const last = lastRuns[s.id];
                  return (
                    <TableRow
                      key={s.id}
                      data-state={selected === s.id ? "selected" : undefined}
                      className="cursor-pointer"
                      onClick={() => setSelected(s.id)}
                    >
                      <TableCell className="font-medium">
                        {/* The row stays clickable; this native button makes the choice keyboard operable (Enter or
                            Space) and announces the selected schedule with aria-current. */}
                        <button
                          type="button"
                          aria-current={selected === s.id ? "true" : undefined}
                          className="rounded-sm text-left underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background aria-[current=true]:underline"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelected(s.id);
                          }}
                        >
                          <span className="sr-only">Show runs of </span>
                          {s.name}
                        </button>
                      </TableCell>
                      <TableCell className="text-xs">
                        <span className="font-mono">{s.cron}</span> {s.timezone}
                        <br />
                        window {s.window_start} to {s.window_end}
                      </TableCell>
                      <TableCell className="text-xs">
                        {gaps.length === 0 ? (
                          <span title={`${s.roe_id}, approved by ${s.roe_approver}`}>
                            {s.roe_id} until {dateInput(s.roe_valid_until)} UTC
                          </span>
                        ) : (
                          // The "bad" run tone (red text on a light red tint, >= 4.5:1 in both themes), an icon and the
                          // words "run blocked": colour is never the only cue.
                          <ToneBadge tone="bad" title="A run does not start without the full record">
                            <TriangleAlertIcon aria-hidden className="size-3" />
                            Run blocked: {gaps.join(", ")}
                          </ToneBadge>
                        )}
                      </TableCell>
                      <TableCell className="text-xs">
                        {last ? (
                          <span title={runStatus(last.status).label}>
                            <RunStatusBadge status={last.status} />{" "}
                            <span className="whitespace-nowrap">{when(last.started_at, s.timezone)}</span>
                          </span>
                        ) : (
                          "-"
                        )}
                      </TableCell>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <Switch
                          checked={s.enabled}
                          disabled={busyId === s.id}
                          aria-label={`Enable ${s.name}`}
                          onCheckedChange={(v) => toggle(s, v)}
                        />
                      </TableCell>
                      <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                        <div className="flex justify-end gap-1">
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId === s.id}
                            onClick={() => runNow(s, false)}
                          >
                            <PlayIcon className="size-3.5" />
                            Run now
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            aria-label={`Edit ${s.name}`}
                            onClick={() => {
                              setEditing(s);
                              setFormOpen(true);
                            }}
                          >
                            <PencilIcon className="size-4" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            aria-label={`Delete ${s.name}`}
                            onClick={() => setDeleting(s)}
                          >
                            <Trash2Icon className="size-4" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          ) : null}
        </CardContent>
      </Card>

      {current ? <ScheduleDetail schedule={current} reload={load} refreshKey={runKey} /> : null}

      <ScheduleFormDialog
        open={formOpen}
        schedule={editing}
        onClose={() => setFormOpen(false)}
        onSaved={(s) => {
          setSelected(s.id);
          load();
        }}
      />

      <AlertDialog open={confirmRun !== null} onOpenChange={(o) => !o && setConfirmRun(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Run outside the run window?</AlertDialogTitle>
            <AlertDialogDescription>
              {confirmRun?.message}. Active checks will then touch the targets outside the hours agreed for this
              schedule. The run gets one window length as its deadline, and it is recorded as an out-of-window run with
              your identity.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const s = confirmRun?.schedule;
                setConfirmRun(null);
                if (s) void runNow(s, true);
              }}
            >
              Run now anyway
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={deleting !== null} onOpenChange={(o) => !o && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete schedule {deleting?.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              {deleting ? deleteWarning(lastRuns[deleting.id]?.status).text : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting ? deleteWarning(lastRuns[deleting.id]?.status).blocked : false}
              onClick={() => {
                const s = deleting;
                setDeleting(null);
                if (s) void remove(s);
              }}
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ASMSchedulesPage() {
  return (
    <React.Suspense fallback={null}>
      <SchedulesInner />
    </React.Suspense>
  );
}
