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
  formatBytes,
  inventoryProblem,
  outOfWindowLabel,
  runCounters,
  runDuration,
  runIsActive,
} from "@/lib/asm";

import { errMsg, RunStatusBadge, when } from "./asm-bits";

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
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const id = schedule.id;
  // The API inventory link is built only from a positive safe integer id, through URLSearchParams, so no text from the
  // response can reach the href as markup or as another URL part.
  const apisHref =
    Number.isSafeInteger(id) && id > 0 ? `/system/asm/apis?${new URLSearchParams({ schedule: String(id) })}` : null;

  const load = React.useCallback(() => {
    api
      .asmRuns(id)
      .then((r) => {
        setRuns(r);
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
                        <Link
                          className="text-primary underline-offset-4 hover:underline"
                          href={`/system/asm/run?id=${r.id}`}
                        >
                          #{r.id}
                        </Link>
                      </TableCell>
                      <TableCell className="space-x-1">
                        <RunStatusBadge status={r.status} />
                        {r.out_of_window ? (
                          <Badge variant="outline" title={outOfWindowLabel(r)}>
                            out of window
                          </Badge>
                        ) : null}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs">{when(r.started_at, schedule.timezone)}</TableCell>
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
