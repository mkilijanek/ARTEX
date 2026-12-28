"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, DownloadIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import {
  ASM_ARTIFACT_NAMES,
  ASM_COVERAGE_ENTRIES_PAGE,
  ASM_COVERAGE_OUTCOMES,
  type ASMArtifact,
  type ASMChangesView,
  type ASMCoverageView,
  type ASMPreviewContent,
  type ASMPreviewFailureKind,
  type ASMRun,
  artifactPreviewContent,
  COVERAGE_UNKNOWN_OUTCOME,
  coverageChecks,
  coverageDetailLabel,
  coverageEntriesNotice,
  coverageOutcomeLabel,
  filterCoverageEntries,
  formatBytes,
  formatOutcomeCounts,
  groupCoverageEntries,
  idHref,
  outOfWindowLabel,
  parseChanges,
  parseCoverage,
  previewFailure,
  runCounters,
  runDuration,
  runIsActive,
} from "@/lib/asm";

import { errMsg, RunStatusBadge, ToneBadge, when } from "../_components/asm-bits";
import { ASMSections } from "../_components/asm-sections";

// Preview is the View pane of one run file (#773). It is shown, scrolled to and focused as soon as View is pressed,
// so the loading state, the failure or the content is visible where the user looks; before #773 the pane was added
// below the files table, off screen, and View looked like it did nothing.
type Preview =
  | { name: string; state: "loading" }
  | { name: string; state: "error"; kind: ASMPreviewFailureKind; message: string }
  | {
      name: string;
      state: "ready";
      content: ASMPreviewContent;
      text: string;
      cut: boolean; // the view is not the whole stored file
      storedTruncated: boolean; // the server cut the file at its size cap
      changes: ASMChangesView | null;
      coverage: ASMCoverageView | null;
    };

const FAILURE_TITLE: Record<ASMPreviewFailureKind, string> = {
  not_found: "File not found",
  forbidden: "Access denied",
  network: "Network error",
  server: "Server error",
  other: "The file cannot be shown",
};

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// CoverageEntries lists the (check, target) entries of coverage.json for analysts (#282): grouped by effective outcome,
// filtered by check and outcome, drawn in bounded steps. Every value is text from the validated manifest.
function CoverageEntries({ view }: { view: ASMCoverageView }) {
  const [check, setCheck] = React.useState("");
  const [outcome, setOutcome] = React.useState("");
  const [limit, setLimit] = React.useState(ASM_COVERAGE_ENTRIES_PAGE);
  const checks = React.useMemo(() => coverageChecks(view.entries), [view.entries]);
  const matching = React.useMemo(
    () => filterCoverageEntries(view.entries, { check, outcome }),
    [view.entries, check, outcome],
  );
  const groups = React.useMemo(() => groupCoverageEntries(matching, limit), [matching, limit]);
  const shown = groups.reduce((n, g) => n + g.entries.length, 0);
  const notice = coverageEntriesNotice(view, shown, matching.length);
  const filter = (set: (v: string) => void) => (e: React.ChangeEvent<HTMLSelectElement>) => {
    set(e.target.value);
    setLimit(ASM_COVERAGE_ENTRIES_PAGE);
  };
  return (
    <section aria-labelledby="coverage-entries-title" className="space-y-3">
      <h3 id="coverage-entries-title" className="font-semibold text-sm">
        Entries (check, target)
      </h3>
      <div className="space-y-1 text-muted-foreground text-xs">
        <p>
          Each entry is how one check ran against one target, with its effective outcome (the highest of its attempts).
        </p>
        <p>
          ok or empty is evidence that something is absent only when the check can establish that absence and its
          required coverage was achieved (for a port scan: the port was in the scanned set and the host was not
          filtered). ok or empty from any other check is a successful run, not evidence.
        </p>
        <p>
          failed, timeout, interrupted, budget_exhausted, partial and not_run (and a filtered host) never count as
          removal evidence: the absence stays unverified. out_of_scope means the target was not authorized to check; it
          is never removed.
        </p>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1 text-xs">
          <span className="block" aria-hidden="true">
            Check
          </span>
          <NativeSelect size="sm" value={check} onChange={filter(setCheck)} aria-label="Filter by check">
            <NativeSelectOption value="">All checks</NativeSelectOption>
            {checks.map((c) => (
              <NativeSelectOption key={c} value={c}>
                {c}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>
        <div className="space-y-1 text-xs">
          <span className="block" aria-hidden="true">
            Outcome
          </span>
          <NativeSelect size="sm" value={outcome} onChange={filter(setOutcome)} aria-label="Filter by outcome">
            <NativeSelectOption value="">All outcomes</NativeSelectOption>
            {ASM_COVERAGE_OUTCOMES.map((o) => (
              <NativeSelectOption key={o} value={o}>
                {o}
              </NativeSelectOption>
            ))}
            <NativeSelectOption value={COVERAGE_UNKNOWN_OUTCOME}>unknown outcomes</NativeSelectOption>
          </NativeSelect>
        </div>
        <p className="text-xs" aria-live="polite">
          {matching.length} of {view.entries.length} listed entries match.
        </p>
      </div>
      {notice ? <p className="text-amber-700 text-xs dark:text-amber-300">{notice}</p> : null}
      {view.entries.length === 0 ? <p className="text-muted-foreground text-xs">The file lists no entry.</p> : null}
      {groups.map((g) => (
        <section key={g.outcome} aria-label={`Entries with outcome ${g.label}`} className="space-y-1">
          <h4 className="font-mono font-semibold text-xs">
            {g.label} <span className="font-normal text-muted-foreground">({g.total})</span>
          </h4>
          {g.entries.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Target</TableHead>
                  <TableHead>Check</TableHead>
                  <TableHead>Outcome</TableHead>
                  <TableHead>Detail</TableHead>
                  <TableHead>Attempts</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {g.entries.map((e) => (
                  <TableRow key={`${e.check}\u001e${e.target}`}>
                    <TableCell className="max-w-72 whitespace-normal break-all font-mono text-xs">{e.target}</TableCell>
                    <TableCell className="font-mono text-xs">{e.check}</TableCell>
                    <TableCell className="font-mono text-xs">
                      {coverageOutcomeLabel(e.outcome)}
                      {e.observed ? <span className="text-muted-foreground"> (observed)</span> : null}
                    </TableCell>
                    <TableCell className="whitespace-normal break-all font-mono text-xs">
                      {coverageDetailLabel(e.detail)}
                    </TableCell>
                    <TableCell className="whitespace-normal font-mono text-xs">
                      {e.attempts.length === 0 && e.attemptsTruncated === 0
                        ? "-"
                        : e.attempts
                            .map(
                              (a) =>
                                `#${a.seq ?? "?"} ${coverageOutcomeLabel(a.outcome)}${a.detail ? ` ${coverageDetailLabel(a.detail)}` : ""}`,
                            )
                            .join("; ")}
                      {e.attemptsTruncated > 0 ? ` (+${e.attemptsTruncated} beyond the cap)` : ""}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : null}
        </section>
      ))}
      {shown < matching.length ? (
        <Button size="sm" variant="outline" onClick={() => setLimit((n) => n + ASM_COVERAGE_ENTRIES_PAGE)}>
          Show {Math.min(ASM_COVERAGE_ENTRIES_PAGE, matching.length - shown)} more entries
        </Button>
      ) : null}
    </section>
  );
}

// CoverageView renders coverage.json (#379): the counts per effective outcome, overall and per check.
function CoverageView({ view, text }: { view: ASMCoverageView; text: string }) {
  return (
    <div className="space-y-3">
      {view.coverageError ? <p className="text-destructive text-xs">Coverage error: {view.coverageError}.</p> : null}
      {view.available ? (
        <>
          <p className="text-muted-foreground text-xs">
            {view.entriesTotal} checked pairs (check, target); attempts retained {view.attemptsRetained}, beyond the cap{" "}
            {view.attemptsTruncated}.
            {view.truncated
              ? ` The entries list was cut at the file's size cap (${view.entriesOmitted} omitted); the counts are exact.`
              : ""}
          </p>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Check</TableHead>
                <TableHead>Entries by effective outcome</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              <TableRow>
                <TableCell className="font-medium text-xs">All checks</TableCell>
                <TableCell className="font-mono text-xs">{formatOutcomeCounts(view.totals)}</TableCell>
              </TableRow>
              {view.checks.map((c) => (
                <TableRow key={c.check}>
                  <TableCell className="font-mono text-xs">{c.check}</TableCell>
                  <TableCell className="font-mono text-xs">{formatOutcomeCounts(c.counts)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <CoverageEntries view={view} />
        </>
      ) : (
        <p className="text-destructive text-xs">The coverage manifest could not be read, so no counts are reported.</p>
      )}
      <details>
        <summary className="text-muted-foreground cursor-pointer text-xs">Raw file</summary>
        <pre className="bg-muted mt-2 max-h-[60vh] overflow-auto rounded-md p-3 text-xs whitespace-pre-wrap break-all">
          {text}
        </pre>
      </details>
    </div>
  );
}

function RunInner() {
  const raw = useSearchParams().get("id") ?? "";
  const id = /^\d+$/.test(raw) ? Number(raw) : 0;
  const [run, setRun] = React.useState<ASMRun | null>(null);
  const [artifacts, setArtifacts] = React.useState<ASMArtifact[]>([]);
  const [error, setError] = React.useState("");
  const [tz, setTz] = React.useState(""); // the schedule's IANA timezone; until it is known the times show UTC, named
  const [preview, setPreview] = React.useState<Preview | null>(null);
  const [loadingName, setLoadingName] = React.useState("");
  const previewRef = React.useRef<HTMLDivElement>(null);
  const previewSeq = React.useRef(0); // the latest View; an older answer that arrives later is dropped
  const [revealSeq, setRevealSeq] = React.useState(0);

  const load = React.useCallback(() => {
    if (!id) return;
    api
      .asmRun(id)
      .then((r) => {
        setRun(r.run ?? null);
        setArtifacts(r.artifacts ?? []);
        setError("");
      })
      .catch((e) => setError(errMsg(e)));
  }, [id]);

  React.useEffect(load, [load]);

  const scheduleId = run?.schedule_id ?? 0;
  React.useEffect(() => {
    if (!scheduleId) return;
    api
      .asmSchedule(scheduleId)
      .then((s) => setTz(s.timezone ?? ""))
      .catch(() => setTz("")); // a deleted schedule: the times stay in UTC, named
  }, [scheduleId]);

  const active = run ? runIsActive(run.status) : false;
  React.useEffect(() => {
    if (!active) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [active, load]);

  const download = async (name: string) => {
    try {
      const { blob } = await api.asmArtifactBlob(id, name);
      save(blob, name);
    } catch (e) {
      toast.error(`Download failed: ${errMsg(e)}`);
    }
  };

  const downloadAll = async () => {
    try {
      save(await api.asmArtifactsZipBlob(id), `asm-run-${id}.zip`);
    } catch (e) {
      toast.error(`Download failed: ${errMsg(e)}`);
    }
  };

  // Each View brings the pane into sight once, when it is pressed; loading the content does not move the page again.
  React.useEffect(() => {
    if (revealSeq === 0) return;
    const el = previewRef.current;
    el?.scrollIntoView({ block: "start" });
    el?.focus({ preventScroll: true });
  }, [revealSeq]);

  const show = async (name: string) => {
    const seq = ++previewSeq.current;
    setLoadingName(name);
    setPreview({ name, state: "loading" });
    setRevealSeq(seq);
    try {
      const { blob, truncated } = await api.asmArtifactBlob(id, name);
      const full = await blob.text();
      if (seq !== previewSeq.current) return;
      const content = artifactPreviewContent(name, full);
      setPreview({
        name,
        state: "ready",
        content,
        text: content.kind === "empty" ? "" : content.text,
        cut: content.kind !== "empty" && content.cut,
        storedTruncated: truncated,
        changes: name === "changes.json" ? parseChanges(full) : null,
        coverage: name === "coverage.json" ? parseCoverage(full) : null,
      });
    } catch (e) {
      if (seq !== previewSeq.current) return;
      const failure = previewFailure(e);
      setPreview({ name, state: "error", ...failure });
      toast.error(`Preview failed: ${errMsg(e)}`);
    } finally {
      if (seq === previewSeq.current) setLoadingName("");
    }
  };

  // #coverage (the change explorer's coverage link, #513) opens the run's coverage.json once it is listed as stored.
  const coverageStored = artifacts.some((a) => a.name === "coverage.json");
  const openedCoverage = React.useRef(false);
  // biome-ignore lint/correctness/useExhaustiveDependencies: show is recreated each render; the ref runs it once.
  React.useEffect(() => {
    if (openedCoverage.current || !coverageStored || window.location.hash !== "#coverage") return;
    openedCoverage.current = true;
    void show("coverage.json");
  }, [coverageStored]);

  if (!id) return <p className="text-sm">No run selected.</p>;
  const stored = new Map(artifacts.map((a) => [a.name, a]));
  const counters = runCounters(run?.counters);
  const oow = run ? outOfWindowLabel(run) : "";

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <Button asChild variant="ghost" size="icon" aria-label="Back to schedules">
          <Link href="/system/asm">
            <ArrowLeftIcon className="size-4" />
          </Link>
        </Button>
        <div>
          <h1 className="text-xl font-semibold tracking-tight">ASM run #{id}</h1>
          {run ? <p className="text-muted-foreground text-xs">Schedule #{run.schedule_id}</p> : null}
        </div>
      </div>

      {run ? <ASMSections scheduleId={run.schedule_id} current="runs" /> : null}

      {error ? (
        <Alert variant="destructive">
          <AlertTitle>The run cannot be loaded</AlertTitle>
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {run ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <RunStatusBadge status={run.status} />
              {run.complete ? (
                <Badge variant="outline">complete baseline</Badge>
              ) : (
                <Badge variant="outline">not a baseline</Badge>
              )}
              {oow ? <ToneBadge tone="bad">out of window</ToneBadge> : null}
            </CardTitle>
            <CardDescription>
              {run.complete
                ? "The discovery ran and the run finished inside its window; the next run compares against it."
                : "A run is a baseline only if it finished inside its window after the discovery ran. This one is not."}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <dt className="text-muted-foreground text-xs">Started</dt>
                <dd>{when(run.started_at, tz)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground text-xs">Finished</dt>
                <dd>{when(run.finished_at, tz)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground text-xs">Duration</dt>
                <dd>{runDuration(run) || "-"}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground text-xs">Window end (deadline)</dt>
                <dd>{when(run.window_end, tz)}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground text-xs">Task</dt>
                <dd>
                  <TaskLink id={run.task_id} />
                </dd>
              </div>
            </dl>
            {oow ? (
              <Alert variant="destructive">
                <AlertTitle>Run outside the run window</AlertTitle>
                <AlertDescription>{oow}.</AlertDescription>
              </Alert>
            ) : null}
            {run.stop_reason ? (
              <Alert>
                <AlertTitle>Stop reason</AlertTitle>
                <AlertDescription className="whitespace-pre-wrap">{run.stop_reason}</AlertDescription>
              </Alert>
            ) : null}
            {counters.length > 0 ? (
              <div>
                <h3 className="mb-2 text-sm font-semibold">Counters</h3>
                <div className="flex flex-wrap gap-2">
                  {counters.map((c) => (
                    <Badge key={c.label} variant="secondary" className="capitalize">
                      {c.label}: {c.value}
                    </Badge>
                  ))}
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {run ? (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <CardTitle className="text-base">Files</CardTitle>
              <Button size="sm" variant="outline" disabled={artifacts.length === 0} onClick={downloadAll}>
                <DownloadIcon className="size-3.5" />
                Download all (ZIP)
              </Button>
            </div>
            <CardDescription>
              The content comes from the targets and is shown as text only. baseline.json is composed on download from
              the previous complete run; the ZIP holds the stored files only.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>File</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>SHA-256</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {ASM_ARTIFACT_NAMES.map((name) => {
                  const a = stored.get(name);
                  return (
                    <TableRow key={name}>
                      <TableCell className="font-mono text-xs">
                        {name}
                        {a?.truncated ? (
                          <Badge variant="outline" className="ml-2" title="Cut at the size cap of the file">
                            truncated
                          </Badge>
                        ) : null}
                      </TableCell>
                      <TableCell className="text-xs">{a ? formatBytes(a.size) : "not stored"}</TableCell>
                      <TableCell className="max-w-40 truncate font-mono text-[11px]" title={a?.sha256}>
                        {a?.sha256 ?? "-"}
                      </TableCell>
                      <TableCell className="text-right">
                        {a ? (
                          <div className="flex justify-end gap-1">
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={loadingName === name}
                              onClick={() => show(name)}
                            >
                              {loadingName === name ? "Loading..." : "View"}
                            </Button>
                            <Button size="sm" variant="outline" onClick={() => download(name)}>
                              <DownloadIcon className="size-3.5" />
                              Download
                            </Button>
                          </div>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  );
                })}
                <TableRow>
                  <TableCell className="font-mono text-xs">baseline.json</TableCell>
                  <TableCell className="text-xs" colSpan={2}>
                    view: the previous complete run
                  </TableCell>
                  <TableCell className="text-right">
                    <Button size="sm" variant="outline" onClick={() => download("baseline.json")}>
                      <DownloadIcon className="size-3.5" />
                      Download
                    </Button>
                  </TableCell>
                </TableRow>
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : null}

      {preview ? (
        <Card
          ref={previewRef}
          tabIndex={-1}
          role="region"
          aria-label={`Preview of ${preview.name}`}
          aria-busy={preview.state === "loading"}
          className="scroll-mt-4 outline-none focus-visible:ring-2"
        >
          <CardHeader>
            <CardTitle className="font-mono text-base">{preview.name}</CardTitle>
            {preview.state === "ready" && (preview.storedTruncated || preview.cut) ? (
              <CardDescription>
                {preview.storedTruncated ? "The stored file was cut at its size cap. " : ""}
                {preview.cut ? "Only the start is shown here; download the file for the rest." : ""}
              </CardDescription>
            ) : null}
          </CardHeader>
          <CardContent>
            {preview.state === "loading" ? (
              <p role="status" className="text-muted-foreground text-sm">
                Loading {preview.name}...
              </p>
            ) : null}
            {preview.state === "error" ? (
              <Alert variant="destructive">
                <AlertTitle>{FAILURE_TITLE[preview.kind]}</AlertTitle>
                <AlertDescription>{preview.message}</AlertDescription>
              </Alert>
            ) : null}
            {preview.state === "ready" ? <ReadyPreview preview={preview} /> : null}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

// ReadyPreview shows a fetched run file: the change and coverage views of their files, otherwise the text. JSON that
// does not parse is shown raw under a warning; an empty file says so. All of it is React text, never markup.
function ReadyPreview({ preview }: { preview: Extract<Preview, { state: "ready" }> }) {
  const { content } = preview;
  if (content.kind === "empty") return <p className="text-muted-foreground text-sm">The file is empty.</p>;
  return (
    <div className="space-y-3">
      {content.kind === "invalid_json" ? (
        <Alert>
          <AlertTitle>Not valid JSON: shown as raw text</AlertTitle>
          <AlertDescription>
            {preview.storedTruncated ? "The stored file was cut at its size cap, so it is not complete JSON. " : ""}
            Parse error: {content.error}
          </AlertDescription>
        </Alert>
      ) : null}
      {preview.coverage ? <CoverageView view={preview.coverage} text={preview.text} /> : null}
      {!preview.coverage && preview.changes ? (
        <div className="space-y-3">
          {preview.changes.initial ? (
            <p className="text-muted-foreground text-xs">First run: there was no baseline, so everything is new.</p>
          ) : null}
          {!preview.changes.complete ? (
            <p className="text-muted-foreground text-xs">
              The run is partial: removals and resolved findings are not concluded.
            </p>
          ) : null}
          {preview.changes.coverageError ? (
            <p className="text-destructive text-xs">
              Coverage error: {preview.changes.coverageError}. The run had no usable coverage manifest, so nothing was
              removed, closed or resolved.
            </p>
          ) : null}
          {preview.changes.rows.map((row) => (
            <details
              key={row.key}
              open={
                row.items.length > 0 &&
                ["new_assets", "removed_assets", "new_findings", "resolved_findings"].includes(row.key)
              }
            >
              <summary className="cursor-pointer text-sm font-medium">
                {row.label} <span className="text-muted-foreground">({row.items.length})</span>
              </summary>
              <ul className="mt-1 list-disc pl-5 font-mono text-xs break-all">
                {row.items.map((it, i) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: a static list, rendered once.
                  <li key={i}>{it}</li>
                ))}
              </ul>
            </details>
          ))}
          <details>
            <summary className="text-muted-foreground cursor-pointer text-xs">Raw file</summary>
            <pre className="bg-muted mt-2 max-h-[60vh] overflow-auto rounded-md p-3 text-xs whitespace-pre-wrap break-all">
              {preview.text}
            </pre>
          </details>
        </div>
      ) : null}
      {preview.coverage || preview.changes ? null : (
        <pre className="bg-muted max-h-[70vh] overflow-auto rounded-md p-3 text-xs whitespace-pre-wrap break-all">
          {preview.text}
        </pre>
      )}
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
// TaskLink links the run's task only by a validated id (idHref); any other id is shown as text.
function TaskLink({ id }: { id: number | null }) {
  if (!id) return <>-</>;
  const href = idHref("/function/tasks/detail", "id", id);
  if (!href) return <>#{id}</>;
  return (
    <Link className="text-primary underline-offset-4 hover:underline" href={href}>
      #{id}
    </Link>
  );
}

export default function ASMRunPage() {
  return (
    <React.Suspense fallback={null}>
      <RunInner />
    </React.Suspense>
  );
}
