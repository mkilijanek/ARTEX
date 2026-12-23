"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ChevronDownIcon, ChevronRightIcon, DownloadIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, http } from "@/lib/api";
import type { ASMSchedule } from "@/lib/asm";
import {
  API_INV_EXPORT_FORMATS,
  API_INV_EXPORT_LABEL,
  type APIClaimChangeEntry,
  type APIInvExportFormat,
  type APIInvExportSelection,
  type APIInvPage,
  type APIObservationRow,
  type APIOperationCorrelation,
  type APIOperationRow,
  type APIOriginRow,
  type APIParameterRow,
  type APIRelationship,
  type APIRevisionChange,
  type APISchemaParameter,
  type APIServiceRow,
  type APISourceRevisionRow,
  type APISourceRow,
  appendList,
  authenticationLabel,
  branchOpenAPIOrigin,
  buildServiceTree,
  type CorrelationRef,
  changeKindLabel,
  changesView,
  claimChangeKey,
  claimChangeKindLabel,
  claimChangesView,
  claimSetView,
  correlationBasisLabel,
  correlationReasonLabel,
  coverageView,
  type DeclaredResponsesView,
  declaredContentLabel,
  downloadBlob,
  type ExportError,
  evidenceKey,
  exportError,
  fetchOpenAPIOmissions,
  firstList,
  graphJSONTruncated,
  groupParameters,
  type InventoryError,
  inventoryError,
  isAbortError,
  isDigestId,
  isServiceId,
  type LoadedList,
  latestRead,
  loadedOf,
  mergeRelationships,
  nestFields,
  OPENAPI_OMISSIONS_SHOWN,
  OPENAPI_PICK_ORIGIN,
  type OpenAPIOmissionList,
  type OpenAPIOmissionResult,
  type OriginBranch,
  type OriginChoice,
  openAPIOmissionScope,
  openAPIOmissionScopeLabel,
  operationHref,
  operationKey,
  operationKindLabel,
  operationOpenAPIOrigin,
  originKey,
  originLabel,
  PROVENANCE_LABEL,
  parameterLabel,
  parseChange,
  parseClaimChange,
  parseObservation,
  parseOperation,
  parseOrigin,
  parsePage,
  parseParameterEvidence,
  parseRevision,
  parseSchemaParameter,
  parseService,
  parseSource,
  provenance,
  requirednessLabel,
  revisionCoverage,
  SCHEMA_NEST_MAX_CHILDREN,
  SCHEMA_NEST_MAX_DEPTH,
  type ServiceBranch,
  scheduleIdParam,
  schemaRows,
  serviceKey,
  sourceKindLabel,
  type TreeAction,
  type TreeRow,
  treeFocusKey,
  treeKeyAction,
  treeParents,
  truncationNotice,
  UNAVAILABLE_PAGE,
  visibleTreeRows,
} from "@/lib/asm-api-inventory";
import type { staleness } from "@/lib/asm-cadence";

import { ToneBadge, when } from "../_components/asm-bits";
import { ASMSections } from "../_components/asm-sections";

// ---- one paginated list (cursor kept per list and parent; "Load more" is explicit, never a loop) ----

interface ListState<T> {
  list: LoadedList<T> | null;
  page: APIInvPage<T> | null; // the last page, for its envelope (coverage, operation, revision, changes_status)
  relationships: APIRelationship[]; // the contains edges of every loaded page (a schema page carries its own only)
  error: InventoryError | null;
  loading: boolean;
}

function useInvList<T>(
  fetchPage: ((cursor?: string) => Promise<unknown>) | null,
  parseItem: (v: Record<string, unknown>) => T | null,
  key?: (t: T) => string,
) {
  const [state, setState] = React.useState<ListState<T>>({
    list: null,
    page: null,
    relationships: [],
    error: null,
    loading: false,
  });
  const gen = React.useRef(0);

  const load = React.useCallback(
    async (cursor?: string) => {
      if (!fetchPage) return;
      const mine = ++gen.current;
      setState((s) => ({ ...s, loading: true, error: null }));
      try {
        const page = parsePage(await fetchPage(cursor), parseItem);
        if (mine !== gen.current) return;
        if (!page) {
          setState({ list: null, page: null, relationships: [], error: UNAVAILABLE_PAGE, loading: false });
          return;
        }
        setState((s) => ({
          list: cursor && s.list ? appendList(s.list, page, key) : firstList(page),
          page,
          relationships: mergeRelationships(cursor && s.list ? s.relationships : [], page.relationships),
          error: null,
          loading: false,
        }));
      } catch (e) {
        if (mine !== gen.current) return;
        setState((s) => ({ ...s, error: inventoryError(e), loading: false }));
      }
    },
    [fetchPage, parseItem, key],
  );

  React.useEffect(() => {
    gen.current++;
    setState({ list: null, page: null, relationships: [], error: null, loading: false });
    if (fetchPage) void load();
  }, [fetchPage, load]);

  return {
    ...state,
    reload: () => void load(),
    more: () => {
      if (state.list?.cursor) void load(state.list.cursor);
    },
  };
}

function ListFooter<T>({ s, noun }: { s: ReturnType<typeof useInvList<T>>; noun: string }) {
  return (
    <div className="mt-2 space-y-2">
      {s.error ? <ErrorBox error={s.error} onRetry={s.reload} /> : null}
      {s.loading ? <p className="text-muted-foreground text-xs">Loading...</p> : null}
      {s.list?.capped ? (
        <p className="text-amber-700 text-xs dark:text-amber-300">
          More {noun} exist; the view stops at {s.list.items.length} to stay bounded. Use a narrower view.
        </p>
      ) : null}
      {s.list?.cursor && !s.loading ? (
        <Button size="sm" variant="outline" onClick={s.more}>
          Load more {noun}
        </Button>
      ) : null}
    </div>
  );
}

function ErrorBox({ error, onRetry }: { error: InventoryError; onRetry?: () => void }) {
  return (
    <Alert variant={error.kind === "unavailable" ? "default" : "destructive"}>
      <AlertTitle>{error.title}</AlertTitle>
      <AlertDescription>
        <span>{error.message}</span>
        {onRetry && (error.kind === "invalid_cursor" || error.kind === "other") ? (
          <Button size="sm" variant="outline" className="mt-2" onClick={onRetry}>
            Reload from the start
          </Button>
        ) : null}
      </AlertDescription>
    </Alert>
  );
}

function Unavailable({ what }: { what: string }) {
  return <span className="text-muted-foreground italic">{what} unavailable</span>;
}

function Seen({ first, last, tz }: { first?: string; last?: string; tz: string }) {
  if (!first && !last) return <Unavailable what="first/last seen" />;
  return (
    <span className="whitespace-nowrap">
      {when(first, tz)} to {when(last, tz)}
    </span>
  );
}

// The schedule whose cadence decides staleness (#514); null until it is loaded, so nothing is labelled stale before.
// The cron evaluator is loaded on demand (code splitting): the page's first load does not carry it.
const CadenceContext = React.createContext<{
  schedule: Pick<ASMSchedule, "cron" | "timezone">;
  staleness: typeof staleness;
} | null>(null);

// StaleNote labels an observation older than the schedule's cadence "stale since <date>"; a fresh one gets no label and
// one that cannot be judged says so. It never says removed: only a run's diff records a removal.
function StaleNote({ last, tz }: { last?: string; tz: string }) {
  const ctx = React.useContext(CadenceContext);
  if (!ctx) return null;
  const cadence = ctx.schedule;
  const s = ctx.staleness(last, cadence, Date.now());
  if (s.state === "fresh") return null;
  if (s.state === "unknown") return <div className="text-muted-foreground">staleness unknown: {s.reason}</div>;
  const hours = Math.round(s.periodMs / 3_600_000);
  return (
    <div>
      <ToneBadge
        tone="warn"
        title={`Last observed more than one schedule cadence (${hours} h, from cron ${cadence.cron}) ago`}
      >
        stale since {when(s.since, tz)}
      </ToneBadge>
    </div>
  );
}

function ProvenanceCell({ row, tz }: { row: APIOperationRow | APIParameterRow; tz: string }) {
  const p = provenance(row);
  return (
    <div className="space-y-1 text-xs">
      <ToneBadge tone={p === "unknown" ? "muted" : "info"}>{PROVENANCE_LABEL[p]}</ToneBadge>
      {row.documented_first_at || row.documented_last_at ? (
        <div>
          declared: <Seen first={row.documented_first_at} last={row.documented_last_at} tz={tz} />
        </div>
      ) : null}
      {row.observed_first_at || row.observed_last_at ? (
        <div>
          observed: <Seen first={row.observed_first_at} last={row.observed_last_at} tz={tz} />
          <StaleNote last={row.observed_last_at} tz={tz} />
        </div>
      ) : null}
    </div>
  );
}

function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

// ---- exports: saved as files (opaque bytes), never rendered; nothing is saved on a failure ----

function useExport(scheduleId: number) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<ExportError | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const run = async (format: APIInvExportFormat, sel: APIInvExportSelection, origin?: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const { blob, filename } = await api.asmApiInvExportBlob(scheduleId, format, sel, origin);
      if (format === "graph.json") {
        const cut = graphJSONTruncated(await blob.text());
        if (cut === true)
          setNotice(
            "This graph JSON was cut at the server bounds (truncated: true; the file names the bounds hit). Canonical JSON is never cut: use it, or select a service or an operation.",
          );
        else if (cut === null)
          setNotice("The graph JSON does not say whether it was cut; treat it as possibly partial.");
      }
      save(downloadBlob(blob), filename);
    } catch (e) {
      setError(exportError(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, notice, run };
}

function ExportStatus({ x }: { x: ReturnType<typeof useExport> }) {
  return (
    <div aria-live="polite" className="space-y-1">
      {x.error ? (
        <Alert variant="destructive">
          <AlertTitle>{x.error.title}</AlertTitle>
          <AlertDescription>{x.error.message}</AlertDescription>
        </Alert>
      ) : null}
      {x.notice ? <p className="text-amber-700 text-xs dark:text-amber-300">{x.notice}</p> : null}
    </div>
  );
}

// ExportActions offers the four exports of one selection. OpenAPI is per origin: without a single known origin it is
// disabled and says why, never guessed.
function ExportActions({
  scheduleId,
  sel,
  what,
  openapi,
}: {
  scheduleId: number;
  sel: APIInvExportSelection;
  what: string;
  openapi: OriginChoice;
}) {
  const x = useExport(scheduleId);
  const reasonId = React.useId();
  return (
    <div className="space-y-1">
      <fieldset className="flex flex-wrap items-center gap-2">
        <legend className="sr-only">Exports of {what}</legend>
        {API_INV_EXPORT_FORMATS.map((f) => {
          const isOpenAPI = f === "openapi.json";
          const disabled = x.busy || (isOpenAPI && openapi.origin === null);
          return (
            <Button
              key={f}
              size="sm"
              variant="outline"
              disabled={disabled}
              aria-label={`${API_INV_EXPORT_LABEL[f]} of ${what}`}
              aria-describedby={isOpenAPI && openapi.origin === null ? reasonId : undefined}
              onClick={() => void x.run(f, sel, isOpenAPI ? (openapi.origin ?? undefined) : undefined)}
            >
              <DownloadIcon className="size-3.5" />
              {API_INV_EXPORT_LABEL[f]}
            </Button>
          );
        })}
      </fieldset>
      {openapi.origin === null ? (
        <p id={reasonId} className="text-muted-foreground text-xs">
          OpenAPI 3.1 unavailable here: {openapi.reason}
        </p>
      ) : (
        <OpenAPIOmissions scheduleId={scheduleId} sel={sel} originId={openapi.origin} what={what} />
      )}
      <ExportStatus x={x} />
    </div>
  );
}

// OpenAPIOriginExport offers the OpenAPI 3.1 export of one origin of a selection (the whole schedule or a service).
function OpenAPIOriginExport({
  scheduleId,
  sel,
  originId,
  what,
}: {
  scheduleId: number;
  sel: APIInvExportSelection;
  originId: string;
  what: string;
}) {
  const x = useExport(scheduleId);
  return (
    <div className="space-y-1">
      <Button
        size="sm"
        variant="outline"
        disabled={x.busy}
        aria-label={`OpenAPI 3.1 of ${what}`}
        onClick={() => void x.run("openapi.json", sel, originId)}
      >
        <DownloadIcon className="size-3.5" />
        OpenAPI 3.1
      </Button>
      <OpenAPIOmissions scheduleId={scheduleId} sel={sel} originId={originId} what={what} />
      <ExportStatus x={x} />
    </div>
  );
}

type OmissionView =
  | { kind: "idle" | "busy" | "cancelled" }
  | OpenAPIOmissionResult
  | { kind: "error"; error: ExportError };

// OpenAPIOmissions shows, on request, the omission manifest of the OpenAPI 3.1 document of one origin of a selection: the
// projection's own omissions and the records left out before it (export_omissions), at most OPENAPI_OMISSIONS_SHOWN of
// each, as text. It reads the document again (the download is saved as opaque bytes and never parsed for display).
//
// What it shows belongs to one exact scope (openAPIOmissionScope: schedule, selection, origin): the same component stays
// mounted while the tree focus moves, so a change of scope cancels the read in flight and drops what was shown, and a
// response that arrives for an earlier scope or an earlier request is ignored. A document that states another scope is not
// shown; one without a readable manifest says so, never "no omissions"; a cancelled read is no failure.
function OpenAPIOmissions({
  scheduleId,
  sel,
  originId,
  what,
}: {
  scheduleId: number;
  sel: APIInvExportSelection;
  originId: string;
  what: string;
}) {
  const scope = openAPIOmissionScope(scheduleId, sel, originId);
  const key = scope ? scope.key : null;
  const [state, setState] = React.useState<{ key: string | null; view: OmissionView }>({
    key,
    view: { kind: "idle" },
  });
  const [reads] = React.useState(latestRead);
  // A new scope, or leaving the page, cancels the read in flight: its answer is never shown.
  // biome-ignore lint/correctness/useExhaustiveDependencies: key is the scope; its change must run the cleanup.
  React.useEffect(() => () => reads.cancel(), [key, reads]);
  const view: OmissionView = state.key === key ? state.view : { kind: "idle" };
  const cancel = () => {
    reads.cancel();
    setState({ key, view: { kind: "cancelled" } });
  };
  const load = async () => {
    const read = reads.begin();
    setState({ key, view: { kind: "busy" } });
    let next: OmissionView;
    try {
      next = await fetchOpenAPIOmissions((p) => http<unknown>(p, { signal: read.signal }), scope);
    } catch (e) {
      next = isAbortError(e) ? { kind: "cancelled" } : { kind: "error", error: exportError(e) };
    }
    read.done();
    // An answer for an earlier request or another scope, or one cancelled meanwhile, is dropped.
    if (read.current()) setState({ key, view: next });
  };
  return (
    <div className="space-y-1" data-testid="openapi-omissions">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="ghost"
          disabled={view.kind === "busy"}
          aria-label={`Omission manifest of the OpenAPI 3.1 of ${what}`}
          onClick={() => void load()}
        >
          Omission manifest
        </Button>
        {view.kind === "busy" ? (
          <Button size="sm" variant="ghost" onClick={cancel}>
            Cancel
          </Button>
        ) : null}
      </div>
      <div aria-live="polite" className="space-y-1 text-xs">
        {view.kind === "busy" ? <p className="text-muted-foreground">Reading the omission manifest…</p> : null}
        {view.kind === "cancelled" ? (
          <p className="text-muted-foreground">Omission manifest not read: the request was cancelled.</p>
        ) : null}
        {view.kind === "error" ? (
          // The default variant: the destructive one's description is 4.49:1 on a card, under WCAG AA.
          <Alert>
            <AlertTitle>{view.error.title}</AlertTitle>
            <AlertDescription>{view.error.message}</AlertDescription>
          </Alert>
        ) : null}
        {view.kind === "invalid_selection" ? (
          <p className="text-amber-700 dark:text-amber-300">
            Omission manifest unavailable: the selection or the origin is not a valid export scope, so nothing was read.
          </p>
        ) : null}
        {view.kind === "missing" ? (
          <p className="text-amber-700 dark:text-amber-300">
            Omission manifest unavailable: the document of {openAPIOmissionScopeLabel(view.scope)} carries no readable
            x-artex-inventory omission lists. That is not &quot;no omissions&quot;.
          </p>
        ) : null}
        {view.kind === "scope_mismatch" ? (
          <p className="text-amber-700 dark:text-amber-300">
            Omission manifest not shown: the document does not state the scope it was requested for (
            {openAPIOmissionScopeLabel(view.scope)}).
          </p>
        ) : null}
        {view.kind === "manifest" ? (
          <>
            <p className="text-muted-foreground">
              Read for {openAPIOmissionScopeLabel(view.scope)}: the latest stored revision of each source when it was
              read.
            </p>
            <OmissionList
              title="Not representable in OpenAPI (x-artex-inventory.omissions)"
              list={view.manifest.projection}
            />
            <OmissionList
              title="Left out before the projection (x-artex-inventory.export_omissions)"
              list={view.manifest.exported}
            />
            <p className="text-muted-foreground">
              Every record stays in the canonical JSON export. These are records this export left out or whose stored
              claims it withheld, not gaps in scan coverage (coverage is reported on its own).
            </p>
          </>
        ) : null}
      </div>
    </div>
  );
}

function OmissionList({ title, list }: { title: string; list: OpenAPIOmissionList }) {
  return (
    <section aria-label={title} className="space-y-0.5">
      <p className="font-medium">
        {title}: {list.total}
      </p>
      {list.total === 0 ? <p className="text-muted-foreground">None listed.</p> : null}
      {list.entries.length > 0 ? (
        <ul className="space-y-0.5">
          {list.entries.map((e, i) => (
            // The list has no key of its own: an id may repeat with another reason, and unreadable values are alike.
            // biome-ignore lint/suspicious/noArrayIndexKey: the entries are a fixed, ordered read of one document.
            <li key={i} className="break-all font-mono">
              {e.reason}
              {e.entity !== null ? ` (${e.entity})` : ""} {e.id}
              {/* #324: the declared response status selector (404, 5XX, default), as text. */}
              {e.status !== undefined ? ` response ${e.status}` : ""}
              {e.selection ? (
                <span className="font-sans text-muted-foreground">
                  {" "}
                  applies to the whole selection, not only this origin
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {list.total > list.entries.length ? (
        <p className="text-muted-foreground">
          {list.total - list.entries.length} more in the file (the first {OPENAPI_OMISSIONS_SHOWN} are shown).
        </p>
      ) : null}
    </section>
  );
}

const opKey = (o: APIObservationRow) => `${o.source_id}\u001e${o.revision_id}`;
const changeKey = (c: APIRevisionChange) => `${c.kind}\u001e${c.entity}\u001e${c.id}`;
const revKey = (r: APISourceRevisionRow) => r.revision_id;

// ---- operation detail (#282 on the #486 read routes): schema, per-parameter evidence, claim changes ----

// Facts: one record as a label/value list. The detail panel is narrow, so records are stacked rather than put in wide
// tables that would scroll sideways.
function Facts({ children }: { children: React.ReactNode }) {
  return <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs">{children}</dl>;
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-all">{children}</dd>
    </>
  );
}

// TruncationNote shows truncated_by of a page whenever the server set it: a bound ended the page, never hidden.
function TruncationNote({ by, maxBytes, maxClaims }: { by?: string; maxBytes?: number; maxClaims?: number }) {
  const text = truncationNotice(by, { maxBytes, maxClaims });
  if (!text) return null;
  return <p className="text-amber-700 text-xs dark:text-amber-300">{text}</p>;
}

function ClaimText({ set }: { set: APISchemaParameter["schema"]["type"] }) {
  const v = claimSetView(set);
  return (
    <span className="space-x-1">
      <span className={v.known ? "break-all font-mono" : "text-muted-foreground italic"}>{v.text}</span>
      {v.conflict ? <ToneBadge tone="warn">conflict</ToneBadge> : null}
    </span>
  );
}

function ParameterEvidence({
  scheduleId,
  opId,
  param,
  label,
  tz,
}: {
  scheduleId: number;
  opId: string;
  param: string;
  label: string;
  tz: string;
}) {
  const fetchPage = React.useCallback(
    (c?: string) => api.asmApiInvParameterEvidence(scheduleId, opId, param, c),
    [scheduleId, opId, param],
  );
  const s = useInvList(fetchPage, parseParameterEvidence, evidenceKey);
  const items = s.list?.items ?? [];
  return (
    <section aria-label={`Evidence of ${label}`} className="space-y-1 py-1">
      <p className="text-muted-foreground text-xs">
        Retained observations of <span className="font-mono">{label}</span>: source, revision, run and first/last seen
        per source. The evidence reference is opaque; its content is not served here.
      </p>
      {s.list && items.length === 0 ? (
        <p className="text-muted-foreground text-xs">No retained observation (the retention may have removed them).</p>
      ) : null}
      {items.length > 0 ? (
        <ul className="space-y-2">
          {items.map((e) => (
            <li key={evidenceKey(e)} className="border-l-2 pl-2">
              <Facts>
                <Fact label="Source">
                  <span className="font-mono">{e.source_id}</span>
                </Fact>
                <Fact label="Source kind">
                  {sourceKindLabel(e.provenance_kind)}
                  {e.source_kind ? <span className="text-muted-foreground"> ({e.source_kind})</span> : null}
                </Fact>
                <Fact label="Revision">
                  <span className="font-mono">
                    #{e.revision_seq} {e.revision_id}
                  </span>
                </Fact>
                <Fact label="Run">{e.run_id ? `#${e.run_id}` : <Unavailable what="run" />}</Fact>
                <Fact label="Observed">{when(e.observed_at, tz)}</Fact>
                <Fact label="Source first / last seen">
                  <Seen first={e.source_first_seen_at} last={e.source_last_seen_at} tz={tz} />
                </Fact>
                <Fact label="Evidence">
                  {e.evidence_ref ? (
                    <span className="font-mono">{e.evidence_ref}</span>
                  ) : (
                    <Unavailable what="reference" />
                  )}
                </Fact>
              </Facts>
            </li>
          ))}
        </ul>
      ) : null}
      <TruncationNote by={s.page?.truncated_by} maxBytes={s.page?.max_bytes} />
      <ListFooter s={s} noun="evidence" />
    </section>
  );
}

// SchemaGroupTable: the fields of one group, nested by the contains edges with bounded, keyboard-operable disclosure
// buttons, each with its documented and observed claims and its evidence on demand.
function SchemaGroupTable({
  scheduleId,
  opId,
  title,
  params,
  edges,
  tz,
}: {
  scheduleId: number;
  opId: string;
  title: string;
  params: APISchemaParameter[];
  edges: APIRelationship[];
  tz: string;
}) {
  const byId = React.useMemo(() => new Map(params.map((p) => [p.id, p])), [params]);
  const nest = React.useMemo(
    () =>
      nestFields(
        params.map((p) => p.id),
        edges,
      ),
    [params, edges],
  );
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  const [evidence, setEvidence] = React.useState<Set<string>>(new Set());
  const rows = React.useMemo(() => schemaRows(nest, expanded), [nest, expanded]);
  const toggle = (set: React.Dispatch<React.SetStateAction<Set<string>>>, id: string) =>
    set((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  return (
    <div className="space-y-1">
      <h4 className="break-all font-mono font-semibold text-xs">{title}</h4>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name / body path</TableHead>
            <TableHead>Declared / observed</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>Required</TableHead>
            <TableHead>Evidence</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((r) => {
            const p = byId.get(r.id);
            if (!p) return null;
            const label = parameterLabel(p);
            const showEv = evidence.has(p.id);
            return (
              <React.Fragment key={p.id}>
                <TableRow>
                  <TableCell className="break-all font-mono text-xs">
                    <div style={{ paddingLeft: `${(r.level - 1) * 1}rem` }} className="space-y-0.5">
                      {r.childCount > 0 && !r.depthCapped ? (
                        <button
                          type="button"
                          aria-expanded={r.expanded}
                          aria-label={`${label}, ${r.childCount} nested field${r.childCount === 1 ? "" : "s"}`}
                          className="inline-flex items-center gap-1 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          onClick={() => toggle(setExpanded, p.id)}
                        >
                          {r.expanded ? (
                            <ChevronDownIcon aria-hidden className="size-3 shrink-0" />
                          ) : (
                            <ChevronRightIcon aria-hidden className="size-3 shrink-0" />
                          )}
                          <span>{label}</span>
                        </button>
                      ) : (
                        <span>{label}</span>
                      )}
                      {r.depthCapped ? (
                        <p className="text-muted-foreground">
                          {r.childCount} nested fields not shown: the view stops at depth {SCHEMA_NEST_MAX_DEPTH}.
                        </p>
                      ) : null}
                      {r.hiddenChildren > 0 ? (
                        <p className="text-muted-foreground">
                          {r.hiddenChildren} more nested fields not shown: the view shows {SCHEMA_NEST_MAX_CHILDREN} per
                          field.
                        </p>
                      ) : null}
                      {r.orphan ? (
                        <p className="text-muted-foreground">Enclosing field not loaded (load more to place it).</p>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell>
                    <ProvenanceCell row={p} tz={tz} />
                  </TableCell>
                  <TableCell className="text-xs">
                    <ClaimText set={p.schema.type} />
                  </TableCell>
                  <TableCell className="text-xs">
                    <span
                      className={
                        p.schema.requiredness === "required" || p.schema.requiredness === "optional"
                          ? ""
                          : "text-muted-foreground italic"
                      }
                    >
                      {requirednessLabel(p.schema.requiredness)}
                    </span>
                  </TableCell>
                  <TableCell className="text-xs">
                    <Button
                      size="sm"
                      variant="outline"
                      aria-expanded={showEv}
                      aria-label={`${showEv ? "Hide" : "Load"} evidence of ${label}`}
                      onClick={() => toggle(setEvidence, p.id)}
                    >
                      {showEv ? "Hide evidence" : "Load evidence"}
                    </Button>
                  </TableCell>
                </TableRow>
                {showEv ? (
                  <TableRow>
                    <TableCell colSpan={5}>
                      <ParameterEvidence scheduleId={scheduleId} opId={opId} param={p.id} label={label} tz={tz} />
                    </TableCell>
                  </TableRow>
                ) : null}
              </React.Fragment>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

function OperationClaimChanges({
  scheduleId,
  opId,
  paramNames,
}: {
  scheduleId: number;
  opId: string;
  paramNames: Map<string, string>;
}) {
  const fetchPage = React.useCallback(
    (c?: string) => api.asmApiInvOperationClaimChanges(scheduleId, opId, c),
    [scheduleId, opId],
  );
  const s = useInvList<APIClaimChangeEntry>(fetchPage, parseClaimChange, claimChangeKey);
  const items = s.list?.items ?? [];
  const view = s.page
    ? claimChangesView(s.page.claim_changes_status, items.length, Boolean(s.list?.cursor || s.list?.capped))
    : null;
  return (
    <section aria-label="Claim changes" className="space-y-1">
      <h3 className="font-medium">Claim changes</h3>
      <p className="text-muted-foreground text-xs">
        Recorded schema claim changes of the parameters and documented authentication changes of the operation, each
        relative to the anchor its own revision was compared with. Nothing is diffed here.
      </p>
      {view ? <ToneBadge tone={view.tone}>{view.label}</ToneBadge> : null}
      {items.length > 0 ? (
        <ul className="space-y-2">
          {items.map((c) => (
            <li key={claimChangeKey(c)} className="border-l-2 pl-2">
              <Facts>
                <Fact label="Change">{claimChangeKindLabel(c.kind)}</Fact>
                <Fact label="Of">
                  {c.entity === "parameter"
                    ? `parameter ${(c.parameter_id && paramNames.get(c.parameter_id)) ?? c.parameter_id ?? "unknown"}`
                    : "operation"}
                </Fact>
                <Fact label="Claim">
                  <span className="font-mono">{`${c.claim_kind || "unknown"}${c.slot ? ` (${c.slot})` : ""}`}</span>
                </Fact>
                <Fact label="Added">
                  <span className="font-mono">{c.added.join(", ") || "-"}</span>
                </Fact>
                <Fact label="Removed">
                  <span className="font-mono">{c.removed.join(", ") || "-"}</span>
                </Fact>
                <Fact label="Revision">
                  <span className="font-mono">
                    #{c.revision_seq} {c.revision_id}
                  </span>
                </Fact>
                <Fact label="Source">
                  <span className="font-mono">{c.source_id}</span>{" "}
                  <span className="text-muted-foreground">({sourceKindLabel(c.provenance_kind)})</span>
                </Fact>
              </Facts>
            </li>
          ))}
        </ul>
      ) : null}
      <TruncationNote by={s.page?.truncated_by} maxBytes={s.page?.max_bytes} />
      <ListFooter s={s} noun="claim changes" />
    </section>
  );
}

// CorrelationLink names a counterpart operation. Only a 64 hex id gets a link (operationHref), and following it selects
// the counterpart in the tree in place; any other id is shown as text. The id itself is always text.
function CorrelationLink({
  scheduleId,
  r,
  opNames,
  onFollow,
}: {
  scheduleId: number;
  r: CorrelationRef;
  opNames: Map<string, string>;
  onFollow: (op: string) => void;
}) {
  const href = r.linkable ? operationHref(scheduleId, r.text) : null;
  if (!href)
    return (
      <span>
        <span className="break-all font-mono">{r.text}</span>{" "}
        <span className="text-muted-foreground">(not a valid operation id, not linked)</span>
      </span>
    );
  const name = opNames.get(r.text);
  return (
    <span>
      <Link
        href={href}
        prefetch={false}
        scroll={false}
        className="break-all font-mono text-primary underline underline-offset-4"
        onClick={(e) => {
          // A plain click or Enter selects in place; a modified click (new tab or window) follows the href.
          if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          onFollow(r.text);
        }}
      >
        {name ?? `operation ${r.text.slice(0, 12)}`}
      </Link>{" "}
      <span className="break-all font-mono text-muted-foreground">{r.text}</span>
      {name ? null : <span className="text-muted-foreground"> (not loaded in the tree)</span>}
    </span>
  );
}

// OperationCorrelation shows the derived observed/declared correlation of the operation (#431): the declared operation
// an observed one is an instance of, the observed operations of a declared one, or why an observed one is not linked.
function OperationCorrelation({
  scheduleId,
  c,
  opNames,
  onFollow,
}: {
  scheduleId: number;
  c: APIOperationCorrelation;
  opNames: Map<string, string>;
  onFollow: (op: string) => void;
}) {
  const link = (r: CorrelationRef, i: number) => (
    <li key={`${i}:${r.text}`}>
      <CorrelationLink scheduleId={scheduleId} r={r} opNames={opNames} onFollow={onFollow} />
    </li>
  );
  return (
    <section aria-label="Observed and declared correlation" className="space-y-1">
      <h3 className="font-medium">Correlation</h3>
      <p className="text-muted-foreground text-xs">
        Derived when read: a scanned operation and the imported operation it is an instance of keep their own records. A
        link selects the other operation here; nothing is sent to the target.
      </p>
      <div className="space-y-1 text-xs">
        {c.declaredBy ? (
          <p>
            Instance of declared{" "}
            <CorrelationLink scheduleId={scheduleId} r={c.declaredBy} opNames={opNames} onFollow={onFollow} /> (
            {correlationBasisLabel(c.basis)})
          </p>
        ) : null}
        {c.observedAs.length > 0 ? (
          <div>
            <p>Observed as:</p>
            <ul className="list-disc pl-5">{c.observedAs.map(link)}</ul>
          </div>
        ) : null}
        {c.reason ? (
          <div>
            <p>
              Not linked: {correlationReasonLabel(c.reason)}
              {c.candidates.length > 0
                ? `, ${c.candidates.length} candidate${c.candidates.length === 1 ? "" : "s"}:`
                : null}
            </p>
            {c.candidates.length > 0 ? <ul className="list-disc pl-5">{c.candidates.map(link)}</ul> : null}
          </div>
        ) : null}
        {c.unreadable ? <p>Correlation unknown: the answer carries a correlation this view cannot read.</p> : null}
      </div>
    </section>
  );
}

// DeclaredResponses lists what the documenting sources declare about the responses of the operation (#324, #282): the
// status selector and the description the importer retained, or why it was withheld, as plain text. Nothing here sends a
// request, and nothing is made up: whether a response declares content is all that is said of its body (media types and
// schemas are the stored parameters below), and a withheld, unknown or unreadable value is named, never left out.
function DeclaredResponses({ view }: { view: DeclaredResponsesView | null }) {
  return (
    <section aria-label="Declared responses" className="space-y-1">
      <h3 className="font-medium">Declared responses</h3>
      <p className="text-muted-foreground text-xs">
        Declared by the documentation, as plain text. Not observed; no body.
      </p>
      {view === null ? (
        <Unavailable what="Declared responses" />
      ) : (
        <>
          <p className="flex flex-wrap items-center gap-2 text-xs">
            <ToneBadge tone={view.tone}>{view.label}</ToneBadge>
            {view.detail}
          </p>
          {view.rows.length > 0 ? (
            <ul aria-label="Declared responses by status" className="space-y-1.5 text-xs">
              {view.rows.map((r, i) => (
                // Selectors are unique per answer; the position keeps an unreadable one from colliding.
                // biome-ignore lint/suspicious/noArrayIndexKey: the list is fixed for one answer and never reordered.
                <li key={`${r.selector}-${i}`} className="break-words border-l-2 pl-2">
                  <p>
                    <span className="font-mono font-semibold">Status {r.selector}</span>{" "}
                    <span className="text-muted-foreground">{declaredContentLabel(r.content)}</span>
                  </p>
                  {r.description.kind === "text" ? (
                    <p>
                      Description: <bdi>{r.description.text}</bdi>
                    </p>
                  ) : (
                    <p className="text-muted-foreground">{r.description.label}</p>
                  )}
                </li>
              ))}
            </ul>
          ) : null}
          {view.total > view.rows.length ? (
            <p className="text-amber-700 text-xs dark:text-amber-300">
              {view.rows.length} of {view.total} shown.
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}

function OperationDetail({
  scheduleId,
  opId,
  tz,
  opNames,
  onFollow,
  focusOnMount,
}: {
  scheduleId: number;
  opId: string;
  tz: string;
  opNames: Map<string, string>;
  onFollow: (op: string) => void;
  focusOnMount: boolean;
}) {
  const fetchOp = React.useCallback((c?: string) => api.asmApiInvOperation(scheduleId, opId, c), [scheduleId, opId]);
  const fetchSchema = React.useCallback((c?: string) => api.asmApiInvSchema(scheduleId, opId, c), [scheduleId, opId]);
  const obs = useInvList(fetchOp, parseObservation, opKey);
  const schema = useInvList(fetchSchema, parseSchemaParameter);
  const op = obs.page?.operation ?? null;
  const header = schema.page?.schema ?? null;
  const params = schema.list?.items ?? [];
  const groups = React.useMemo(() => groupParameters(schema.list?.items ?? []), [schema.list]);
  const paramNames = React.useMemo(
    () => new Map((schema.list?.items ?? []).map((p) => [p.id, parameterLabel(p)])),
    [schema.list],
  );
  const correlation = obs.page?.correlation;
  // Followed from a correlation link to an operation the tree has not loaded: focus moves here, not to <body>.
  const card = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (focusOnMount) card.current?.focus();
  }, [focusOnMount]);

  return (
    <Card
      ref={card}
      tabIndex={-1}
      role="region"
      aria-label="Operation detail"
      className="outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <CardHeader>
        <CardTitle className="text-base">Operation</CardTitle>
        <CardDescription>
          Stored records only. Nothing here sends a request to the target; there is no "try it out".
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {obs.error && !op ? <ErrorBox error={obs.error} onRetry={obs.reload} /> : null}
        {op ? (
          <div className="space-y-2">
            <p className="break-all font-mono">
              <span className="font-semibold">{op.method || "?"}</span> {op.safe_path}
            </p>
            <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 text-xs">
              <dt className="text-muted-foreground">Kind</dt>
              <dd>{operationKindLabel(op.kind)}</dd>
              <dt className="text-muted-foreground">Service</dt>
              <dd className="break-all font-mono">{op.service_id || <Unavailable what="service" />}</dd>
              <dt className="text-muted-foreground">Origin</dt>
              <dd className="break-all font-mono">{op.origin_id ?? <Unavailable what="origin" />}</dd>
              <dt className="text-muted-foreground">Id</dt>
              <dd className="break-all font-mono">{op.id}</dd>
              <dt className="text-muted-foreground">Provenance</dt>
              <dd>
                <ProvenanceCell row={op} tz={tz} />
              </dd>
              <dt className="text-muted-foreground">Authentication</dt>
              <dd>
                {header ? (
                  authenticationLabel(header.operation.authentication, header.operation.authentication_claims)
                ) : (
                  <Unavailable what="Authentication" />
                )}
              </dd>
            </dl>
            {correlation ? (
              <OperationCorrelation scheduleId={scheduleId} c={correlation} opNames={opNames} onFollow={onFollow} />
            ) : null}
            <section aria-label="Exports of this operation" className="space-y-1">
              <h3 className="font-medium">Export</h3>
              <p className="text-muted-foreground text-xs">
                The stored records of this operation with its origin and parameters, saved as files. Nothing is sent to
                the target.
              </p>
              <ExportActions
                scheduleId={scheduleId}
                sel={{ kind: "operation", id: op.id }}
                what="this operation"
                openapi={operationOpenAPIOrigin(op)}
              />
            </section>
          </div>
        ) : null}

        <DeclaredResponses view={header ? header.operation.declared_responses : null} />

        <section aria-label="Request and response schema" className="space-y-2">
          <h3 className="font-medium">Request and response schema</h3>
          <p className="text-muted-foreground text-xs">
            Parameters grouped by direction, response status, location and media type, with what the documentation
            declares and what was observed kept apart. A kind no source states is unknown, never guessed.
          </p>
          {schema.error && !schema.list ? <ErrorBox error={schema.error} onRetry={schema.reload} /> : null}
          {header ? (
            <p className="text-xs">
              {header.groups.length} group{header.groups.length === 1 ? "" : "s"} stored (
              {header.groups.reduce((n, g) => n + g.parameters, 0)} parameters by server count; {params.length} loaded).
              {header.groups_truncated ? (
                <span className="text-amber-700 dark:text-amber-300">
                  {" "}
                  groups_truncated: more groups exist than the {header.max_groups} listed.
                </span>
              ) : null}
            </p>
          ) : null}
          {schema.list && params.length === 0 ? (
            <p className="text-muted-foreground text-xs">No parameter stored for this operation.</p>
          ) : null}
          {groups.map((g) => (
            <SchemaGroupTable
              key={g.key}
              scheduleId={scheduleId}
              opId={opId}
              title={g.title}
              params={g.params as APISchemaParameter[]}
              edges={schema.relationships}
              tz={tz}
            />
          ))}
          <TruncationNote
            by={schema.page?.truncated_by}
            maxBytes={schema.page?.max_bytes}
            maxClaims={header?.max_claims}
          />
          <ListFooter s={schema} noun="parameters" />
          {header && header.limitations.length > 0 ? (
            <details className="text-xs">
              <summary className="cursor-pointer">What this schema does not carry</summary>
              <ul className="list-disc space-y-0.5 pl-5 text-muted-foreground">
                {header.limitations.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </details>
          ) : null}
        </section>

        <OperationClaimChanges scheduleId={scheduleId} opId={opId} paramNames={paramNames} />

        <section aria-label="Evidence references" className="space-y-1">
          <h3 className="font-medium">Source and evidence of the operation</h3>
          <p className="text-muted-foreground text-xs">
            Retained observations of this operation: the source, revision and opaque evidence reference. Evidence
            content is not served here.
          </p>
          {obs.list && obs.list.items.length === 0 ? (
            <p className="text-muted-foreground text-xs">
              No retained observation (the retention may have removed them).
            </p>
          ) : null}
          {obs.list && obs.list.items.length > 0 ? (
            <ul className="space-y-2">
              {obs.list.items.map((o) => (
                <li key={opKey(o)} className="border-l-2 pl-2">
                  <Facts>
                    <Fact label="Source">
                      <span className="font-mono">{o.source_id}</span>
                    </Fact>
                    <Fact label="Revision">
                      <span className="font-mono">{o.revision_id}</span>
                    </Fact>
                    <Fact label="Fact">{o.fact_kind || <Unavailable what="fact" />}</Fact>
                    <Fact label="Source kind">{sourceKindLabel(o.provenance_kind)}</Fact>
                    <Fact label="Evidence">
                      {o.evidence_ref ? (
                        <span className="font-mono">{o.evidence_ref}</span>
                      ) : (
                        <Unavailable what="reference" />
                      )}
                    </Fact>
                    <Fact label="Observed">{when(o.observed_at, tz)}</Fact>
                  </Facts>
                </li>
              ))}
            </ul>
          ) : null}
          {op ? <ListFooter s={obs} noun="observations" /> : null}
        </section>
      </CardContent>
    </Card>
  );
}

// ---- sources, revisions and their changes ----

function RevisionChanges({
  scheduleId,
  source,
  revision,
  opNames,
}: {
  scheduleId: number;
  source: string;
  revision: string;
  opNames: Map<string, string>;
}) {
  const fetchPage = React.useCallback(
    (c?: string) => api.asmApiInvChanges(scheduleId, source, revision, c),
    [scheduleId, source, revision],
  );
  const s = useInvList(fetchPage, parseChange, changeKey);
  const items = s.list?.items ?? [];
  const view = s.page
    ? changesView(s.page.changes_status, s.page.revision, items.length, Boolean(s.list?.cursor || s.list?.capped))
    : null;
  return (
    <div className="space-y-1 pl-4">
      {view ? <ToneBadge tone={view.tone}>{view.label}</ToneBadge> : null}
      {items.length > 0 ? (
        <ul className="space-y-0.5 text-xs">
          {items.map((c) => (
            <li key={changeKey(c)} className="break-all">
              {changeKindLabel(c.kind)}: {c.entity}{" "}
              <span className="font-mono">{c.entity === "operation" ? (opNames.get(c.id) ?? c.id) : c.id}</span>
              {c.parent_id ? (
                <span className="text-muted-foreground"> (operation {opNames.get(c.parent_id) ?? c.parent_id})</span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      <ListFooter s={s} noun="changes" />
    </div>
  );
}

function SourceRevisions({
  scheduleId,
  source,
  tz,
  opNames,
}: {
  scheduleId: number;
  source: string;
  tz: string;
  opNames: Map<string, string>;
}) {
  const fetchPage = React.useCallback(
    (c?: string) => api.asmApiInvRevisions(scheduleId, source, c),
    [scheduleId, source],
  );
  const s = useInvList(fetchPage, parseRevision, revKey);
  const [open, setOpen] = React.useState<string | null>(null);
  return (
    <div className="space-y-1 pl-4">
      {s.list && s.list.items.length === 0 ? <p className="text-muted-foreground text-xs">No revision.</p> : null}
      <ul className="space-y-1">
        {(s.list?.items ?? []).map((r) => {
          const cov = revisionCoverage(r.coverage);
          const expanded = open === r.revision_id;
          return (
            <li key={r.revision_id} className="text-xs">
              <button
                type="button"
                aria-expanded={expanded}
                className="flex flex-wrap items-center gap-2 text-left"
                onClick={() => setOpen(expanded ? null : r.revision_id)}
              >
                {expanded ? <ChevronDownIcon className="size-3" /> : <ChevronRightIcon className="size-3" />}
                <span>#{r.seq}</span>
                <span className="break-all font-mono">{r.revision_id}</span>
                <ToneBadge tone={cov.tone}>{cov.label}</ToneBadge>
                <span>
                  {r.operations} operations, {r.parameters} parameters reported
                </span>
                <span className="text-muted-foreground">{when(r.observed_at, tz)}</span>
                {r.run_id ? <span className="text-muted-foreground">run #{r.run_id}</span> : null}
              </button>
              {expanded ? (
                <RevisionChanges scheduleId={scheduleId} source={source} revision={r.revision_id} opNames={opNames} />
              ) : null}
            </li>
          );
        })}
      </ul>
      <ListFooter s={s} noun="revisions" />
    </div>
  );
}

// ---- service -> origin -> operation tree (WAI-ARIA tree view: one tab stop, arrow keys; lib/asm-api-inventory.ts) ----

const treeItemClass =
  "rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background";

function ServiceTree({
  scheduleId,
  tree,
  opsMore,
  expanded,
  setExpanded,
  selectedOp,
  onSelect,
  reveal,
}: {
  scheduleId: number;
  tree: ServiceBranch[];
  opsMore: boolean;
  expanded: Set<string>;
  setExpanded: React.Dispatch<React.SetStateAction<Set<string>>>;
  selectedOp: string | null;
  onSelect: (op: string) => void;
  // An operation to move the tab stop and focus to (a followed correlation link; n makes each request new).
  reveal: { opId: string; n: number } | null;
}) {
  const rows = React.useMemo(() => visibleTreeRows(tree, expanded), [tree, expanded]);
  const rowByKey = React.useMemo(() => new Map(rows.map((r) => [r.key, r])), [rows]);
  const svcById = React.useMemo(() => new Map(tree.map((s) => [s.id, s])), [tree]);
  const parents = React.useMemo(() => treeParents(tree), [tree]);
  const [want, setWant] = React.useState<string | null>(null);
  const focusKey = treeFocusKey(rows, parents, want);
  const items = React.useRef(new Map<string, HTMLDivElement>());
  const moveFocus = React.useRef(false);

  // Focus follows the keyboard or a click only, never a load: the page does not steal focus.
  React.useEffect(() => {
    if (!moveFocus.current || !focusKey) return;
    moveFocus.current = false;
    items.current.get(focusKey)?.focus();
  }, [focusKey]);

  // A followed correlation link: the parent has expanded the branch; focus the operation once its row is drawn.
  const pendingReveal = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (!reveal) return;
    pendingReveal.current = operationKey(reveal.opId);
    setWant(pendingReveal.current);
  }, [reveal]);
  React.useEffect(() => {
    const k = pendingReveal.current;
    const el = k ? items.current.get(k) : undefined;
    if (!el) return;
    pendingReveal.current = null;
    el.focus();
  });

  const setOpen = (key: string, open: boolean) =>
    setExpanded((s) => {
      const n = new Set(s);
      if (open) n.add(key);
      else n.delete(key);
      return n;
    });

  const apply = (a: TreeAction) => {
    moveFocus.current = true;
    setWant(a.key);
    if (a.kind === "expand") setOpen(a.key, true);
    else if (a.kind === "collapse") setOpen(a.key, false);
    else if (a.kind === "select") onSelect(a.opId);
  };

  // A flat tree (WAI-ARIA APG): every node is a sibling in the DOM, and its place in the hierarchy is given by aria-level,
  // aria-setsize and aria-posinset. So each node's name is its own row text, never that of its children.
  const itemProps = (r: TreeRow) => ({
    role: "treeitem" as const,
    "aria-level": r.level,
    "aria-setsize": r.setsize,
    "aria-posinset": r.posinset,
    "aria-expanded": r.expandable ? r.expanded : undefined,
    "aria-selected": r.kind === "operation" ? selectedOp === r.opId : undefined,
    tabIndex: focusKey === r.key ? 0 : -1,
    ref: (el: HTMLDivElement | null) => {
      if (el) items.current.set(r.key, el);
      else items.current.delete(r.key);
    },
    onFocus: (e: React.FocusEvent) => {
      if (e.target === e.currentTarget) setWant(r.key);
    },
    onKeyDown: (e: React.KeyboardEvent) => {
      if (e.target !== e.currentTarget) return;
      const a = treeKeyAction(rows, r.key, e.key);
      if (!a) return;
      e.preventDefault();
      e.stopPropagation();
      apply(a);
    },
    onClick: (e: React.MouseEvent) => {
      e.stopPropagation();
      if (r.kind === "operation" && r.opId) apply({ kind: "select", key: r.key, opId: r.opId });
      else apply({ kind: r.expanded ? "collapse" : "expand", key: r.key });
    },
  });

  const focused = focusKey ? rowByKey.get(focusKey) : undefined;
  const focusedOrigin =
    focused && focused.kind !== "service"
      ? svcById.get(focused.serviceId)?.origins.find((o) => o.originId === focused.originId)
      : undefined;

  return (
    <div className="space-y-3">
      {tree.length > 0 ? (
        <p className="text-muted-foreground text-xs">
          Keyboard: Tab enters the tree; Up and Down move, Right opens or enters, Left closes or goes up, Home and End
          jump, Enter or Space opens a branch or selects an operation.
        </p>
      ) : null}
      <div role="tree" aria-label="API services, origins and operations" className="space-y-0.5">
        {rows.map((r) => {
          const svc = svcById.get(r.serviceId);
          if (!svc) return null;
          const chevron = r.expanded ? (
            <ChevronDownIcon aria-hidden className="size-3.5 shrink-0" />
          ) : (
            <ChevronRightIcon aria-hidden className="size-3.5 shrink-0" />
          );
          if (r.kind === "service")
            return (
              <div
                key={r.key}
                {...itemProps(r)}
                className={`${treeItemClass} flex cursor-pointer items-center gap-2 font-medium`}
              >
                {chevron}
                <span className="sr-only">service </span>
                <span className="break-all font-mono">{svc.id || "(service unknown)"}</span>
                <span className="font-normal text-muted-foreground text-xs">
                  {loadedOf(svc.loaded, svc.total, opsMore)}
                </span>
              </div>
            );
          const o = svc.origins.find((x) => x.originId === r.originId);
          if (!o) return null;
          if (r.kind === "origin")
            return (
              <div
                key={r.key}
                {...itemProps(r)}
                className={`${treeItemClass} ml-5 flex cursor-pointer items-center gap-1 text-xs`}
              >
                {chevron}
                <span className="sr-only">origin </span>
                <span className="break-all font-mono">{o.label}</span>
                <span className="text-muted-foreground">({o.operations.length} loaded)</span>
              </div>
            );
          const op = o.operations.find((x) => x.id === r.opId);
          if (!op) return null;
          const p = provenance(op);
          return (
            <div
              key={r.key}
              {...itemProps(r)}
              className={`${treeItemClass} ml-10 flex cursor-pointer items-center gap-2 px-1 text-xs hover:bg-muted aria-selected:bg-muted`}
            >
              <span className="w-14 shrink-0 font-mono font-semibold">{op.method || "?"}</span>
              <span className="min-w-0 break-all font-mono">{op.safe_path}</span>
              <ToneBadge tone={p === "unknown" ? "muted" : "info"}>{PROVENANCE_LABEL[p]}</ToneBadge>
            </div>
          );
        })}
      </div>
      {focused && isServiceId(focused.serviceId) ? (
        <section aria-label="Exports of the focused tree node" className="space-y-2 border-t pt-2">
          <h3 className="font-medium text-xs">
            Exports of service <span className="break-all font-mono">{focused.serviceId}</span>
          </h3>
          <ExportActions
            scheduleId={scheduleId}
            sel={{ kind: "service", id: focused.serviceId }}
            what={`service ${focused.serviceId}`}
            openapi={{ origin: null, reason: OPENAPI_PICK_ORIGIN }}
          />
          <OriginExport scheduleId={scheduleId} serviceId={focused.serviceId} origin={focusedOrigin} />
        </section>
      ) : null}
    </div>
  );
}

// OriginExport is the OpenAPI 3.1 export of the focused origin branch, or why there is none.
function OriginExport({
  scheduleId,
  serviceId,
  origin,
}: {
  scheduleId: number;
  serviceId: string;
  origin: OriginBranch | undefined;
}) {
  if (!origin)
    return (
      <p className="text-muted-foreground text-xs">
        Move to an origin of this service in the tree for its OpenAPI 3.1 document.
      </p>
    );
  if (!isDigestId(origin.originId))
    return (
      <p className="text-muted-foreground text-xs">
        OpenAPI 3.1 unavailable here: {branchOpenAPIOrigin(origin.originId).reason}
      </p>
    );
  return (
    <OpenAPIOriginExport
      scheduleId={scheduleId}
      sel={{ kind: "service", id: serviceId }}
      originId={origin.originId}
      what={`service ${serviceId} at origin ${origin.label}`}
    />
  );
}

// ---- page ----

function ApisInner() {
  const params = useSearchParams();
  const scheduleId = scheduleIdParam(params.get("schedule"));
  const [schedule, setSchedule] = React.useState<ASMSchedule | null>(null);
  const [scheduleError, setScheduleError] = React.useState<InventoryError | null>(null);
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  const [selectedOp, setSelectedOp] = React.useState<string | null>(null);
  const [openSource, setOpenSource] = React.useState<string | null>(null);
  const [reveal, setReveal] = React.useState<{ opId: string; n: number } | null>(null);
  const [focusDetail, setFocusDetail] = React.useState(false);
  // ?operation= (a correlation link opened in a new tab): selected when it is a 64 hex id, ignored otherwise.
  const opParam = params.get("operation");

  React.useEffect(() => {
    setSchedule(null);
    setScheduleError(null);
    setExpanded(new Set());
    setSelectedOp(null);
    setOpenSource(null);
    if (!scheduleId) return;
    api
      .asmSchedule(scheduleId)
      .then(setSchedule)
      .catch((e) => setScheduleError(inventoryError(e)));
  }, [scheduleId]);

  // After the reset above (same commit, later effect): select the operation of the URL, if valid.
  React.useEffect(() => {
    if (scheduleId > 0 && isDigestId(opParam)) setSelectedOp(opParam);
  }, [scheduleId, opParam]);

  const ok = scheduleId > 0 && scheduleError === null;
  const fOrigins = React.useMemo(
    () => (ok ? (c?: string) => api.asmApiInvList(scheduleId, "origins", c) : null),
    [ok, scheduleId],
  );
  const fServices = React.useMemo(
    () => (ok ? (c?: string) => api.asmApiInvList(scheduleId, "services", c) : null),
    [ok, scheduleId],
  );
  const fOps = React.useMemo(
    () => (ok ? (c?: string) => api.asmApiInvList(scheduleId, "operations", c) : null),
    [ok, scheduleId],
  );
  const fSources = React.useMemo(
    () => (ok ? (c?: string) => api.asmApiInvList(scheduleId, "sources", c) : null),
    [ok, scheduleId],
  );
  const origins = useInvList<APIOriginRow>(fOrigins, parseOrigin);
  const services = useInvList<APIServiceRow>(fServices, parseService);
  const ops = useInvList<APIOperationRow>(fOps, parseOperation);
  const sources = useInvList<APISourceRow>(fSources, parseSource);

  const tz = schedule?.timezone ?? "";
  const [staleFn, setStaleFn] = React.useState<typeof staleness | null>(null);
  React.useEffect(() => {
    let live = true;
    void import("@/lib/asm-cadence").then((m) => {
      if (live) setStaleFn(() => m.staleness);
    });
    return () => {
      live = false;
    };
  }, []);
  const cadence = React.useMemo(
    () => (schedule && staleFn ? { schedule, staleness: staleFn } : null),
    [schedule, staleFn],
  );
  const tree = React.useMemo(
    () => buildServiceTree(services.list?.items ?? [], ops.list?.items ?? [], origins.list?.items ?? []),
    [services.list, ops.list, origins.list],
  );
  const opNames = React.useMemo(
    () => new Map((ops.list?.items ?? []).map((o) => [o.id, `${o.method} ${o.safe_path}`])),
    [ops.list],
  );
  const envelope = ops.page ?? services.page ?? origins.page ?? sources.page;
  const cov = envelope ? coverageView(envelope.coverage, envelope.partial) : null;
  const opsMore = Boolean(ops.list?.cursor || ops.list?.capped);

  // follow selects a correlated operation in place: its branch is expanded and the tree focuses it; one the tree has
  // not loaded is still selected (the detail reads it by id) and the detail takes the focus.
  const opsItems = ops.list?.items;
  const follow = React.useCallback(
    (id: string) => {
      const op = opsItems?.find((o) => o.id === id);
      if (op) {
        setExpanded((s) => new Set([...s, serviceKey(op.service_id), originKey(op.service_id, op.origin_id ?? null)]));
        setReveal((r) => ({ opId: id, n: (r?.n ?? 0) + 1 }));
      }
      setFocusDetail(!op);
      setSelectedOp(id);
    },
    [opsItems],
  );
  const select = React.useCallback((id: string) => {
    setFocusDetail(false);
    setSelectedOp(id);
  }, []);

  if (!scheduleId) return <p className="text-sm">No schedule selected.</p>;

  return (
    <CadenceContext.Provider value={cadence}>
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
              API inventory{schedule ? ` of ${schedule.name}` : ` of schedule #${scheduleId}`}
            </h1>
            <p className="text-muted-foreground text-sm">
              Read-only view of the stored API inventory of this schedule: services, origins, operations and parameters
              with their provenance and coverage. No request is sent to any target from this page.
            </p>
          </div>
        </div>

        <ASMSections scheduleId={scheduleId} current="inventory" />

        {scheduleError ? <ErrorBox error={scheduleError} /> : null}

        {ok ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                Coverage {cov ? <ToneBadge tone={cov.tone}>{cov.label}</ToneBadge> : null}
              </CardTitle>
              <CardDescription>{cov ? cov.detail : "Loading..."}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              {envelope ? (
                <p>
                  Stored: {envelope.coverage.operations} operations, {envelope.coverage.parameters} parameters (server
                  counts).
                </p>
              ) : null}
              <section aria-label="Exports of the whole schedule" className="space-y-1">
                <h2 className="font-medium">Export the whole schedule</h2>
                <p className="text-muted-foreground text-xs">
                  Canonical JSON, OpenAPI 3.1 and the SVG drawing are whole or refused (too large: select a service or
                  an operation). The graph JSON may be cut at its bounds and says so. Files are saved, not shown.
                </p>
                <ExportActions
                  scheduleId={scheduleId}
                  sel={{ kind: "schedule" }}
                  what="the whole schedule"
                  openapi={{ origin: null, reason: OPENAPI_PICK_ORIGIN }}
                />
              </section>
            </CardContent>
          </Card>
        ) : null}

        {ok ? (
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Services and operations</CardTitle>
                <CardDescription>
                  Service, then origin, then method and URI template. Operations:{" "}
                  {ops.list
                    ? loadedOf(ops.list.items.length, envelope?.coverage.operations ?? null, opsMore)
                    : "loading"}
                  .
                </CardDescription>
              </CardHeader>
              <CardContent className="text-sm">
                {services.error ? <ErrorBox error={services.error} onRetry={services.reload} /> : null}
                {ops.error && !services.error ? <ErrorBox error={ops.error} onRetry={ops.reload} /> : null}
                {services.list && ops.list && tree.length === 0 ? (
                  <p className="text-muted-foreground">
                    No API operation stored for this schedule. Coverage is {cov?.label.toLowerCase() ?? "unknown"}, so
                    this does not mean the targets expose no API.
                  </p>
                ) : null}
                <ServiceTree
                  scheduleId={scheduleId}
                  tree={tree}
                  opsMore={opsMore}
                  expanded={expanded}
                  setExpanded={setExpanded}
                  selectedOp={selectedOp}
                  onSelect={select}
                  reveal={reveal}
                />
                <ListFooter s={services} noun="services" />
                <ListFooter s={ops} noun="operations" />
              </CardContent>
            </Card>

            {selectedOp ? (
              <OperationDetail
                key={selectedOp}
                scheduleId={scheduleId}
                opId={selectedOp}
                tz={tz}
                opNames={opNames}
                onFollow={follow}
                focusOnMount={focusDetail}
              />
            ) : (
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Operation</CardTitle>
                  <CardDescription>Select an operation in the tree for its parameters and evidence.</CardDescription>
                </CardHeader>
              </Card>
            )}
          </div>
        ) : null}

        {ok ? (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Origins</CardTitle>
              <CardDescription>Application origins as stored. They are text here, not links.</CardDescription>
            </CardHeader>
            <CardContent>
              {origins.list && origins.list.items.length === 0 ? (
                <p className="text-muted-foreground text-sm">No origin stored.</p>
              ) : null}
              {origins.list && origins.list.items.length > 0 ? (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Origin</TableHead>
                      <TableHead>Virtual host</TableHead>
                      <TableHead>First / last seen</TableHead>
                      <TableHead>Export (whole schedule)</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {origins.list.items.map((o) => (
                      <TableRow key={o.id}>
                        <TableCell className="break-all font-mono text-xs">{originLabel(o)}</TableCell>
                        <TableCell className="break-all font-mono text-xs">{o.vhost ?? "-"}</TableCell>
                        <TableCell className="text-xs">
                          <Seen first={o.first_seen_at} last={o.last_seen_at} tz={tz} />
                        </TableCell>
                        <TableCell>
                          {isDigestId(o.id) ? (
                            <OpenAPIOriginExport
                              scheduleId={scheduleId}
                              sel={{ kind: "schedule" }}
                              originId={o.id}
                              what={`origin ${originLabel(o)}`}
                            />
                          ) : (
                            <Unavailable what="Export (invalid origin id)" />
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              ) : null}
              <ListFooter s={origins} noun="origins" />
            </CardContent>
          </Card>
        ) : null}

        {ok ? (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Sources and revision changes</CardTitle>
              <CardDescription>
                Each source (a specification or an observation) with its revisions, the coverage each revision reported
                and the changes recorded against the previous one.
              </CardDescription>
            </CardHeader>
            <CardContent className="text-sm">
              {sources.list && sources.list.items.length === 0 ? (
                <p className="text-muted-foreground">No source recorded.</p>
              ) : null}
              <ul aria-label="API sources" className="space-y-1">
                {(sources.list?.items ?? []).map((src) => {
                  const cov2 = revisionCoverage(src.latest_coverage);
                  const open = openSource === src.id;
                  return (
                    <li key={src.id}>
                      <button
                        type="button"
                        aria-expanded={open}
                        className="flex flex-wrap items-center gap-2 text-left"
                        onClick={() => setOpenSource(open ? null : src.id)}
                      >
                        {open ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
                        <span className="break-all font-mono">{src.id}</span>
                        <span
                          className="text-muted-foreground text-xs"
                          title={src.kind ? `stored as ${src.kind}` : undefined}
                        >
                          {sourceKindLabel(src.provenance_kind)}
                        </span>
                        <span className="text-xs">{src.revisions} revisions</span>
                        <ToneBadge tone={cov2.tone} title="Coverage of the latest revision">
                          latest: {cov2.label}
                        </ToneBadge>
                      </button>
                      {open ? (
                        <SourceRevisions scheduleId={scheduleId} source={src.id} tz={tz} opNames={opNames} />
                      ) : null}
                    </li>
                  );
                })}
              </ul>
              <ListFooter s={sources} noun="sources" />
            </CardContent>
          </Card>
        ) : null}
      </div>
    </CadenceContext.Provider>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ASMApisPage() {
  return (
    <React.Suspense fallback={null}>
      <ApisInner />
    </React.Suspense>
  );
}
