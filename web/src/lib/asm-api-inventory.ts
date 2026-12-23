// ASM API inventory view (issue #282 slice "Inventory -> APIs") over the read contract of issue #324 slice 1
// (server/asm_api_inventory.go, db/asm_api_inventory.go). Pure functions (no React, no path aliases) so node --test can
// import them. Every shape here mirrors a Go struct field by field; a field the server does not send is shown as
// unavailable, never guessed. Strings come from scanned targets and imported specifications: they are data, rendered
// as React text only, never as HTML or as a link.

// ---- Wire shapes (json tags of the Go structs) ----

// db.APIInventoryCoverage. status: unknown (no source revision), partial, latest_revisions_complete.
export interface APIInventoryCoverage {
  status: string;
  sources_by_latest_coverage: Record<string, number>;
  operations: number;
  parameters: number;
}

// db.APIOriginRow
export interface APIOriginRow {
  id: string;
  scheme: string;
  host: string;
  port: number;
  base_path: string;
  vhost?: string;
  first_seen_at: string;
  last_seen_at: string;
}

// db.APIServiceRow
export interface APIServiceRow {
  id: string;
  operations: number;
}

// db.APIOperationRow. kind: declared_template or observed_safe_path.
export interface APIOperationRow {
  id: string;
  service_id: string;
  origin_id?: string;
  method: string;
  kind: string;
  safe_path: string;
  documented_first_at?: string;
  documented_last_at?: string;
  observed_first_at?: string;
  observed_last_at?: string;
}

// db.APIParameterRow. body_path is the JSON of []asm.APIPathSegment, which has no json tags: {"Kind","Name"}.
export interface APIParameterRow {
  id: string;
  operation_id: string;
  direction: string;
  response_selector?: string;
  location: string;
  name?: string;
  media_type?: string;
  body_path: unknown;
  documented_first_at?: string;
  documented_last_at?: string;
  observed_first_at?: string;
  observed_last_at?: string;
}

// db.APISourceRow
export interface APISourceRow {
  id: string;
  kind: string;
  provenance_kind?: string; // derived from the source id: documented-discovered, documented-imported, observed, unknown
  revisions: number;
  latest_revision_id?: string;
  latest_coverage?: string;
}

// db.APISourceRevisionRow
export interface APISourceRevisionRow {
  source_id: string;
  revision_id: string;
  seq: number;
  source_kind: string;
  fact_kind: string;
  provenance_kind?: string;
  scope_revision: string;
  parser_revision: string;
  policy_revision: string;
  coverage: string;
  operations: number;
  parameters: number;
  comparison: string;
  baseline_revision_id?: string;
  run_id?: number;
  observed_at: string;
  details_pruned: boolean;
}

// db.APIObservationRow (the items of GET operations/{op})
export interface APIObservationRow {
  source_id: string;
  revision_id: string;
  fact_kind: string;
  provenance_kind?: string;
  evidence_ref?: string;
  observed_at: string;
}

// asm.APIRevisionChange. kind: added_to_source or documented_removed; entity: operation or parameter.
export interface APIRevisionChange {
  kind: string;
  entity: string;
  id: string;
  parent_id?: string;
}

// server apiInvPage: the envelope of every list.
export interface APIInvPage<T> {
  items: T[];
  limit: number;
  next_cursor?: string;
  truncated: boolean;
  partial: boolean;
  coverage: APIInventoryCoverage;
  operation?: APIOperationRow;
  revision?: APISourceRevisionRow;
  changes_status?: string;
  // Set by the per-operation read routes of #486 only (server/asm_api_read_routes.go). truncated_by: "limit",
  // "max_claims" or "max_bytes" (which bound ended a truncated page); max_bytes is that byte bound.
  truncated_by?: string;
  max_bytes?: number;
  schema?: APISchemaHeader;
  selection?: Record<string, string>;
  parameter?: APIParameterRow;
  claim_changes_status?: string; // "recorded", or "details_pruned": the selection lost changes to retention
  // The contains edges of the nested body fields of a schema page: from the enclosing field (possibly on another page)
  // to a field of this page. Absent means none.
  relationships?: APIRelationship[];
  // Set by the operation detail route only (server apiOpCorrelation, #431 requirement 2): the observed/declared
  // correlation of the operation. undefined: the answer has no correlation field (no base-path origin in its authority
  // group, or a root-only schedule), so nothing is shown.
  correlation?: APIOperationCorrelation;
}

// asm.APIGraphEdge (a relationship of api_inventory.json).
export interface APIRelationship {
  from: string;
  to: string;
  kind: string;
}

// ---- Per-operation reads (#486): the entries of api_inventory.json, a claim-change list, parameter evidence ----

// server apiCanonClaim: a closed token with its provenance (documented or observed) and source.
export interface APICanonClaim {
  value: string;
  provenance: string;
  confidence: string;
  source_id: string;
  provenance_kind?: string;
  revision_id?: string;
}

// server apiCanonClaimSet: status "claimed" or "not_exported" (no source states the kind: unknown, never guessed).
export interface APICanonClaimSet {
  status: string;
  conflict: boolean;
  claims: APICanonClaim[];
}

// server apiCanonSchema (api_inventory.json schema version 4).
export interface APICanonSchema {
  requiredness: string;
  type: APICanonClaimSet;
  requiredness_claims: APICanonClaimSet;
  media_type: APICanonClaimSet;
  nullable: APICanonClaimSet;
  format: APICanonClaimSet;
  deprecated: APICanonClaimSet;
  read_only: APICanonClaimSet;
  write_only: APICanonClaimSet;
  unique_items: APICanonClaimSet;
  has_pattern: APICanonClaimSet;
  has_enum: APICanonClaimSet;
  has_default: APICanonClaimSet;
  bounds: Record<string, APICanonClaimSet>;
}

// server apiCanonEvidence: the latest retained evidence reference (opaque, never content).
export interface APICanonEvidence {
  source_id: string;
  provenance_kind?: string;
  evidence_ref: string;
}

// server apiCanonParameter: the items of GET operations/{op}/schema, equal to the parameters of api_inventory.json.
export interface APISchemaParameter extends APIParameterRow {
  identity: string;
  schema: APICanonSchema;
  latest_evidence: APICanonEvidence | null;
}

// server apiCanonOperation: the operation of the schema header, equal to the operation of api_inventory.json.
export interface APISchemaOperation extends APIOperationRow {
  origin_status: string;
  identity: string;
  authentication: string; // documented, conflict or unknown
  authentication_claims: APICanonClaimSet;
  latest_evidence: APICanonEvidence | null;
  // The declared responses of the operation (#324), read from declared_responses of the canonical entry.
  declared_responses: DeclaredResponsesView;
}

// db.APISchemaGroupRow
export interface APISchemaGroup {
  direction: string;
  status?: string;
  media_type?: string;
  location: string;
  parameters: number;
}

// server apiSchemaHeader
export interface APISchemaHeader {
  schema: string;
  canonical_schema_version: number;
  operation: APISchemaOperation;
  groups: APISchemaGroup[];
  groups_truncated: boolean;
  max_groups: number;
  max_claims: number;
  limitations: string[];
}

// db.APIClaimChangeEntry: entity "parameter" (schema claim change) or "operation" (documented auth claim change).
export interface APIClaimChangeEntry {
  source_id: string;
  provenance_kind?: string;
  revision_id: string;
  revision_seq: number;
  fact_kind: string;
  entity: string;
  operation_id?: string;
  parameter_id?: string;
  claim_kind: string;
  slot?: string;
  kind: string;
  added: string[];
  removed: string[];
}

// db.APIParameterEvidenceRow
export interface APIParameterEvidence {
  source_id: string;
  provenance_kind?: string;
  source_kind: string;
  revision_id: string;
  revision_seq: number;
  run_id?: number;
  fact_kind: string;
  evidence_ref?: string;
  observed_at: string;
  source_first_seen_at: string;
  source_last_seen_at: string;
}

export type APIInvList = "origins" | "services" | "operations" | "sources";

// ---- Paths (all GET, admin only, bound to the schedule) ----

const BASE = (schedule: number) => `/asm/schedules/${schedule}/api-inventory`;

function query(cursor?: string, extra?: Record<string, string>): string {
  const p = new URLSearchParams();
  if (cursor) p.set("cursor", cursor);
  for (const [k, v] of Object.entries(extra ?? {})) p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : "";
}

function claimRange(range?: { source: string; revision: string; from?: string }): Record<string, string> | undefined {
  if (!range) return undefined;
  const out: Record<string, string> = {
    source: range.source,
    revision: range.revision,
  };
  if (range.from) out.from = range.from;
  return out;
}

export const apiInvPaths = {
  list: (schedule: number, list: APIInvList, cursor?: string) => `${BASE(schedule)}/${list}${query(cursor)}`,
  operation: (schedule: number, op: string, cursor?: string) =>
    `${BASE(schedule)}/operations/${encodeURIComponent(op)}${query(cursor)}`,
  parameters: (schedule: number, op: string, cursor?: string) =>
    `${BASE(schedule)}/operations/${encodeURIComponent(op)}/parameters${query(cursor)}`,
  revisions: (schedule: number, source: string, cursor?: string) =>
    `${BASE(schedule)}/sources/${encodeURIComponent(source)}/revisions${query(cursor)}`,
  changes: (schedule: number, source: string, revision: string, cursor?: string) =>
    `${BASE(schedule)}/sources/${encodeURIComponent(source)}/revisions/${encodeURIComponent(revision)}/changes${query(cursor)}`,
  // #486: the operation schema, the claim changes of an operation (optionally of a revision range of one source), the
  // claim changes of a revision (optionally from an earlier one), and the evidence of one parameter.
  schema: (schedule: number, op: string, cursor?: string) =>
    `${BASE(schedule)}/operations/${encodeURIComponent(op)}/schema${query(cursor)}`,
  operationClaimChanges: (
    schedule: number,
    op: string,
    range?: { source: string; revision: string; from?: string },
    cursor?: string,
  ) => `${BASE(schedule)}/operations/${encodeURIComponent(op)}/claim-changes${query(cursor, claimRange(range))}`,
  revisionClaimChanges: (schedule: number, source: string, revision: string, from?: string, cursor?: string) =>
    `${BASE(schedule)}/sources/${encodeURIComponent(source)}/revisions/${encodeURIComponent(revision)}/claim-changes${query(cursor, from ? { from } : undefined)}`,
  parameterEvidence: (schedule: number, op: string, param: string, cursor?: string) =>
    `${BASE(schedule)}/operations/${encodeURIComponent(op)}/parameters/${encodeURIComponent(param)}/evidence${query(cursor)}`,
  // graph is the graph.json export path (see apiInvExportTarget, which validates every id); it throws on an invalid one.
  graph: (schedule: number, sel: { operation?: string; service?: string }) => {
    let s: APIInvExportSelection = { kind: "schedule" };
    if (sel.operation) s = { kind: "operation", id: sel.operation };
    else if (sel.service) s = { kind: "service", id: sel.service };
    const t = apiInvExportTarget(schedule, "graph.json", s);
    if (!t) throw new Error("invalid API inventory export selection");
    return t.path;
  },
};

// ---- Exports (server/asm_api_inventory_export.go and apiInvGraph in server/asm_api_inventory.go) ----

// The export routes, by their file name under /api/asm/schedules/{id}/api-inventory/ (route_classes.txt). The two CSV
// tables are formula-safe flat views of the canonical projection (server/asm_api_inventory_export.go documents the columns).
export type APIInvExportFormat =
  | "api_inventory.json"
  | "openapi.json"
  | "graph.json"
  | "graph.svg"
  | "api_operations.csv"
  | "api_parameters.csv";

export const API_INV_EXPORT_FORMATS: readonly APIInvExportFormat[] = [
  "api_inventory.json",
  "openapi.json",
  "graph.json",
  "graph.svg",
  "api_operations.csv",
  "api_parameters.csv",
];

export const API_INV_EXPORT_LABEL: Record<APIInvExportFormat, string> = {
  "api_inventory.json": "Canonical JSON",
  "openapi.json": "OpenAPI 3.1",
  "graph.json": "Graph JSON",
  "graph.svg": "Graph SVG",
  "api_operations.csv": "Operations CSV",
  "api_parameters.csv": "Parameters CSV",
};

// The selection of an export: the whole schedule, one service or one operation (?service= / ?operation=, never both).
export type APIInvExportSelection =
  | { kind: "schedule" }
  | { kind: "service"; id: string }
  | { kind: "operation"; id: string };

// The id grammars of the server (apiInvDigestRE, apiInvIDRE): an id outside them is never put in a URL.
const DIGEST_RE = /^[0-9a-f]{64}$/;
const SERVICE_RE = /^[A-Za-z0-9_-]{1,128}$/;

export const isDigestId = (v: unknown): v is string => typeof v === "string" && DIGEST_RE.test(v);
export const isServiceId = (v: unknown): v is string => typeof v === "string" && SERVICE_RE.test(v);
export const isScheduleId = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v > 0;

export interface APIInvExportTarget {
  path: string; // under /api, as http() and the export helper expect it
  filename: string; // built from validated values only
}

// apiInvExportTarget builds the path and the download name of one export, or null when any part is not a valid id: the
// schedule (positive safe integer), the operation or origin (64 hex digest) or the service (server service grammar).
// openapi.json always carries an explicit ?origin=: the view never relies on the server picking one.
export function apiInvExportTarget(
  schedule: number,
  format: APIInvExportFormat,
  sel: APIInvExportSelection | null | undefined,
  origin?: string,
): APIInvExportTarget | null {
  if (!isScheduleId(schedule) || !API_INV_EXPORT_FORMATS.includes(format)) return null;
  const p = new URLSearchParams();
  let name = `api_inventory_schedule_${schedule}`;
  switch (sel?.kind) {
    case "schedule":
      break;
    case "service":
      if (!isServiceId(sel.id)) return null;
      p.set("service", sel.id);
      name += `_service_${sel.id}`;
      break;
    case "operation":
      if (!isDigestId(sel.id)) return null;
      p.set("operation", sel.id);
      name += `_operation_${sel.id.slice(0, 16)}`;
      break;
    default:
      return null;
  }
  if (format === "openapi.json") {
    if (!isDigestId(origin)) return null;
    p.set("origin", origin);
    name += `_origin_${origin.slice(0, 16)}`;
  } else if (origin !== undefined) {
    return null;
  }
  const kind: Record<APIInvExportFormat, string> = {
    "api_inventory.json": "canonical.json",
    "openapi.json": "openapi.json",
    "graph.json": "graph.json",
    "graph.svg": "graph.svg",
    "api_operations.csv": "operations.csv",
    "api_parameters.csv": "parameters.csv",
  };
  const qs = p.toString();
  return { path: `${BASE(schedule)}/${format}${qs ? `?${qs}` : ""}`, filename: `${name}_${kind[format]}` };
}

// OriginChoice: the origin an OpenAPI export of a selection is for, or why there is none to offer. The view never guesses.
export type OriginChoice = { origin: string; reason: null } | { origin: null; reason: string };

// operationOpenAPIOrigin: an operation's OpenAPI export is for its stored origin; without one there is no document.
export function operationOpenAPIOrigin(op: { origin_id?: string } | null | undefined): OriginChoice {
  if (op && isDigestId(op.origin_id)) return { origin: op.origin_id, reason: null };
  return { origin: null, reason: "This operation has no stored origin, so there is no OpenAPI document for it." };
}

// branchOpenAPIOrigin: the OpenAPI export of a service is offered per origin branch of the tree, for that origin only.
export function branchOpenAPIOrigin(originId: string | null | undefined): OriginChoice {
  if (isDigestId(originId)) return { origin: originId, reason: null };
  return { origin: null, reason: "These operations have no stored origin, so there is no OpenAPI document for them." };
}

// The selection-level OpenAPI button never picks an origin: a document is per origin, chosen in the origin list or tree.
export const OPENAPI_PICK_ORIGIN =
  "An OpenAPI document covers one origin: export it from an origin (Origins table or the origin rows of a service).";

export interface ExportError {
  title: string;
  message: string;
}

// exportError maps a failed export (Error with .status) to what the view says. Nothing is saved on a failure: in
// particular 413 is a refusal of the whole export, never a partial file.
const EXPORT_ERRORS: Record<number, ExportError> = {
  403: { title: "Administrator only", message: "API inventory exports are available to administrators only." },
  404: {
    title: "Not found",
    message:
      "The schedule, the selection or the origin is not part of this schedule's stored inventory (an origin no exported operation names has no OpenAPI document).",
  },
  413: {
    title: "Too large for one export",
    message:
      "The selection exceeds the bounds of one export and nothing was downloaded (exports are never cut). Select a service or an operation.",
  },
  503: {
    title: "Export timed out",
    message:
      "The export exceeded its time limit and nothing was downloaded. Try again, or select a service or an operation.",
  },
};

export function exportError(e: unknown): ExportError {
  const raw = isObj(e) || e instanceof Error ? (e as { status?: unknown }).status : undefined;
  const msg = e instanceof Error ? e.message : String(e);
  if (typeof raw === "number" && Object.hasOwn(EXPORT_ERRORS, raw)) return EXPORT_ERRORS[raw];
  // 400 carries the server's reason (both selections at once, several origins without ?origin=).
  if (raw === 400) return { title: "Export refused", message: msg };
  return { title: "Export failed", message: msg };
}

// graphJSONTruncated reads the truncated flag of a graph.json export (apiGraphExport.truncated): the graph JSON is the one
// export the server cuts at its bounds instead of refusing, so the view says so. An unreadable body is reported as unknown.
export function graphJSONTruncated(text: string): boolean | null {
  try {
    const v: unknown = JSON.parse(text);
    if (isObj(v) && typeof v.truncated === "boolean") return v.truncated;
  } catch {
    // fall through
  }
  return null;
}

// ---- The omission manifest of an OpenAPI export (#512) ----

// One entry of an OpenAPI omission list. entity is null in the projection's own list (asm.APIProjectionOmission has none).
// A value outside its grammar (a 64 hex digest for the id, a lower-case token for entity and reason) is replaced by
// OMISSION_UNREADABLE: the view never echoes it. selection is set on an export omission whose scope is exactly
// "selection" (#536: not attributable to the document's origin); any other scope value is treated as absent. status is
// the declared response status selector of a projection omission of one declared response (#324,
// asm.APIProjectionOmission.Status: 100-599, 1XX-5XX or default); a value outside that grammar reads OMISSION_UNREADABLE,
// and an entry without one has no status key.
export interface OpenAPIOmissionEntry {
  entity: string | null;
  id: string;
  reason: string;
  status?: string;
  selection?: true;
}

// entries are the first OPENAPI_OMISSIONS_SHOWN of the list; total is the length of the whole list in the document.
export interface OpenAPIOmissionList {
  entries: OpenAPIOmissionEntry[];
  total: number;
}

// projection is x-artex-inventory.omissions (what the OpenAPI projection could not represent); exported is
// x-artex-inventory.export_omissions (records left out before the projection, and parameters whose stored schema was
// withheld). The canonical api_inventory.json keeps every record either way.
export interface OpenAPIOmissionManifest {
  projection: OpenAPIOmissionList;
  exported: OpenAPIOmissionList;
}

export const OPENAPI_OMISSIONS_SHOWN = 50;
export const OMISSION_UNREADABLE = "(unreadable value)";
const OMISSION_TOKEN_RE = /^[a-z0-9_]{1,64}$/;

// The response status selectors the normalizer keeps (asm oaSelector): 100-599, 1XX-5XX, default.
const RESPONSE_SELECTOR_RE = /^(?:default|[1-5](?:XX|[0-9]{2}))$/;

const omissionToken = (v: unknown): string =>
  typeof v === "string" && OMISSION_TOKEN_RE.test(v) ? v : OMISSION_UNREADABLE;

function omissionList(all: unknown[], withEntity: boolean): OpenAPIOmissionList {
  const entries = all.slice(0, OPENAPI_OMISSIONS_SHOWN).map((e): OpenAPIOmissionEntry => {
    const o: Record<string, unknown> = isObj(e) ? e : {};
    const r: OpenAPIOmissionEntry = {
      entity: withEntity ? omissionToken(o.entity) : null,
      id: isDigestId(o.id) ? o.id : OMISSION_UNREADABLE,
      reason: omissionToken(o.reason),
    };
    // Only the projection's own list carries a response status (export_omissions has none).
    if (!withEntity && o.status !== undefined)
      r.status = typeof o.status === "string" && RESPONSE_SELECTOR_RE.test(o.status) ? o.status : OMISSION_UNREADABLE;
    if (withEntity && o.scope === "selection") r.selection = true;
    return r;
  });
  return { entries, total: all.length };
}

// parseOpenAPIOmissions reads both omission lists of an openapi.json document, bounded. A document without its
// x-artex-inventory extension or either list is null ("manifest unavailable"), never "no omissions".
export function parseOpenAPIOmissions(v: unknown): OpenAPIOmissionManifest | null {
  if (!isObj(v)) return null;
  const inv = v["x-artex-inventory"];
  if (!isObj(inv) || !Array.isArray(inv.omissions) || !Array.isArray(inv.export_omissions)) return null;
  return { projection: omissionList(inv.omissions, false), exported: omissionList(inv.export_omissions, true) };
}

// The exact export one omission manifest is read for: the schedule, the selection and the origin of one openapi.json
// request, every part valid (apiInvExportTarget). key is the request path: a manifest is shown only under the scope it was
// read for. The export takes no revision: it is the latest stored revision of each source at the time of the read.
export interface OpenAPIOmissionScope {
  schedule: number;
  sel: APIInvExportSelection;
  origin: string;
  key: string;
}

export function openAPIOmissionScope(
  schedule: number,
  sel: APIInvExportSelection | null | undefined,
  origin: string | null | undefined,
): OpenAPIOmissionScope | null {
  if (!sel || typeof origin !== "string") return null;
  const target = apiInvExportTarget(schedule, "openapi.json", sel, origin);
  return target ? { schedule, sel, origin, key: target.path } : null;
}

// openAPIOmissionScopeLabel names a scope from its validated parts only (never a label a record carries).
export function openAPIOmissionScopeLabel(s: OpenAPIOmissionScope): string {
  const sel = s.sel.kind === "schedule" ? "whole schedule" : `${s.sel.kind} ${s.sel.id}`;
  return `schedule ${s.schedule}, ${sel}, origin ${s.origin.slice(0, 16)}`;
}

// openAPIDocumentScope reports whether a document states exactly the scope it was requested for, as the server echoes it in
// x-artex-inventory: schedule_id, selection ({} for the whole schedule, else the one key of the selection) and origin_id.
export function openAPIDocumentScope(v: unknown, s: OpenAPIOmissionScope): boolean {
  if (!isObj(v)) return false;
  const inv = v["x-artex-inventory"];
  if (!isObj(inv) || inv.schedule_id !== s.schedule || inv.origin_id !== s.origin || !isObj(inv.selection))
    return false;
  const keys = Object.keys(inv.selection);
  if (s.sel.kind === "schedule") return keys.length === 0;
  return keys.length === 1 && keys[0] === s.sel.kind && inv.selection[s.sel.kind] === s.sel.id;
}

// The outcome of reading one omission manifest. "missing": the document carries no readable omission lists (never "no
// omissions"); "scope_mismatch": the document states another schedule, selection or origin than requested, so nothing of it
// is shown; "invalid_selection": no request was made, the selection or origin is not valid.
export type OpenAPIOmissionResult =
  | { kind: "manifest"; scope: OpenAPIOmissionScope; manifest: OpenAPIOmissionManifest }
  | { kind: "missing"; scope: OpenAPIOmissionScope }
  | { kind: "scope_mismatch"; scope: OpenAPIOmissionScope }
  | { kind: "invalid_selection" };

// readOpenAPIOmissions reads the manifest of a document fetched for scope. A document without its x-artex-inventory
// extension is "missing"; otherwise the scope is checked before the lists, so a document of another selection is never
// shown (nor labelled with the requested scope), whether it carries a manifest or not.
export function readOpenAPIOmissions(v: unknown, scope: OpenAPIOmissionScope): OpenAPIOmissionResult {
  if (!isObj(v) || !isObj(v["x-artex-inventory"])) return { kind: "missing", scope };
  if (!openAPIDocumentScope(v, scope)) return { kind: "scope_mismatch", scope };
  const manifest = parseOpenAPIOmissions(v);
  return manifest === null ? { kind: "missing", scope } : { kind: "manifest", scope, manifest };
}

// LatestRead keeps one read in flight at a time and says whether its answer may still be applied: a later begin or a
// cancel (the view calls it on a change of scope, on unmount and on the Cancel button) aborts the earlier read and makes
// its answer stale, so an answer that arrives late is dropped even when the reader ignores the abort signal.
export interface LatestRead {
  begin(): { signal: AbortSignal; current: () => boolean; done: () => void };
  cancel(): void;
}

export function latestRead(): LatestRead {
  let generation = 0;
  let inflight: AbortController | null = null;
  return {
    begin() {
      inflight?.abort();
      const ctl = new AbortController();
      inflight = ctl;
      const mine = ++generation;
      return {
        signal: ctl.signal,
        current: () => mine === generation && !ctl.signal.aborted,
        done: () => {
          if (inflight === ctl) inflight = null;
        },
      };
    },
    cancel() {
      generation++;
      inflight?.abort();
      inflight = null;
    },
  };
}

// fetchOpenAPIOmissions reads the OpenAPI document of one scope (the path apiInvExportTarget builds) and its manifest. A
// failed read rejects as get does (an AbortError when the caller cancelled it).
export async function fetchOpenAPIOmissions(
  get: APIInvGet,
  scope: OpenAPIOmissionScope | null,
): Promise<OpenAPIOmissionResult> {
  if (!scope) return { kind: "invalid_selection" };
  return readOpenAPIOmissions(await get(scope.key), scope);
}

// isAbortError: a read the caller cancelled (AbortController), which is no failure to report.
export function isAbortError(e: unknown): boolean {
  return (e instanceof Error || isObj(e)) && (e as { name?: unknown }).name === "AbortError";
}

// downloadBlob re-types an export as an opaque byte stream before it is saved, so a browser never renders it (the SVG in
// particular is a file to save, not an image of this page).
export function downloadBlob(body: Blob): Blob {
  return new Blob([body], { type: "application/octet-stream" });
}

// ---- Parsing: a malformed or missing envelope is "unavailable", never an empty inventory ----

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const optStr = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);
const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);

export function parseCoverage(v: unknown): APIInventoryCoverage | null {
  if (!isObj(v) || typeof v.status !== "string") return null;
  const by: Record<string, number> = {};
  if (isObj(v.sources_by_latest_coverage)) {
    for (const [k, n] of Object.entries(v.sources_by_latest_coverage)) if (typeof n === "number") by[k] = n;
  }
  return {
    status: v.status,
    sources_by_latest_coverage: by,
    operations: num(v.operations),
    parameters: num(v.parameters),
  };
}

// parsePage checks the envelope of a list answer; it returns null when the body is not one (for example the {} the demo
// mode answers for an unknown route), so the caller shows "unavailable" instead of "no data".
export function parsePage<T>(raw: unknown, item: (v: Record<string, unknown>) => T | null): APIInvPage<T> | null {
  if (
    !isObj(raw) ||
    !Array.isArray(raw.items) ||
    typeof raw.truncated !== "boolean" ||
    typeof raw.partial !== "boolean"
  )
    return null;
  const coverage = parseCoverage(raw.coverage);
  if (!coverage) return null;
  const items: T[] = [];
  for (const v of raw.items) {
    const parsed = isObj(v) ? item(v) : null;
    if (parsed) items.push(parsed);
  }
  const page: APIInvPage<T> = {
    items,
    limit: num(raw.limit),
    next_cursor: optStr(raw.next_cursor),
    truncated: raw.truncated,
    partial: raw.partial,
    coverage,
  };
  if (isObj(raw.operation)) page.operation = parseOperation(raw.operation) ?? undefined;
  if (isObj(raw.revision)) page.revision = parseRevision(raw.revision) ?? undefined;
  if (typeof raw.changes_status === "string") page.changes_status = raw.changes_status;
  if (typeof raw.truncated_by === "string") page.truncated_by = raw.truncated_by;
  if (typeof raw.max_bytes === "number") page.max_bytes = raw.max_bytes;
  if (isObj(raw.schema)) page.schema = parseSchemaHeader(raw.schema) ?? undefined;
  if (isObj(raw.selection)) {
    const sel: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw.selection)) if (typeof v === "string") sel[k] = v;
    page.selection = sel;
  }
  if (isObj(raw.parameter)) page.parameter = parseParameter(raw.parameter) ?? undefined;
  if (typeof raw.claim_changes_status === "string") page.claim_changes_status = raw.claim_changes_status;
  if (raw.correlation !== undefined && raw.correlation !== null) page.correlation = parseCorrelation(raw.correlation);
  if (Array.isArray(raw.relationships)) {
    page.relationships = raw.relationships
      .filter(isObj)
      .filter((e) => typeof e.from === "string" && typeof e.to === "string" && typeof e.kind === "string")
      .map((e) => ({ from: e.from as string, to: e.to as string, kind: e.kind as string }));
  }
  return page;
}

export function parseOrigin(v: Record<string, unknown>): APIOriginRow | null {
  if (typeof v.id !== "string") return null;
  return {
    id: v.id,
    scheme: str(v.scheme),
    host: str(v.host),
    port: num(v.port),
    base_path: str(v.base_path),
    vhost: optStr(v.vhost),
    first_seen_at: str(v.first_seen_at),
    last_seen_at: str(v.last_seen_at),
  };
}

export function parseService(v: Record<string, unknown>): APIServiceRow | null {
  if (typeof v.id !== "string") return null;
  return { id: v.id, operations: num(v.operations) };
}

export function parseOperation(v: Record<string, unknown>): APIOperationRow | null {
  if (typeof v.id !== "string") return null;
  return {
    id: v.id,
    service_id: str(v.service_id),
    origin_id: optStr(v.origin_id),
    method: str(v.method),
    kind: str(v.kind),
    safe_path: str(v.safe_path),
    documented_first_at: optStr(v.documented_first_at),
    documented_last_at: optStr(v.documented_last_at),
    observed_first_at: optStr(v.observed_first_at),
    observed_last_at: optStr(v.observed_last_at),
  };
}

export function parseParameter(v: Record<string, unknown>): APIParameterRow | null {
  if (typeof v.id !== "string") return null;
  return {
    id: v.id,
    operation_id: str(v.operation_id),
    direction: str(v.direction),
    response_selector: optStr(v.response_selector),
    location: str(v.location),
    name: optStr(v.name),
    media_type: optStr(v.media_type),
    body_path: v.body_path,
    documented_first_at: optStr(v.documented_first_at),
    documented_last_at: optStr(v.documented_last_at),
    observed_first_at: optStr(v.observed_first_at),
    observed_last_at: optStr(v.observed_last_at),
  };
}

export function parseSource(v: Record<string, unknown>): APISourceRow | null {
  if (typeof v.id !== "string") return null;
  return {
    id: v.id,
    kind: str(v.kind),
    provenance_kind: optStr(v.provenance_kind),
    revisions: num(v.revisions),
    latest_revision_id: optStr(v.latest_revision_id),
    latest_coverage: optStr(v.latest_coverage),
  };
}

export function parseRevision(v: Record<string, unknown>): APISourceRevisionRow | null {
  if (typeof v.revision_id !== "string" || typeof v.source_id !== "string") return null;
  return {
    source_id: v.source_id,
    revision_id: v.revision_id,
    seq: num(v.seq),
    source_kind: str(v.source_kind),
    fact_kind: str(v.fact_kind),
    provenance_kind: optStr(v.provenance_kind),
    scope_revision: str(v.scope_revision),
    parser_revision: str(v.parser_revision),
    policy_revision: str(v.policy_revision),
    coverage: str(v.coverage),
    operations: num(v.operations),
    parameters: num(v.parameters),
    comparison: str(v.comparison),
    baseline_revision_id: optStr(v.baseline_revision_id),
    run_id: typeof v.run_id === "number" ? v.run_id : undefined,
    observed_at: str(v.observed_at),
    details_pruned: v.details_pruned === true,
  };
}

export function parseObservation(v: Record<string, unknown>): APIObservationRow | null {
  if (typeof v.source_id !== "string" || typeof v.revision_id !== "string") return null;
  return {
    source_id: v.source_id,
    revision_id: v.revision_id,
    fact_kind: str(v.fact_kind),
    provenance_kind: optStr(v.provenance_kind),
    evidence_ref: optStr(v.evidence_ref),
    observed_at: str(v.observed_at),
  };
}

export function parseChange(v: Record<string, unknown>): APIRevisionChange | null {
  if (typeof v.id !== "string") return null;
  return { kind: str(v.kind), entity: str(v.entity), id: v.id, parent_id: optStr(v.parent_id) };
}

const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

export function parseClaimSet(v: unknown): APICanonClaimSet {
  if (!isObj(v)) return { status: "not_exported", conflict: false, claims: [] };
  const claims: APICanonClaim[] = [];
  if (Array.isArray(v.claims)) {
    for (const c of v.claims) {
      if (!isObj(c) || typeof c.value !== "string") continue;
      claims.push({
        value: c.value,
        provenance: str(c.provenance),
        confidence: str(c.confidence),
        source_id: str(c.source_id),
        provenance_kind: optStr(c.provenance_kind),
        revision_id: optStr(c.revision_id),
      });
    }
  }
  // A set the server did not mark claimed is unknown, whatever it holds.
  return {
    status: v.status === "claimed" ? "claimed" : "not_exported",
    conflict: v.conflict === true,
    claims,
  };
}

const CANON_SCHEMA_SETS = [
  "type",
  "requiredness_claims",
  "media_type",
  "nullable",
  "format",
  "deprecated",
  "read_only",
  "write_only",
  "unique_items",
  "has_pattern",
  "has_enum",
  "has_default",
] as const;

export function parseCanonSchema(v: unknown): APICanonSchema {
  const o = isObj(v) ? v : {};
  const bounds: Record<string, APICanonClaimSet> = {};
  if (isObj(o.bounds)) for (const [k, b] of Object.entries(o.bounds)) bounds[k] = parseClaimSet(b);
  const sets = Object.fromEntries(CANON_SCHEMA_SETS.map((k) => [k, parseClaimSet(o[k])])) as Record<
    (typeof CANON_SCHEMA_SETS)[number],
    APICanonClaimSet
  >;
  return {
    requiredness: typeof o.requiredness === "string" ? o.requiredness : "not_exported",
    ...sets,
    bounds,
  };
}

function parseCanonEvidence(v: unknown): APICanonEvidence | null {
  if (!isObj(v) || typeof v.source_id !== "string" || typeof v.evidence_ref !== "string") return null;
  return {
    source_id: v.source_id,
    provenance_kind: optStr(v.provenance_kind),
    evidence_ref: v.evidence_ref,
  };
}

export function parseSchemaParameter(v: Record<string, unknown>): APISchemaParameter | null {
  const p = parseParameter(v);
  if (!p) return null;
  return {
    ...p,
    identity: str(v.identity),
    schema: parseCanonSchema(v.schema),
    latest_evidence: parseCanonEvidence(v.latest_evidence),
  };
}

// ---- Declared responses of an operation (#324 option 3, #282) ----
//
// The schema header of an operation carries the operation's canonical entry, and with it declared_responses (server
// apiCanonDeclaredResponses): the status of the documenting sources' declarations, each declared status selector with its
// description status and, only when it was retained, the validated text, and the source revisions the sets came from. This
// view shows exactly that and nothing else: no content, media type, schema or example is made up for a response, and a
// withheld, unknown or unreadable value is named as such, never shown as absent. A description is untrusted text: it is
// shown only when its status is "retained", must be a non-empty string of at most 1024 bytes, and is shown as plain
// text with every control, format or bidirectional character spelled out: never interpreted (no HTML, no Markdown, no
// link or image, no entity decoding).

// The closed sets of the server: apiOpenAPIDeclaredStatuses and the description statuses of asm/api_openapi_normalize.go
// plus "conflict" (documenting sources that retain different texts).
const DECLARED_SET_LABEL: Record<string, { label: string; tone: Tone; detail: string }> = {
  declared: { label: "Responses declared", tone: "info", detail: "" },
  none: { label: "No responses declared", tone: "muted", detail: "" },
  invalid: { label: "Declared responses unreadable, none kept", tone: "warn", detail: "" },
  capped: { label: "Declared responses over the limit, none kept", tone: "warn", detail: "" },
  unknown: {
    label: "Declared responses unknown",
    tone: "warn",
    detail: "Stored before they were kept. Nothing is reconstructed: this is unknown, not that none are declared.",
  },
};

const DECLARED_DESCRIPTION_LABEL: Record<string, string> = {
  absent: "No description declared",
  too_long: "Withheld: longer than 1024 bytes",
  unsafe: "Withheld: not plain text (control or format characters)",
  markup: "Withheld: the description contains markup",
  redacted: "Withheld: the description looks like it carries a value",
  source_policy: "Not kept: the source retains no descriptions",
  unresolved: "Unknown: the response could not be read",
  conflict: "Not shown: sources retain different descriptions",
};

export const DECLARED_DESCRIPTION_MAX_BYTES = 1024; // asm.OfflineOpenAPIMaxDescriptionBytes
export const DECLARED_RESPONSES_SHOWN = 100; // rows of one operation the view lists (a selector is one of 506 at most)

export type DeclaredDescription =
  | { kind: "text"; text: string } // retained; its special characters are spelled out
  | { kind: "withheld"; token: string; label: string }; // withheld, refused by this view or unreadable (token "")

export interface DeclaredResponseRow {
  selector: string; // 100-599, 1XX-5XX, default; OMISSION_UNREADABLE otherwise
  content: "declared" | "none" | "unreadable"; // whether the document declares content; never its media type or schema
  description: DeclaredDescription;
}

export interface DeclaredResponsesView {
  // absent: the answer has no declared_responses (an operation no specification documents, or a server without them);
  // unreadable: it has one this view cannot read; known: status is one of the five statuses of the server.
  state: "absent" | "unreadable" | "known";
  status: string;
  label: string;
  tone: Tone;
  detail: string;
  rows: DeclaredResponseRow[]; // at most DECLARED_RESPONSES_SHOWN
  total: number; // the responses the server listed
}

// inertText spells out every character that could change how the text is laid out or read: controls (a newline too), the
// format characters (the bidirectional overrides and isolates among them), line and paragraph separators and lone
// surrogates become "[U+XXXX]". Everything else, markup characters included, stays as it is: it is only ever shown as text.
export function inertText(s: string): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0) ?? 0;
    out += /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(ch) ? `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]` : ch;
  }
  return out;
}

const UNREADABLE_DECLARED: Omit<DeclaredResponsesView, "state"> = {
  status: OMISSION_UNREADABLE,
  label: "Declared responses unreadable",
  tone: "warn",
  detail: "",
  rows: [],
  total: 0,
};
const UNREADABLE_DESCRIPTION: DeclaredDescription = { kind: "withheld", token: "", label: "Description unreadable" };

function declaredDescription(status: unknown, text: unknown): DeclaredDescription {
  if (typeof status !== "string") return UNREADABLE_DESCRIPTION;
  if (status === "retained") {
    if (
      typeof text !== "string" ||
      text === "" ||
      new TextEncoder().encode(text).length > DECLARED_DESCRIPTION_MAX_BYTES
    )
      return {
        kind: "withheld",
        token: "invalid",
        label: "Not shown: the description is empty, too long or not text",
      };
    return { kind: "text", text: inertText(text) };
  }
  const label = Object.hasOwn(DECLARED_DESCRIPTION_LABEL, status) ? DECLARED_DESCRIPTION_LABEL[status] : undefined;
  // A text next to a withheld status is never shown. A status this view does not know (a newer server) is shown as its code
  // when it has the shape of one, so it is never mistaken for a missing description.
  if (label) return { kind: "withheld", token: status, label };
  return OMISSION_TOKEN_RE.test(status)
    ? { kind: "withheld", token: status, label: `Withheld: description status ${status}` }
    : UNREADABLE_DESCRIPTION;
}

function declaredContent(v: unknown): DeclaredResponseRow["content"] {
  if (typeof v !== "boolean") return "unreadable";
  return v ? "declared" : "none";
}

// declaredContentLabel says only whether the document declares content for the response: never its media type or schema.
export function declaredContentLabel(c: DeclaredResponseRow["content"]): string {
  if (c === "unreadable") return "content unreadable";
  return c === "declared" ? "declares content" : "declares no content";
}

function declaredResponseRow(v: unknown): DeclaredResponseRow {
  const o: Record<string, unknown> = isObj(v) ? v : {};
  return {
    selector: typeof o.status === "string" && RESPONSE_SELECTOR_RE.test(o.status) ? o.status : OMISSION_UNREADABLE,
    content: declaredContent(o.declares_content),
    description: declaredDescription(o.description_status, o.description),
  };
}

// declaredResponsesView reads declared_responses of an operation's canonical entry; absent (undefined or null) is its own
// state, never "none declared".
export function declaredResponsesView(raw: unknown): DeclaredResponsesView {
  if (raw === undefined || raw === null)
    return {
      state: "absent",
      status: "",
      label: "No declared-response record",
      tone: "muted",
      detail: "No specification documents this operation (it was only observed), or the server sent none.",
      rows: [],
      total: 0,
    };
  if (!isObj(raw) || typeof raw.status !== "string" || !Array.isArray(raw.responses))
    return { state: "unreadable", ...UNREADABLE_DECLARED };
  const set = Object.hasOwn(DECLARED_SET_LABEL, raw.status) ? DECLARED_SET_LABEL[raw.status] : undefined;
  // Only the "declared" status lists responses; a list next to another status, or none next to "declared", is not the
  // server's answer.
  if (!set || (raw.status === "declared") !== raw.responses.length > 0)
    return { state: "unreadable", ...UNREADABLE_DECLARED };
  return {
    state: "known",
    status: raw.status,
    label: set.label,
    tone: set.tone,
    detail: set.detail,
    rows: raw.responses.slice(0, DECLARED_RESPONSES_SHOWN).map(declaredResponseRow),
    total: raw.responses.length,
  };
}

export function parseSchemaHeader(v: Record<string, unknown>): APISchemaHeader | null {
  const op = isObj(v.operation) ? parseOperation(v.operation) : null;
  if (!op || typeof v.schema !== "string" || !isObj(v.operation)) return null;
  const o = v.operation;
  const groups: APISchemaGroup[] = [];
  if (Array.isArray(v.groups)) {
    for (const g of v.groups) {
      if (!isObj(g) || typeof g.direction !== "string") continue;
      groups.push({
        direction: g.direction,
        status: optStr(g.status),
        media_type: optStr(g.media_type),
        location: str(g.location),
        parameters: num(g.parameters),
      });
    }
  }
  return {
    schema: v.schema,
    canonical_schema_version: num(v.canonical_schema_version),
    operation: {
      ...op,
      origin_status: str(o.origin_status),
      identity: str(o.identity),
      authentication: typeof o.authentication === "string" ? o.authentication : "unknown",
      authentication_claims: parseClaimSet(o.authentication_claims),
      latest_evidence: parseCanonEvidence(o.latest_evidence),
      declared_responses: declaredResponsesView(o.declared_responses),
    },
    groups,
    groups_truncated: v.groups_truncated === true,
    max_groups: num(v.max_groups),
    max_claims: num(v.max_claims),
    limitations: strList(v.limitations),
  };
}

export function parseClaimChange(v: Record<string, unknown>): APIClaimChangeEntry | null {
  if (
    typeof v.source_id !== "string" ||
    typeof v.revision_id !== "string" ||
    (v.entity !== "operation" && v.entity !== "parameter")
  )
    return null;
  return {
    source_id: v.source_id,
    provenance_kind: optStr(v.provenance_kind),
    revision_id: v.revision_id,
    revision_seq: num(v.revision_seq),
    fact_kind: str(v.fact_kind),
    entity: v.entity,
    operation_id: optStr(v.operation_id),
    parameter_id: optStr(v.parameter_id),
    claim_kind: str(v.claim_kind),
    slot: optStr(v.slot),
    kind: str(v.kind),
    added: strList(v.added),
    removed: strList(v.removed),
  };
}

export function parseParameterEvidence(v: Record<string, unknown>): APIParameterEvidence | null {
  if (typeof v.source_id !== "string" || typeof v.revision_id !== "string") return null;
  return {
    source_id: v.source_id,
    provenance_kind: optStr(v.provenance_kind),
    source_kind: str(v.source_kind),
    revision_id: v.revision_id,
    revision_seq: num(v.revision_seq),
    run_id: typeof v.run_id === "number" ? v.run_id : undefined,
    fact_kind: str(v.fact_kind),
    evidence_ref: optStr(v.evidence_ref),
    observed_at: str(v.observed_at),
    source_first_seen_at: str(v.source_first_seen_at),
    source_last_seen_at: str(v.source_last_seen_at),
  };
}

// APIInvGet is the GET of the caller's API client (the authenticated fetch of the page): it answers the decoded JSON
// body or throws. The functions below take it as an argument so this module stays free of the app's client.
export type APIInvGet = (path: string) => Promise<unknown>;

// fetchOperationSchema reads one page of the schema of an operation; null when the body is not such a page.
export async function fetchOperationSchema(
  get: APIInvGet,
  schedule: number,
  op: string,
  cursor?: string,
): Promise<APIInvPage<APISchemaParameter> | null> {
  const page = parsePage(await get(apiInvPaths.schema(schedule, op, cursor)), parseSchemaParameter);
  return page?.schema ? page : null;
}

// fetchOperationClaimChanges reads one page of the claim changes of an operation, optionally of a revision range.
export async function fetchOperationClaimChanges(
  get: APIInvGet,
  schedule: number,
  op: string,
  range?: { source: string; revision: string; from?: string },
  cursor?: string,
): Promise<APIInvPage<APIClaimChangeEntry> | null> {
  return parsePage(await get(apiInvPaths.operationClaimChanges(schedule, op, range, cursor)), parseClaimChange);
}

// fetchRevisionClaimChanges reads one page of the claim changes of a revision, or of every revision after from up to it.
export async function fetchRevisionClaimChanges(
  get: APIInvGet,
  schedule: number,
  source: string,
  revision: string,
  from?: string,
  cursor?: string,
): Promise<APIInvPage<APIClaimChangeEntry> | null> {
  return parsePage(
    await get(apiInvPaths.revisionClaimChanges(schedule, source, revision, from, cursor)),
    parseClaimChange,
  );
}

// fetchParameterEvidence reads one page of the retained evidence of one parameter with its provenance.
export async function fetchParameterEvidence(
  get: APIInvGet,
  schedule: number,
  op: string,
  param: string,
  cursor?: string,
): Promise<APIInvPage<APIParameterEvidence> | null> {
  return parsePage(await get(apiInvPaths.parameterEvidence(schedule, op, param, cursor)), parseParameterEvidence);
}

// ---- Bounded pagination ----

// API_INV_MAX_LOADED bounds what one list keeps in the browser (the server pages are at most 200 rows). Past it the view
// stops offering "Load more" and says the list is cut, instead of growing without bound.
export const API_INV_MAX_LOADED = 2000;

export interface LoadedList<T> {
  items: T[];
  cursor: string | null; // the cursor of the next page; null when the server said there is none
  capped: boolean; // more rows exist but the view stopped at API_INV_MAX_LOADED
}

export function firstList<T>(page: APIInvPage<T>): LoadedList<T> {
  return appendList({ items: [], cursor: null, capped: false }, page);
}

// appendList adds one page. Rows already loaded (same id) are not duplicated.
export function appendList<T>(list: LoadedList<T>, page: APIInvPage<T>, key?: (t: T) => string): LoadedList<T> {
  const k = key ?? ((t: T) => String((t as { id?: unknown }).id ?? JSON.stringify(t)));
  const seen = new Set(list.items.map(k));
  const items = list.items.slice();
  for (const it of page.items) {
    if (items.length >= API_INV_MAX_LOADED) break;
    const id = k(it);
    if (seen.has(id)) continue;
    seen.add(id);
    items.push(it);
  }
  const more = page.truncated && Boolean(page.next_cursor);
  const capped = more && items.length >= API_INV_MAX_LOADED;
  return { items, cursor: more && !capped ? (page.next_cursor ?? null) : null, capped };
}

// ---- Coverage and provenance (never shown as complete) ----

export type Tone = "ok" | "warn" | "bad" | "info" | "muted";

export interface CoverageView {
  label: string;
  tone: Tone;
  detail: string;
}

// coverageView: the inventory coverage of the envelope. Even latest_revisions_complete is what the sources reported, so
// it is never labelled "complete" without that qualifier, and partial / unknown are named as such.
export function coverageView(cov: APIInventoryCoverage | null | undefined, partial: boolean | undefined): CoverageView {
  if (!cov) return { label: "Coverage unavailable", tone: "muted", detail: "The server did not return coverage." };
  const by = Object.entries(cov.sources_by_latest_coverage)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, n]) => `${n} ${k === "none" ? "without a revision" : k}`)
    .join(", ");
  const sources = by ? `Sources by latest revision coverage: ${by}.` : "No source recorded.";
  switch (cov.status) {
    case "latest_revisions_complete":
      return {
        label: partial === false ? "Sources report complete" : "Partial",
        tone: partial === false ? "info" : "warn",
        detail: `${sources} The latest revision of every source reported complete coverage. This is what the sources said, not a guarantee that the inventory is complete.`,
      };
    case "partial":
      return { label: "Partial", tone: "warn", detail: `${sources} At least one latest revision is not complete.` };
    case "unknown":
      return { label: "Coverage unknown", tone: "muted", detail: `${sources} No source revision reports coverage.` };
    default:
      return { label: `Coverage ${cov.status || "unknown"}`, tone: "muted", detail: sources };
  }
}

// revisionCoverage: the coverage one revision reported (asm: complete, partial, failed, not_tested).
export function revisionCoverage(c: string | null | undefined): { label: string; tone: Tone } {
  switch (c) {
    case "complete":
      return { label: "complete (reported)", tone: "info" };
    case "partial":
      return { label: "partial", tone: "warn" };
    case "failed":
      return { label: "failed", tone: "bad" };
    case "not_tested":
      return { label: "not tested", tone: "muted" };
    default:
      return { label: c ? c : "unknown", tone: "muted" };
  }
}

export type Provenance = "declared" | "observed" | "declared_and_observed" | "unknown";

// provenance of an operation or a parameter: the store writes documented_* for a specification source and observed_*
// for an observation source (db.factKind). Neither pair set is "unknown", not "observed".
export function provenance(row: {
  documented_first_at?: string;
  documented_last_at?: string;
  observed_first_at?: string;
  observed_last_at?: string;
}): Provenance {
  const d = Boolean(row.documented_first_at) || Boolean(row.documented_last_at);
  const o = Boolean(row.observed_first_at) || Boolean(row.observed_last_at);
  if (d && o) return "declared_and_observed";
  if (d) return "declared";
  if (o) return "observed";
  return "unknown";
}

// Source kinds (#463, owner decision on #322): the server derives them from the source id. A discovered document is
// "documented (discovered)", never shown as an imported one; anything the server does not name is "kind unknown".
export const SOURCE_KIND_LABEL: Record<string, string> = {
  "documented-discovered": "documented (discovered)",
  "documented-imported": "documented (imported)",
  observed: "observed",
  inferred: "inferred",
};

export function sourceKindLabel(kind: string | undefined): string {
  return kind && Object.hasOwn(SOURCE_KIND_LABEL, kind) ? SOURCE_KIND_LABEL[kind] : "kind unknown";
}

export const PROVENANCE_LABEL: Record<Provenance, string> = {
  declared: "declared",
  observed: "observed",
  declared_and_observed: "declared + observed",
  unknown: "provenance unknown",
};

export function operationKindLabel(kind: string): string {
  if (kind === "declared_template") return "declared template";
  if (kind === "observed_safe_path") return "observed path";
  return kind || "kind unknown";
}

// ---- Changes of a revision ----

export interface ChangesView {
  label: string;
  tone: Tone;
  known: boolean; // false: an empty list does not mean "nothing changed"
}

export function changesView(
  status: string | undefined,
  revision: APISourceRevisionRow | null | undefined,
  count: number,
  more: boolean,
): ChangesView {
  if (status === "unknown_details_pruned" || revision?.details_pruned)
    return {
      label: "Changes unknown: the retention removed the details of this revision",
      tone: "muted",
      known: false,
    };
  // no_baseline and incomparable (#423, db.APISourceRevisionRow.ChangesStatus): nothing was compared, so an empty list is
  // neither an error nor "no change".
  if (status === "no_baseline")
    return { label: "First observation \u2014 no earlier run to compare with", tone: "info", known: false };
  if (status === "incomparable")
    return { label: "Not comparable with the earlier revision", tone: "muted", known: false };
  if (status !== "recorded") return { label: "Changes unavailable", tone: "muted", known: false };
  if (revision && revision.comparison !== "compared") {
    let why = `comparison ${revision.comparison || "unknown"}`;
    if (revision.comparison === "replay") why = "a replay of an earlier revision";
    if (revision.comparison === "incomparable") why = "not comparable with the previous revision";
    return { label: `No comparison: ${why}`, tone: "muted", known: false };
  }
  if (count === 0 && !more)
    return { label: "No change recorded against the previous revision", tone: "info", known: true };
  return {
    label: `${count}${more ? "+" : ""} change${count === 1 && !more ? "" : "s"} recorded`,
    tone: "info",
    known: true,
  };
}

export function changeKindLabel(kind: string): string {
  if (kind === "added_to_source") return "added to source";
  if (kind === "documented_removed") return "removed from documentation";
  return kind || "unknown";
}

// ---- Labels of target-supplied values (text only) ----

export function originLabel(o: APIOriginRow): string {
  const port = o.port > 0 ? `:${o.port}` : "";
  return `${o.scheme || "?"}://${o.host || "?"}${port}${o.base_path}`;
}

// bodyPathText renders the stored body path ([] is the body root). An unreadable value is named, not guessed.
export function bodyPathText(raw: unknown): string {
  let v = raw;
  if (typeof v === "string") {
    try {
      v = JSON.parse(v);
    } catch {
      return "(body path unreadable)";
    }
  }
  if (v === null || v === undefined) return "(body path unavailable)";
  if (!Array.isArray(v)) return "(body path unreadable)";
  if (v.length === 0) return "(body root)";
  let out = "";
  for (const seg of v) {
    if (!isObj(seg)) return "(body path unreadable)";
    const kind = str(seg.Kind ?? seg.kind);
    const name = str(seg.Name ?? seg.name);
    if (kind === "array_item") out += "[]";
    else if (kind === "property") out += `${out ? "." : ""}${JSON.stringify(name).slice(1, -1) || '""'}`;
    else return "(body path unreadable)";
  }
  return out;
}

export function parameterLabel(p: APIParameterRow): string {
  if (p.location === "body") return bodyPathText(p.body_path);
  return p.name ?? "(unnamed)";
}

export interface ParameterGroup {
  key: string;
  direction: string;
  responseSelector: string | null; // response status selector; null for a request
  location: string;
  mediaType: string | null; // null when the parameter carries none (not body)
  title: string;
  params: APIParameterRow[];
}

const DIRECTION_ORDER: Record<string, number> = { request: 0, response: 1 };
const LOCATION_ORDER: Record<string, number> = { path: 0, query: 1, header: 2, cookie: 3, body: 4 };

// groupParameters groups by direction, response selector, location and media type, in a stable order.
export function groupParameters(params: readonly APIParameterRow[]): ParameterGroup[] {
  const groups = new Map<string, ParameterGroup>();
  for (const p of params) {
    const sel = p.direction === "response" ? p.response_selector || "unknown" : null;
    const media = p.media_type ?? null;
    const key = JSON.stringify([p.direction, sel, p.location, media]);
    let g = groups.get(key);
    if (!g) {
      const parts = [p.direction || "direction unknown"];
      if (sel !== null) parts.push(sel === "unknown" ? "status unknown" : `status ${sel}`);
      parts.push(p.location || "location unknown");
      if (media) parts.push(media);
      g = {
        key,
        direction: p.direction,
        responseSelector: sel,
        location: p.location,
        mediaType: media,
        title: parts.join(" / "),
        params: [],
      };
      groups.set(key, g);
    }
    g.params.push(p);
  }
  const rank = (m: Record<string, number>, k: string) => m[k] ?? 99;
  const out = [...groups.values()];
  out.sort(
    (a, b) =>
      rank(DIRECTION_ORDER, a.direction) - rank(DIRECTION_ORDER, b.direction) ||
      (a.responseSelector ?? "").localeCompare(b.responseSelector ?? "") ||
      rank(LOCATION_ORDER, a.location) - rank(LOCATION_ORDER, b.location) ||
      (a.mediaType ?? "").localeCompare(b.mediaType ?? "") ||
      a.key.localeCompare(b.key),
  );
  for (const g of out)
    g.params.sort((a, b) => parameterLabel(a).localeCompare(parameterLabel(b)) || a.id.localeCompare(b.id));
  return out;
}

// ---- Operation detail (#282 on the #486 read routes): nesting, claims, bounds, claim changes ----

// mergeRelationships accumulates the contains edges of successive schema pages (each page carries only the edges to its
// own items, from an enclosing field that may be on an earlier page), without duplicates and in arrival order.
export function mergeRelationships(
  acc: readonly APIRelationship[],
  page: readonly APIRelationship[] | undefined,
): APIRelationship[] {
  const key = (e: APIRelationship) => `${e.from}\u001e${e.to}\u001e${e.kind}`;
  const seen = new Set(acc.map(key));
  const out = acc.slice();
  for (const e of page ?? []) {
    if (e.kind !== "contains" || seen.has(key(e))) continue;
    seen.add(key(e));
    out.push(e);
  }
  return out;
}

// SCHEMA_NEST_MAX_DEPTH and SCHEMA_NEST_MAX_CHILDREN bound the nested expansion of one schema: deeper levels and further
// children are counted and said to be hidden, never drawn without bound.
export const SCHEMA_NEST_MAX_DEPTH = 8;
export const SCHEMA_NEST_MAX_CHILDREN = 100;

export interface SchemaNest {
  roots: string[];
  children: Map<string, string[]>;
  // A loaded field whose enclosing field is not loaded (on a page not read yet, or outside the view), or a field cut out
  // of a cycle: shown at the top and marked, never dropped.
  orphans: Set<string>;
}

// nestFields nests the loaded fields (ids in display order) by the contains edges: a field whose enclosing field is
// loaded is its child, any other field is a root. A field takes its first edge's parent only; a cycle cannot hide a
// field, as every field no root reaches is made a root.
export function nestFields(ids: readonly string[], edges: readonly APIRelationship[]): SchemaNest {
  const loaded = new Set(ids);
  const parent = new Map<string, string>();
  for (const e of edges) {
    if (e.kind !== "contains" || !loaded.has(e.to) || e.from === e.to || parent.has(e.to)) continue;
    parent.set(e.to, e.from);
  }
  const children = new Map<string, string[]>();
  const roots: string[] = [];
  const orphans = new Set<string>();
  for (const id of ids) {
    const p = parent.get(id);
    if (p !== undefined && loaded.has(p)) {
      const c = children.get(p);
      if (c) c.push(id);
      else children.set(p, [id]);
    } else {
      roots.push(id);
      if (p !== undefined) orphans.add(id);
    }
  }
  const reached = new Set<string>();
  const walk = (id: string) => {
    if (reached.has(id)) return;
    reached.add(id);
    for (const c of children.get(id) ?? []) walk(c);
  };
  for (const r of roots) walk(r);
  for (const id of ids) {
    if (reached.has(id)) continue;
    // A cycle: cut it at this field.
    const p = parent.get(id);
    const cs = p === undefined ? undefined : children.get(p);
    if (p !== undefined && cs) {
      cs.splice(cs.indexOf(id), 1);
      if (cs.length === 0) children.delete(p);
    }
    roots.push(id);
    orphans.add(id);
    walk(id);
  }
  return { roots, children, orphans };
}

export interface SchemaRow {
  id: string;
  level: number; // 1 for a root
  childCount: number;
  expanded: boolean;
  depthCapped: boolean; // has children, but the depth bound stops the expansion here
  hiddenChildren: number; // children past the children bound, when expanded
  orphan: boolean;
}

// schemaRows lists the visible fields of a nest: the roots, and the children of every expanded field, depth first,
// within the depth and children bounds.
export function schemaRows(
  nest: SchemaNest,
  expanded: ReadonlySet<string>,
  maxDepth = SCHEMA_NEST_MAX_DEPTH,
  maxChildren = SCHEMA_NEST_MAX_CHILDREN,
): SchemaRow[] {
  const out: SchemaRow[] = [];
  const seen = new Set<string>();
  const visit = (id: string, level: number) => {
    if (seen.has(id)) return;
    seen.add(id);
    const kids = nest.children.get(id) ?? [];
    const depthCapped = kids.length > 0 && level >= maxDepth;
    const open = kids.length > 0 && !depthCapped && expanded.has(id);
    out.push({
      id,
      level,
      childCount: kids.length,
      expanded: open,
      depthCapped,
      hiddenChildren: open ? Math.max(0, kids.length - maxChildren) : 0,
      orphan: nest.orphans.has(id),
    });
    if (open) for (const c of kids.slice(0, maxChildren)) visit(c, level + 1);
  };
  for (const r of nest.roots) visit(r, 1);
  return out;
}

export interface ClaimSetView {
  known: boolean; // false: no source states this kind ("not_exported"), shown as unknown
  conflict: boolean;
  declared: string[];
  observed: string[];
  text: string;
}

// claimSetView: what one canonical claim set says, documented and observed apart. not_exported is "unknown", never "none".
export function claimSetView(set: APICanonClaimSet): ClaimSetView {
  const uniq = (xs: string[]) => [...new Set(xs)];
  const declared = uniq(set.claims.filter((c) => c.provenance === "documented").map((c) => c.value));
  const observed = uniq(set.claims.filter((c) => c.provenance === "observed").map((c) => c.value));
  const other = uniq(
    set.claims.filter((c) => c.provenance !== "documented" && c.provenance !== "observed").map((c) => c.value),
  );
  if (set.status !== "claimed" || set.claims.length === 0)
    return { known: false, conflict: set.conflict, declared, observed, text: "unknown" };
  const parts: string[] = [];
  if (declared.length) parts.push(`declared ${declared.join(" | ")}`);
  if (observed.length) parts.push(`observed ${observed.join(" | ")}`);
  if (other.length) parts.push(`provenance unknown ${other.join(" | ")}`);
  return { known: true, conflict: set.conflict, declared, observed, text: parts.join("; ") };
}

// requirednessLabel: the summary requiredness of apiCanonSchema (documented only; an observation never proves it).
export function requirednessLabel(r: string): string {
  if (r === "required" || r === "optional") return r;
  if (r === "unknown") return "unknown (documenting sources disagree)";
  return "unknown";
}

// authenticationLabel: the documented authentication of an operation. Unknown stays unknown, never assumed.
export function authenticationLabel(auth: string, set: APICanonClaimSet): string {
  const v = claimSetView(set);
  if (auth === "documented" && v.known) return `documented: ${v.declared.join(", ") || v.text}`;
  if (auth === "conflict")
    return `conflict between documenting sources: ${v.known ? v.declared.join(", ") || v.text : "unknown"}`;
  return "unknown (no source documents it)";
}

// truncationNotice names the bound that ended a page of the #486 routes (truncated_by), or null when none did.
export function truncationNotice(
  by: string | undefined,
  bounds: { maxBytes?: number; maxClaims?: number } = {},
): string | null {
  if (!by) return null;
  if (by === "limit") return "truncated_by limit: this page stopped at the row limit. Load more for the rest.";
  if (by === "max_bytes")
    return `truncated_by max_bytes: this page stopped at the byte bound${bounds.maxBytes ? ` (${bounds.maxBytes} bytes)` : ""}. Load more for the rest.`;
  if (by === "max_claims")
    return `truncated_by max_claims: this page stopped at the claim bound${bounds.maxClaims ? ` (${bounds.maxClaims} claims)` : ""}. Load more for the rest.`;
  return `truncated_by ${by}: this page stopped at a bound. Load more for the rest.`;
}

// claimChangesView: the claim_changes_status of a claim-change list, always shown. details_pruned means retention removed
// changes of the selection, so the list (even an empty one) is not the whole history.
export function claimChangesView(status: string | undefined, count: number, more: boolean): ChangesView {
  if (status === "details_pruned")
    return {
      label:
        "claim_changes_status details_pruned: retention removed some changes, so this list is incomplete and an empty list does not mean no change",
      tone: "warn",
      known: false,
    };
  if (status !== "recorded")
    return {
      label: `claim_changes_status ${status ? status : "unavailable"}: changes unknown`,
      tone: "muted",
      known: false,
    };
  if (count === 0 && !more)
    return { label: "claim_changes_status recorded: no claim change recorded", tone: "info", known: true };
  return {
    label: `claim_changes_status recorded: ${count}${more ? "+" : ""} claim change${count === 1 && !more ? "" : "s"} loaded`,
    tone: "info",
    known: true,
  };
}

// claimChangeKey is the identity of a claim-change entry (the fields of the server's keyset position).
export function claimChangeKey(c: APIClaimChangeEntry): string {
  return [
    c.source_id,
    String(c.revision_seq),
    c.revision_id,
    c.entity,
    c.parameter_id ?? c.operation_id ?? "",
    c.claim_kind,
    c.slot ?? "",
    c.kind,
  ].join("\u001e");
}

export function claimChangeKindLabel(kind: string): string {
  switch (kind) {
    case "type_added":
      return "type added";
    case "type_union_changed":
      return "observed types changed";
    case "documented_changed":
      return "documented claim changed";
    case "conflict_opened":
      return "conflict opened";
    case "conflict_resolved":
      return "conflict resolved";
    default:
      return kind || "unknown";
  }
}

export const evidenceKey = (e: APIParameterEvidence): string => `${e.source_id}\u001e${e.revision_id}`;

// ---- Observed/declared correlation of an operation (#431 requirement 2, server/asm_api_inventory_correlation.go) ----

// The tokens the server sends (asm.APICorrelation*). Any other value is kept as raw text and shown as unknown.
export const CORRELATION_BASES = ["base_path_literal", "base_path_template"] as const;
export const CORRELATION_REASONS = ["conflicting_base_path", "ambiguous_template", "candidates_truncated"] as const;
export type APICorrelationBasis = (typeof CORRELATION_BASES)[number];
export type APICorrelationReason = (typeof CORRELATION_REASONS)[number];

// A token of the answer: known (one of the server's tokens) or unknown with the raw text it carried ("" when absent or
// not a string). An unknown token is never mapped to a known one.
export type CorrelationToken<T extends string> = { known: true; value: T } | { known: false; raw: string };

// An operation id named by the correlation. text is the id as sent (rendered as text only); linkable is true only for a
// 64 hex digest, the one form a link to the operation is built from. A malformed id is kept and shown, never dropped.
export interface CorrelationRef {
  text: string;
  linkable: boolean;
}

// APIOperationCorrelation is the parsed server apiOpCorrelation. Each part is read on its own; the server's shapes
// (declared_by + basis on an observed operation, observed_as on a declared one, reason + candidates on an unlinked one)
// are not assumed to be exclusive. unreadable: the field was present but carried no part this view can read.
export interface APIOperationCorrelation {
  declaredBy?: CorrelationRef;
  basis?: CorrelationToken<APICorrelationBasis>;
  observedAs: CorrelationRef[];
  reason?: CorrelationToken<APICorrelationReason>;
  candidates: CorrelationRef[];
  unreadable: boolean;
}

function correlationToken<T extends string>(v: unknown, known: readonly T[]): CorrelationToken<T> {
  if (typeof v === "string" && (known as readonly string[]).includes(v)) return { known: true, value: v as T };
  return { known: false, raw: typeof v === "string" ? v : "" };
}

function correlationRef(v: unknown): CorrelationRef | null {
  if (typeof v !== "string" || v === "") return null;
  return { text: v, linkable: isDigestId(v) };
}

// correlationRefs reads a list of ids; an entry that is not a non-empty string is counted as an unreadable id, never
// silently dropped. A value that is not an array is one unreadable entry.
function correlationRefs(v: unknown): CorrelationRef[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) return [{ text: "(unreadable id list)", linkable: false }];
  return v.map((x) => correlationRef(x) ?? { text: "(unreadable id)", linkable: false });
}

// parseCorrelation reads the correlation field of an operation detail answer (call it only when the field is present).
export function parseCorrelation(v: unknown): APIOperationCorrelation {
  const out: APIOperationCorrelation = { observedAs: [], candidates: [], unreadable: false };
  if (!isObj(v)) return { ...out, unreadable: true };
  if (v.declared_by !== undefined && v.declared_by !== null) {
    out.declaredBy = correlationRef(v.declared_by) ?? { text: "(unreadable id)", linkable: false };
    out.basis = correlationToken(v.basis, CORRELATION_BASES);
  }
  out.observedAs = correlationRefs(v.observed_as);
  if (v.reason !== undefined && v.reason !== null) {
    out.reason = correlationToken(v.reason, CORRELATION_REASONS);
    out.candidates = correlationRefs(v.candidates);
  }
  out.unreadable = !out.declaredBy && out.observedAs.length === 0 && !out.reason;
  return out;
}

export function correlationBasisLabel(t: CorrelationToken<APICorrelationBasis> | undefined): string {
  if (!t?.known) return t?.raw ? `basis unknown (sent as "${t.raw}")` : "basis unknown";
  return t.value === "base_path_literal" ? "base path, literal path" : "base path, path template";
}

const CORRELATION_REASON_LABEL: Record<APICorrelationReason, string> = {
  ambiguous_template: "ambiguous template (several declared templates of one base path match)",
  conflicting_base_path: "conflicting base paths (declared operations of several base paths match)",
  candidates_truncated: "candidates truncated (its authority group is over the correlation bound; no link is made)",
};

export function correlationReasonLabel(t: CorrelationToken<APICorrelationReason>): string {
  if (!t.known) return t.raw ? `reason unknown (sent as "${t.raw}")` : "reason unknown";
  return CORRELATION_REASON_LABEL[t.value];
}

// operationHref links an operation of the API inventory page (?schedule=&operation=), built only from a positive safe
// integer schedule and a 64 hex operation digest, as a URL object (the idHref pattern of lib/asm.ts): no text of a
// response reaches the href. null: render the id as text.
export function operationHref(
  schedule: unknown,
  op: unknown,
): { pathname: string; query: { schedule: string; operation: string } } | null {
  if (!isScheduleId(schedule) || !isDigestId(op)) return null;
  return { pathname: "/system/asm/apis", query: { schedule: String(schedule), operation: op } };
}

// ---- Service -> origin -> operation tree ----

export interface OriginBranch {
  originId: string | null; // null: the operation has no stored origin
  label: string;
  operations: APIOperationRow[];
}

export interface ServiceBranch {
  id: string;
  total: number | null; // the server's operation count of the service; null when the service list did not name it
  loaded: number;
  origins: OriginBranch[];
}

function originBranchLabel(oid: string | null, o: APIOriginRow | undefined): string {
  if (o) return originLabel(o);
  if (oid) return `origin ${oid.slice(0, 12)} (not loaded)`;
  return "origin unknown";
}

// buildServiceTree groups the loaded operations under their service and origin. The services come from the services list
// (with the server's count); an operation whose service is not in the loaded services still shows, with an unknown total.
export function buildServiceTree(
  services: readonly APIServiceRow[],
  operations: readonly APIOperationRow[],
  origins: readonly APIOriginRow[],
): ServiceBranch[] {
  const originById = new Map(origins.map((o) => [o.id, o]));
  const byService = new Map<string, APIOperationRow[]>();
  for (const op of operations) {
    const list = byService.get(op.service_id) ?? [];
    list.push(op);
    byService.set(op.service_id, list);
  }
  const ids: string[] = services.map((s) => s.id);
  for (const id of [...byService.keys()].sort()) if (!ids.includes(id)) ids.push(id);
  const totals = new Map(services.map((s) => [s.id, s.operations]));
  return ids.map((id) => {
    const ops = byService.get(id) ?? [];
    const branches = new Map<string, OriginBranch>();
    for (const op of ops) {
      const oid = op.origin_id ?? null;
      const k = oid ?? "";
      let b = branches.get(k);
      if (!b) {
        const o = oid ? originById.get(oid) : undefined;
        b = {
          originId: oid,
          label: originBranchLabel(oid, o),
          operations: [],
        };
        branches.set(k, b);
      }
      b.operations.push(op);
    }
    const list = [...branches.values()].sort(
      (a, b) => Number(a.originId === null) - Number(b.originId === null) || a.label.localeCompare(b.label),
    );
    for (const b of list)
      b.operations.sort(
        (x, y) =>
          x.safe_path.localeCompare(y.safe_path) || x.method.localeCompare(y.method) || x.id.localeCompare(y.id),
      );
    return { id, total: totals.has(id) ? (totals.get(id) ?? 0) : null, loaded: ops.length, origins: list };
  });
}

// ---- Keyboard tree (WAI-ARIA tree view pattern) over buildServiceTree ----

export type TreeNodeKind = "service" | "origin" | "operation";

// TreeRow is one visible node of the tree, in display order. Keys: s:<service>, o:<service>:<origin or "">, p:<op id>.
export interface TreeRow {
  key: string;
  kind: TreeNodeKind;
  level: 1 | 2 | 3; // aria-level
  parent: string | null;
  posinset: number; // aria-posinset among its siblings (1-based)
  setsize: number; // aria-setsize: the loaded siblings
  expandable: boolean;
  expanded: boolean;
  serviceId: string;
  originId: string | null;
  opId: string | null;
}

export const serviceKey = (svc: string) => `s:${svc}`;
export const originKey = (svc: string, origin: string | null) => `o:${svc}:${origin ?? ""}`;
export const operationKey = (op: string) => `p:${op}`;

// visibleTreeRows flattens the tree to the nodes a reader can reach: a node's children only while it is expanded.
export function visibleTreeRows(tree: readonly ServiceBranch[], expanded: ReadonlySet<string>): TreeRow[] {
  const rows: TreeRow[] = [];
  tree.forEach((svc, i) => {
    const sk = serviceKey(svc.id);
    const sOpen = expanded.has(sk);
    rows.push({
      key: sk,
      kind: "service",
      level: 1,
      parent: null,
      posinset: i + 1,
      setsize: tree.length,
      expandable: true,
      expanded: sOpen,
      serviceId: svc.id,
      originId: null,
      opId: null,
    });
    if (!sOpen) return;
    svc.origins.forEach((o, j) => {
      const ok = originKey(svc.id, o.originId);
      const oOpen = expanded.has(ok);
      rows.push({
        key: ok,
        kind: "origin",
        level: 2,
        parent: sk,
        posinset: j + 1,
        setsize: svc.origins.length,
        expandable: true,
        expanded: oOpen,
        serviceId: svc.id,
        originId: o.originId,
        opId: null,
      });
      if (!oOpen) return;
      o.operations.forEach((op, k) => {
        rows.push({
          key: operationKey(op.id),
          kind: "operation",
          level: 3,
          parent: ok,
          posinset: k + 1,
          setsize: o.operations.length,
          expandable: false,
          expanded: false,
          serviceId: svc.id,
          originId: o.originId,
          opId: op.id,
        });
      });
    });
  });
  return rows;
}

// treeParents maps every node of the tree (expanded or not) to its parent, so a hidden node can be traced to the
// nearest visible ancestor.
export function treeParents(tree: readonly ServiceBranch[]): Map<string, string | null> {
  const m = new Map<string, string | null>();
  for (const svc of tree) {
    const sk = serviceKey(svc.id);
    m.set(sk, null);
    for (const o of svc.origins) {
      const ok = originKey(svc.id, o.originId);
      m.set(ok, sk);
      for (const op of o.operations) m.set(operationKey(op.id), ok);
    }
  }
  return m;
}

// treeFocusKey is the node that holds the tree's single tab stop: the requested one while it is visible, else its
// nearest visible ancestor (a collapsed parent hides it), else the first node; null for an empty tree.
export function treeFocusKey(
  rows: readonly TreeRow[],
  parents: ReadonlyMap<string, string | null>,
  want: string | null,
): string | null {
  if (rows.length === 0) return null;
  const visible = new Set(rows.map((r) => r.key));
  for (let k: string | null | undefined = want; k; k = parents.get(k)) {
    if (visible.has(k)) return k;
  }
  return rows[0].key;
}

export type TreeAction =
  | { kind: "focus"; key: string }
  | { kind: "expand"; key: string }
  | { kind: "collapse"; key: string }
  | { kind: "select"; key: string; opId: string };

// treeKeyAction maps a key press on the focused node to one action (WAI-ARIA APG tree view): Down/Up move, Right expands
// a closed branch or enters an open one, Left collapses an open branch or goes to the parent, Home/End go to the ends,
// Enter/Space toggle a branch or select an operation. Anything else is null, so the browser keeps the key (Tab leaves).
export function treeKeyAction(rows: readonly TreeRow[], focus: string, key: string): TreeAction | null {
  const i = rows.findIndex((r) => r.key === focus);
  if (i < 0) return null;
  const r = rows[i];
  switch (key) {
    case "ArrowDown":
      return i + 1 < rows.length ? { kind: "focus", key: rows[i + 1].key } : null;
    case "ArrowUp":
      return i > 0 ? { kind: "focus", key: rows[i - 1].key } : null;
    case "Home":
      return { kind: "focus", key: rows[0].key };
    case "End":
      return { kind: "focus", key: rows[rows.length - 1].key };
    case "ArrowRight":
      if (!r.expandable) return null;
      if (!r.expanded) return { kind: "expand", key: r.key };
      return rows[i + 1]?.parent === r.key ? { kind: "focus", key: rows[i + 1].key } : null;
    case "ArrowLeft":
      if (r.expandable && r.expanded) return { kind: "collapse", key: r.key };
      return r.parent ? { kind: "focus", key: r.parent } : null;
    case "Enter":
    case " ":
      if (r.kind === "operation" && r.opId) return { kind: "select", key: r.key, opId: r.opId };
      return r.expanded ? { kind: "collapse", key: r.key } : { kind: "expand", key: r.key };
    default:
      return null;
  }
}

// loadedOf says how much of a server count the view holds: "3 of 10 loaded" or "all 3 loaded". A count the server did not
// give is named unknown.
export function loadedOf(loaded: number, total: number | null, more: boolean): string {
  if (total === null) return `${loaded} loaded, total unknown`;
  if (loaded >= total && !more) return `all ${total} loaded`;
  return `${loaded} of ${total} loaded`;
}

// ---- Errors ----

export interface InventoryError {
  kind: "forbidden" | "not_found" | "invalid_cursor" | "unavailable" | "other";
  title: string;
  message: string;
}

// inventoryError maps a failed read (Error with .status from lib/api http) to what the view says. 404 cannot tell an id of
// another schedule from a missing one, by design of the server, so neither does this.
export function inventoryError(e: unknown): InventoryError {
  const status = isObj(e) || e instanceof Error ? (e as { status?: unknown }).status : undefined;
  const msg = e instanceof Error ? e.message : String(e);
  if (status === 403)
    return {
      kind: "forbidden",
      title: "Administrator only",
      message: "The API inventory is readable by administrators only.",
    };
  if (status === 404)
    return {
      kind: "not_found",
      title: "Not found",
      message: "This schedule, or the requested record in it, does not exist or does not belong to this schedule.",
    };
  if (status === 400 && /cursor/i.test(msg))
    return {
      kind: "invalid_cursor",
      title: "Page expired",
      message: "The page cursor was refused. Reload the list from the start.",
    };
  return { kind: "other", title: "The API inventory cannot be read", message: msg };
}

export const UNAVAILABLE_PAGE: InventoryError = {
  kind: "unavailable",
  title: "API inventory unavailable",
  message: "The server answer is not an API inventory page; nothing is shown rather than a guess.",
};

export function scheduleIdParam(raw: string | null | undefined): number {
  if (!raw || !/^[1-9][0-9]{0,15}$/.test(raw)) return 0;
  return Number(raw);
}
