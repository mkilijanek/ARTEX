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
  graph: (schedule: number, sel: { operation?: string; service?: string }) => {
    const extra: Record<string, string> = {};
    if (sel.operation) extra.operation = sel.operation;
    else if (sel.service) extra.service = sel.service;
    return `${BASE(schedule)}/graph.json${query(undefined, extra)}`;
  },
};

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
    evidence_ref: optStr(v.evidence_ref),
    observed_at: str(v.observed_at),
  };
}

export function parseChange(v: Record<string, unknown>): APIRevisionChange | null {
  if (typeof v.id !== "string") return null;
  return { kind: str(v.kind), entity: str(v.entity), id: v.id, parent_id: optStr(v.parent_id) };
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
