// Cross-run change explorer of one schedule (#513, gap 2 of #282). A module of its own, kept out of lib/asm.ts (which
// every route ships through lib/api.ts), so only the explorer page carries it. Free of `@/` imports for `node --test`.
import { type ASMRun, CHANGE_SECTIONS, parseChanges, runIsActive } from "./asm.ts";

// It concatenates the per-run changes.json records the server's diff wrote; it never compares runs itself, so no
// removal or resolution is ever computed here. A removal is shown only when the diff recorded one, and an unverified or
// pending record is labelled as such, never as removed or resolved (ADR 0022 C1).

// The change kinds of the explorer's filter. "inventory" is the inventory reconciliation (shadow IT, possibly
// decommissioned): a comparison with the operator's CSV, not a change between runs.
export const ASM_CHANGE_KINDS = ["added", "removed", "changed", "unverified", "inventory"] as const;
export type ASMChangeKind = (typeof ASM_CHANGE_KINDS)[number];

export const ASM_CHANGE_KIND_LABELS: Record<ASMChangeKind, string> = {
  added: "added",
  removed: "removed",
  changed: "changed",
  unverified: "unverified / pending (not resolved)",
  inventory: "inventory reconciliation",
};

// The kind of every changes.json section the explorer lists. existing_findings is absent on purpose: a finding that is
// still there is not a change.
export const ASM_CHANGE_SECTION_KIND: Record<string, ASMChangeKind> = {
  new_assets: "added",
  opened_ports: "added",
  new_findings: "added",
  removed_assets: "removed",
  closed_ports: "removed",
  resolved_findings: "removed",
  ownership_changes: "changed",
  version_changes: "changed",
  certificate_changes: "changed",
  unverified: "unverified",
  pending_removal: "unverified",
  pending_resolution: "unverified",
  shadow_it_candidates: "inventory",
  possibly_decommissioned: "inventory",
};

// Runs whose changes.json is fetched per "load more" step, and the change rows drawn per "show more" step.
export const ASM_CHANGES_RUNS_PAGE = 10;
export const ASM_CHANGES_ROWS_PAGE = 200;

export interface ASMChangeRecord {
  key: string; // stable and unique across runs: "<run id>:<section>:<index in the section>"
  runId: number;
  section: string; // the changes.json key
  sectionLabel: string;
  kind: ASMChangeKind;
  asset: string; // the asset the record names, "" when it names none
  endpoint: string; // "asset port/proto" for a port record, "" otherwise
  text: string; // the describeItem text of the record
  // concluded is false for a record of a run whose diff is not complete or failed closed (coverage_error): the
  // server records no removal then, and anything it lists is not a concluded state.
  concluded: boolean;
}

// ASMRunChanges is what the explorer knows of one run's changes.json: its records, or why there are none.
export type ASMRunChangesState =
  | "loaded" // read; records may be empty (the diff recorded no change)
  | "unreadable" // fetched but not the changes document (cut at the size cap, or another format)
  | "unavailable" // the fetch failed (not stored, removed by retention, a server error): error holds the reason
  | "not_applicable"; // the run is queued, running or skipped: no diff to read

export interface ASMRunChanges {
  run: ASMRun;
  state: ASMRunChangesState;
  error: string;
  storedTruncated: boolean; // the server's flag that the stored file was cut at its size cap
  initial: boolean;
  complete: boolean; // changes.json's complete flag
  coverageError: string;
  records: ASMChangeRecord[];
}

// runHasNoDiff: a run that writes no changes.json (still active, or skipped before it started).
export function runHasNoDiff(status: string): boolean {
  return runIsActive(status) || status === "skipped_overlap" || status === "skipped_window";
}

function recordAsset(v: unknown): { asset: string; endpoint: string } {
  if (typeof v === "string") return { asset: v, endpoint: "" };
  if (!v || typeof v !== "object" || Array.isArray(v)) return { asset: "", endpoint: "" };
  const o = v as Record<string, unknown>;
  const asset = typeof o.asset === "string" ? o.asset : "";
  const endpoint =
    asset !== "" && typeof o.port === "number" && Number.isInteger(o.port)
      ? `${asset} ${o.port}/${typeof o.proto === "string" ? o.proto : ""}`
      : "";
  return { asset, endpoint };
}

// runChanges reads one run's changes.json into explorer records, through parseChanges. A text that parseChanges refuses
// (a file cut at its size cap, anything that is not the document) is "unreadable", never a run without changes.
export function runChanges(run: ASMRun, text: string, storedTruncated = false): ASMRunChanges {
  const base: ASMRunChanges = {
    run,
    state: "unreadable",
    error: "",
    storedTruncated,
    initial: false,
    complete: false,
    coverageError: "",
    records: [],
  };
  // A file the server cut at its size cap is never read as the run's whole diff, even when the cut text still parses.
  if (storedTruncated) return base;
  const view = parseChanges(text);
  if (!view) return base;
  const doc = JSON.parse(text) as Record<string, unknown>;
  // A section present with another type than a list (or a non-boolean complete flag) is not the server's document:
  // the whole run is unreadable rather than shown without that section.
  if (
    ("complete" in doc && typeof doc.complete !== "boolean") ||
    Object.keys(ASM_CHANGE_SECTION_KIND).some((k) => k in doc && !Array.isArray(doc[k]))
  )
    return base;
  const concluded = view.complete && view.coverageError === "" && run.complete === true;
  const records: ASMChangeRecord[] = [];
  for (const row of view.rows) {
    const kind = ASM_CHANGE_SECTION_KIND[row.key];
    if (!kind) continue;
    const raw = doc[row.key] as unknown[];
    row.items.forEach((text, i) => {
      records.push({
        key: `${run.id}:${row.key}:${i}`,
        runId: run.id,
        section: row.key,
        sectionLabel: row.label,
        kind,
        ...recordAsset(raw[i]),
        text,
        concluded,
      });
    });
  }
  return {
    ...base,
    state: "loaded",
    initial: view.initial,
    complete: view.complete,
    coverageError: view.coverageError,
    records,
  };
}

// runChangesUnavailable is the state of a run whose changes.json could not be fetched, or that writes none. The
// server's 404 "not found" means the file was never stored for the run (it failed before its diff) or the run was
// removed by the schedule's retention since the list was read: either way its changes are unknown, not empty.
export function runChangesUnavailable(run: ASMRun, error: string): ASMRunChanges {
  return {
    run,
    state: runHasNoDiff(run.status) ? "not_applicable" : "unavailable",
    error: /^not found$/i.test(error.trim())
      ? "not stored for this run (it stopped before its diff, or retention removed it)"
      : error,
    storedTruncated: false,
    initial: false,
    complete: false,
    coverageError: "",
    records: [],
  };
}

// aggregateChanges concatenates the records of the loaded runs, newest run first (by id), then in the section order of
// changes.json and the file's order within a section. Runs are never compared with each other.
export function aggregateChanges(runs: readonly ASMRunChanges[]): ASMChangeRecord[] {
  const sorted = [...runs].sort((a, b) => b.run.id - a.run.id);
  const order = new Map(CHANGE_SECTIONS.map(([k], i) => [k, i]));
  const out: ASMChangeRecord[] = [];
  for (const r of sorted) {
    const recs = r.records
      .map((rec, i) => ({ rec, i }))
      .sort((a, b) => (order.get(a.rec.section) ?? 0) - (order.get(b.rec.section) ?? 0) || a.i - b.i);
    for (const { rec } of recs) out.push(rec);
  }
  return out;
}

export interface ASMChangeFilter {
  kind: ASMChangeKind | ""; // "" for every kind
  asset: string; // a case-insensitive part of the asset, endpoint or record text; "" for every record
  fromRun: number; // lowest run id included; 0 for no bound
  toRun: number; // highest run id included; 0 for no bound
}

// filterChanges applies the explorer's filters. The asset text is matched as plain text (never as a pattern).
export function filterChanges(records: readonly ASMChangeRecord[], f: ASMChangeFilter): ASMChangeRecord[] {
  const needle = f.asset.trim().toLowerCase();
  return records.filter(
    (r) =>
      (f.kind === "" || r.kind === f.kind) &&
      (f.fromRun <= 0 || r.runId >= f.fromRun) &&
      (f.toRun <= 0 || r.runId <= f.toRun) &&
      (needle === "" ||
        r.asset.toLowerCase().includes(needle) ||
        r.endpoint.toLowerCase().includes(needle) ||
        r.text.toLowerCase().includes(needle)),
  );
}

// changeStatusLabel is the word the explorer shows next to a record. Only a recorded, concluded removal reads
// "removed" (or "resolved" for a finding); an unverified or pending record says so and is never "resolved".
export function changeStatusLabel(r: Pick<ASMChangeRecord, "kind" | "section" | "concluded">): string {
  if (r.kind === "removed") {
    if (!r.concluded) return "removal recorded by a run that is not complete (not concluded)";
    return r.section === "resolved_findings" ? "resolved" : "removed";
  }
  if (r.kind === "unverified") {
    if (r.section === "pending_removal") return "pending removal (still present, not removed)";
    if (r.section === "pending_resolution") return "pending resolution (still open, not resolved)";
    return "unverified (absence not proven, not resolved)";
  }
  if (r.kind === "inventory")
    return r.section === "possibly_decommissioned" ? "possibly decommissioned (inventory)" : "shadow IT candidate";
  return r.kind;
}

// changesRunsNotice says which runs the explorer has not read: runs beyond the loaded list, and runs of the list whose
// changes.json is not loaded yet. null: every run of the schedule is read.
export function changesRunsNotice(listed: number, listLimit: number, fetched: number): string | null {
  const parts: string[] = [];
  if (fetched < listed) parts.push(`the changes of ${fetched} of the ${listed} newest runs are loaded`);
  if (listed >= listLimit) parts.push(`runs older than the ${listed} newest are not listed here`);
  return parts.length ? `Not every run is read: ${parts.join("; ")}.` : null;
}

// explorerRuns is the run list the explorer reads: only runs of the schedule (another schedule's run is dropped and
// counted), each id once, newest first, at most limit. foreign counts what was dropped, so nothing vanishes silently.
export function explorerRuns(
  list: readonly ASMRun[],
  scheduleId: number,
  limit: number,
): { runs: ASMRun[]; foreign: number } {
  const seen = new Set<number>();
  const runs: ASMRun[] = [];
  let foreign = 0;
  for (const r of list) {
    if (r.schedule_id !== scheduleId) {
      foreign++;
      continue;
    }
    if (seen.has(r.id)) continue;
    seen.add(r.id);
    runs.push(r);
  }
  runs.sort((a, b) => b.id - a.id);
  return { runs: runs.slice(0, limit), foreign };
}

// mergeRunChanges adds a fetched page to what is loaded: a run already loaded (a repeated "load more") or of another
// schedule (an answer that arrived after the schedule was switched) is not added twice or at all. Newest run first.
export function mergeRunChanges(
  prev: readonly ASMRunChanges[],
  page: readonly ASMRunChanges[],
  scheduleId: number,
): ASMRunChanges[] {
  const have = new Set(prev.map((r) => r.run.id));
  const out = [...prev];
  for (const r of page) {
    if (r.run.schedule_id !== scheduleId || have.has(r.run.id)) continue;
    have.add(r.run.id);
    out.push(r);
  }
  return out.sort((a, b) => b.run.id - a.run.id);
}

// changesSummary counts what the loaded runs say: runs whose changes.json was read (possibly with no record), runs
// whose changes are unknown (not fetched, unreadable) and runs without a diff. An empty record list is "no change
// recorded" only when every run with a diff was read; otherwise it is unknown for the others.
export function changesSummary(loaded: readonly ASMRunChanges[]): {
  read: number;
  readEmpty: number;
  unknown: number;
  noDiff: number;
} {
  const s = { read: 0, readEmpty: 0, unknown: 0, noDiff: 0 };
  for (const r of loaded) {
    if (r.state === "loaded") {
      s.read++;
      if (r.records.length === 0) s.readEmpty++;
    } else if (r.state === "not_applicable") s.noDiff++;
    else s.unknown++;
  }
  return s;
}

// changesEmptyText says why no record is listed, keeping "no change recorded" apart from "unknown".
export function changesEmptyText(total: number, s: ReturnType<typeof changesSummary>): string {
  if (total > 0) return "No change record matches the filters.";
  const unknown = s.unknown
    ? ` The changes of ${s.unknown} run${s.unknown === 1 ? "" : "s"} are unknown (changes.json not available or not readable), not zero.`
    : "";
  if (s.read === 0) return `No changes.json was read.${unknown}`;
  return `The ${s.read} run${s.read === 1 ? "" : "s"} read recorded no change.${unknown}`;
}
