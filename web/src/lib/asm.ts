// Pure helpers of the ASM schedules UI (ADR 0018 phase 8, issue #220). Kept free of `@/` alias imports so `node --test`
// can load this file directly. The server (server/asm_api.go, db/asm.go, asm/limits.go) validates everything again; the
// checks here only save a round trip and mirror its hard ceilings for the hints next to the fields.

export interface ASMSchedule {
  id: number;
  name: string;
  enabled: boolean;
  company_id: number | null;
  cron: string;
  timezone: string;
  window_start: string;
  window_end: string;
  scope: unknown;
  scope_allow_private: boolean;
  limits: Record<string, unknown>;
  prompt: string;
  summary_language: string;
  roe_id: string;
  roe_approver: string;
  roe_valid_until: string | null;
  retention_runs: number;
  actions_log_runs: number;
  inventory_name: string;
  inventory_size: number;
  last_slot: string | null;
  created_at: string;
  updated_at: string;
}

export interface ASMRun {
  id: number;
  schedule_id: number;
  task_id: number | null;
  conversation_id: number | null;
  status: string;
  started_at: string;
  finished_at: string | null;
  window_end: string | null;
  complete: boolean;
  owned_prefixes: unknown;
  counters: Record<string, number> | null;
  stop_reason: string;
  out_of_window: boolean;
  out_of_window_by: string;
}

export interface ASMArtifact {
  run_id: number;
  name: string;
  sha256: string;
  size: number;
  truncated: boolean;
  created_at: string;
}

// The stored files of a run (db.ASMArtifactNames), in the order the ADR lists them. baseline.json is a download-only view.
// coverage.json (#379) is the run's coverage manifest; a run created before coverage support has none.
export const ASM_ARTIFACT_NAMES = [
  "actions.log",
  "assets.json",
  "findings.json",
  "changes.json",
  "summary.md",
  "coverage.json",
] as const;
export type ASMArtifactName = (typeof ASM_ARTIFACT_NAMES)[number];

// Preview cap: the artifacts can be 16 to 32 MiB, the browser shows the first part only and offers the download.
export const ASM_PREVIEW_MAX_CHARS = 200_000;

// Ceilings of asm/limits.go, shown as hints. The server stays the authority.
export const ASM_LIMIT_CEILINGS = {
  rps_per_host: 10,
  rps_global: 100,
  max_conns_per_host: 4,
  top_ports: 1000,
  run_max_tool_calls: 20000,
  run_max_tokens: 10_000_000,
  consecutive_5xx: 10,
  latency_factor_min: 2,
  latency_factor_max: 20,
  waf_block_count: 10,
} as const;

export const ASM_SCOPE_TEMPLATE = `seed_domains:
  - example.com
owned_cidrs: []
owned_asns: []
exclusions:
  domains: []
  cidrs: []
  ips: []
`;

export interface ASMForm {
  name: string;
  cron: string;
  timezone: string;
  windowStart: string;
  windowEnd: string;
  scope: string;
  scopeAllowPrivate: boolean;
  rpsPerHost: string;
  rpsGlobal: string;
  maxConnsPerHost: string;
  topPorts: string;
  runMaxToolCalls: string;
  runMaxTokens: string;
  userAgent: string;
  stop5xx: string;
  stopLatencyFactor: string;
  stopWafStatuses: string;
  stopWafCount: string;
  prompt: string;
  summaryLanguage: string;
  roeId: string;
  roeApprover: string;
  roeValidUntil: string; // yyyy-mm-dd, "" for none
  retentionRuns: string;
  actionsLogRuns: string;
}

export function emptyForm(): ASMForm {
  return {
    name: "",
    cron: "0 2 * * *",
    timezone: "UTC",
    windowStart: "01:00",
    windowEnd: "05:00",
    scope: ASM_SCOPE_TEMPLATE,
    scopeAllowPrivate: false,
    rpsPerHost: "2",
    rpsGlobal: "20",
    maxConnsPerHost: "2",
    topPorts: "1000",
    runMaxToolCalls: "3000",
    runMaxTokens: "2000000",
    userAgent: "ASM-agent/1.0 (+security@example.com)",
    stop5xx: "3",
    stopLatencyFactor: "5",
    stopWafStatuses: "403, 429",
    stopWafCount: "3",
    prompt: "",
    summaryLanguage: "en",
    roeId: "",
    roeApprover: "",
    roeValidUntil: "",
    retentionRuns: "10",
    actionsLogRuns: "3",
  };
}

function numStr(v: unknown, fallback: string): string {
  return typeof v === "number" && Number.isFinite(v) ? String(v) : fallback;
}

// scopeText renders a stored scope for the editor. The server keeps the canonical JSON of the parsed scope, which is
// valid YAML, so it can go back unchanged.
export function scopeText(scope: unknown): string {
  if (typeof scope === "string") return scope;
  if (scope === null || scope === undefined) return ASM_SCOPE_TEMPLATE;
  return JSON.stringify(scope, null, 2);
}

// formatWhen shows an instant of the API (RFC 3339) in the schedule's own IANA timezone, the one its cron and run window
// use, and names the zone: "2026-12-09 13:00:00 (Europe/Warsaw)". Without a usable zone it shows UTC and says so, never the
// browser's local time, so a run's times and the schedule's window read in one zone. The stored instant is not changed.
export function formatWhen(iso: string | null | undefined, timezone?: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const render = (zone: string): string => {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone: zone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    }).formatToParts(d);
    const p = (t: string) => parts.find((x) => x.type === t)?.value ?? "";
    return `${p("year")}-${p("month")}-${p("day")} ${p("hour")}:${p("minute")}:${p("second")} (${zone})`;
  };
  const zone = (timezone ?? "").trim();
  if (zone !== "" && zone.toLowerCase() !== "local") {
    try {
      return render(zone);
    } catch {
      // An unknown zone name: fall back to UTC, named.
    }
  }
  return render("UTC");
}

// dateInput turns an RFC 3339 instant into the yyyy-mm-dd of a date input (UTC day).
export function dateInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(iso);
  return m ? m[1] : "";
}

export function formFromSchedule(s: ASMSchedule): ASMForm {
  const d = emptyForm();
  const l = (s.limits ?? {}) as Record<string, unknown>;
  const stop = (l.stop ?? {}) as Record<string, unknown>;
  const statuses = Array.isArray(stop.waf_block_statuses)
    ? (stop.waf_block_statuses as unknown[]).join(", ")
    : d.stopWafStatuses;
  return {
    name: s.name,
    cron: s.cron,
    timezone: s.timezone,
    windowStart: s.window_start,
    windowEnd: s.window_end,
    scope: scopeText(s.scope),
    scopeAllowPrivate: s.scope_allow_private,
    rpsPerHost: numStr(l.rps_per_host, d.rpsPerHost),
    rpsGlobal: numStr(l.rps_global, d.rpsGlobal),
    maxConnsPerHost: numStr(l.max_conns_per_host, d.maxConnsPerHost),
    topPorts: numStr(l.top_ports, d.topPorts),
    runMaxToolCalls: numStr(l.run_max_tool_calls, d.runMaxToolCalls),
    runMaxTokens: numStr(l.run_max_tokens, d.runMaxTokens),
    userAgent: typeof l.user_agent === "string" ? l.user_agent : d.userAgent,
    stop5xx: numStr(stop.consecutive_5xx, d.stop5xx),
    stopLatencyFactor: numStr(stop.latency_factor, d.stopLatencyFactor),
    stopWafStatuses: statuses,
    stopWafCount: numStr(stop.waf_block_count, d.stopWafCount),
    prompt: s.prompt ?? "",
    summaryLanguage: s.summary_language,
    roeId: s.roe_id,
    roeApprover: s.roe_approver,
    roeValidUntil: dateInput(s.roe_valid_until),
    retentionRuns: String(s.retention_runs),
    actionsLogRuns: String(s.actions_log_runs),
  };
}

function parseNum(text: string): number | null {
  const t = text.trim();
  if (!/^\d+(\.\d+)?$/.test(t)) return null;
  return Number(t);
}

function parseIntStrict(text: string): number | null {
  const t = text.trim();
  return /^\d+$/.test(t) ? Number(t) : null;
}

// parseStatuses reads "403, 429" into HTTP statuses; null when an entry is not one.
export function parseStatuses(text: string): number[] | null {
  const parts = text
    .split(/[\s,;]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0 || parts.length > 16) return null;
  const out: number[] = [];
  for (const p of parts) {
    const n = parseIntStrict(p);
    if (n === null || n < 100 || n > 599) return null;
    out.push(n);
  }
  return out;
}

const CLOCK_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

// validateForm returns the problems found on the client; an empty list means the form may be sent.
export function validateForm(f: ASMForm): string[] {
  const p: string[] = [];
  const C = ASM_LIMIT_CEILINGS;
  if (f.name.trim() === "") p.push("Name is required.");
  if (f.cron.trim().split(/\s+/).filter(Boolean).length !== 5)
    p.push("Cron needs 5 fields (minute hour day-of-month month day-of-week).");
  if (f.timezone.trim() === "" || f.timezone.trim().toLowerCase() === "local")
    p.push("Timezone must be an IANA name such as Europe/Warsaw or UTC.");
  if (!CLOCK_RE.test(f.windowStart.trim()) || !CLOCK_RE.test(f.windowEnd.trim()))
    p.push("Window start and end are HH:MM times.");
  else if (f.windowStart.trim() === f.windowEnd.trim()) p.push("Window start and end must differ.");
  if (f.scope.trim() === "") p.push("Scope is required.");
  const inRange = (label: string, text: string, max: number, int: boolean) => {
    const n = int ? parseIntStrict(text) : parseNum(text);
    if (n === null || n <= 0 || n > max) p.push(`${label}: a ${int ? "whole " : ""}number above 0 and up to ${max}.`);
  };
  inRange("Requests per second per host", f.rpsPerHost, C.rps_per_host, false);
  inRange("Requests per second, global", f.rpsGlobal, C.rps_global, false);
  const perHost = parseNum(f.rpsPerHost);
  const global = parseNum(f.rpsGlobal);
  if (perHost !== null && global !== null && perHost > global)
    p.push("Requests per second per host cannot exceed the global rate.");
  inRange("Connections per host", f.maxConnsPerHost, C.max_conns_per_host, true);
  inRange("Top ports", f.topPorts, C.top_ports, true);
  inRange("Tool calls per run", f.runMaxToolCalls, C.run_max_tool_calls, true);
  inRange("Tokens per run", f.runMaxTokens, C.run_max_tokens, true);
  inRange("Stop after consecutive 5xx", f.stop5xx, C.consecutive_5xx, true);
  inRange("WAF block count", f.stopWafCount, C.waf_block_count, true);
  const lf = parseNum(f.stopLatencyFactor);
  if (lf === null || lf < C.latency_factor_min || lf > C.latency_factor_max) {
    p.push(`Latency factor: a number from ${C.latency_factor_min} to ${C.latency_factor_max}.`);
  }
  if (parseStatuses(f.stopWafStatuses) === null) p.push("WAF block statuses: 1 to 16 HTTP statuses, comma separated.");
  const ua = f.userAgent.trim();
  if (ua === "" || !(ua.includes("@") || /https?:\/\//.test(ua)))
    p.push("User agent must contain a contact (an e-mail or an http(s) URL).");
  if (!/^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$/.test(f.summaryLanguage.trim()))
    p.push("Summary language is a language tag such as en or pl.");
  const keep = parseIntStrict(f.retentionRuns);
  if (keep === null || keep < 1 || keep > 1000) p.push("Retention: keep 1 to 1000 runs.");
  const logs = parseIntStrict(f.actionsLogRuns);
  if (logs === null) p.push("Actions log retention is a whole number.");
  else if (keep !== null && logs > keep) p.push("Actions log retention cannot exceed the number of runs kept.");
  if (f.roeValidUntil !== "" && !/^\d{4}-\d{2}-\d{2}$/.test(f.roeValidUntil))
    p.push("Authorisation valid-until is a date.");
  return p;
}

// authorizationGaps lists what keeps a run from starting (server/asm_run.go asmAuthorization: RoE id, approver and a
// valid-until in the future). Used to warn on the row, never to decide: the server is the gate.
export function authorizationGaps(
  s: Pick<ASMSchedule, "roe_id" | "roe_approver" | "roe_valid_until">,
  now: Date = new Date(),
): string[] {
  const gaps: string[] = [];
  if (s.roe_id.trim() === "") gaps.push("no RoE id");
  if (s.roe_approver.trim() === "") gaps.push("no approver");
  if (!s.roe_valid_until) gaps.push("no valid-until date");
  else if (Date.parse(s.roe_valid_until) <= now.getTime()) gaps.push("authorisation expired");
  return gaps;
}

// formToPayload builds the body of POST and PATCH /api/asm/schedules. The scope goes as a string (scope.yaml). The
// valid-until is sent as the end of that UTC day, so the date the operator picked is the last day a run may start.
// wordlist and wordlist_max are never sent (passive discovery only, ADR 0018 question 13).
export function formToPayload(f: ASMForm): Record<string, unknown> {
  const statuses = parseStatuses(f.stopWafStatuses) ?? [];
  const body: Record<string, unknown> = {
    name: f.name.trim(),
    cron: f.cron.trim().split(/\s+/).join(" "),
    timezone: f.timezone.trim(),
    window_start: f.windowStart.trim(),
    window_end: f.windowEnd.trim(),
    scope: f.scope,
    scope_allow_private: f.scopeAllowPrivate,
    limits: {
      rps_per_host: Number(f.rpsPerHost),
      rps_global: Number(f.rpsGlobal),
      max_conns_per_host: Number(f.maxConnsPerHost),
      user_agent: f.userAgent.trim(),
      top_ports: Number(f.topPorts),
      run_max_tool_calls: Number(f.runMaxToolCalls),
      run_max_tokens: Number(f.runMaxTokens),
      stop: {
        consecutive_5xx: Number(f.stop5xx),
        latency_factor: Number(f.stopLatencyFactor),
        waf_block_statuses: statuses,
        waf_block_count: Number(f.stopWafCount),
      },
    },
    prompt: f.prompt,
    summary_language: f.summaryLanguage.trim(),
    roe_id: f.roeId.trim(),
    roe_approver: f.roeApprover.trim(),
    retention_runs: Number(f.retentionRuns),
    actions_log_runs: Number(f.actionsLogRuns),
  };
  if (f.roeValidUntil !== "") body.roe_valid_until = `${f.roeValidUntil}T23:59:59Z`;
  return body;
}

// EnableFailure classifies the answer to an enable request. The server answers 409 while the scheduler is absent from
// the build (asmSchedulerAvailable, phases 3 to 6); that is not an error of the operator and the UI says so.
export interface EnableFailure {
  kind: "scheduler_unavailable" | "authorization" | "other";
  message: string;
}

export function enableFailure(message: string): EnableFailure {
  if (/scheduler/i.test(message) && /(not available|unavailable|cannot be enabled)/i.test(message)) {
    return {
      kind: "scheduler_unavailable",
      message:
        "The ASM scheduler is not available in this server build, so the schedule stays disabled. You can still run it by hand.",
    };
  }
  // The server refuses to enable a schedule whose RoE id, approver or valid-until is missing or past (409); the reason
  // stays on screen next to the row, since a toast would fade before the operator reads which field is missing.
  if (/without authori[sz]ation/i.test(message)) return { kind: "authorization", message };
  return { kind: "other", message };
}

// deleteWarning says what the delete confirmation has to warn about: an active run (the server refuses with 409 and
// its id) and that the delete takes every run and stored file with it, the baseline of the next run included.
export function deleteWarning(lastRunStatus: string | null | undefined): { blocked: boolean; text: string } {
  const text =
    "Deleting removes the schedule, its inventory, all its runs and their stored files (assets, findings, changes, " +
    "summary, actions log), including the baseline the next run would compare with. This cannot be undone.";
  if (lastRunStatus && runIsActive(lastRunStatus)) {
    return {
      blocked: true,
      text: "The schedule has an active run, so it cannot be deleted until that run ends. " + text,
    };
  }
  return { blocked: false, text };
}

// StartRunResult is the answer to POST /api/asm/schedules/{id}/runs, which carries more than the generic error text.
export type StartRunResult =
  | { ok: true; run: ASMRun }
  | { ok: false; status: number; error: string; needsConfirmation: boolean; activeRunId: number | null };

export function parseStartRun(status: number, body: unknown): StartRunResult {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  if (status >= 200 && status < 300) return { ok: true, run: b as unknown as ASMRun };
  return {
    ok: false,
    status,
    error: typeof b.error === "string" && b.error.trim() ? b.error.trim() : `HTTP ${status}`,
    needsConfirmation: b.needs_confirmation === "confirm_out_of_window",
    activeRunId: typeof b.active_run_id === "number" ? b.active_run_id : null,
  };
}

export type RunTone = "ok" | "warn" | "bad" | "info" | "muted";

const RUN_STATUS: Record<string, { label: string; tone: RunTone }> = {
  queued: { label: "Queued", tone: "info" },
  running: { label: "Running", tone: "info" },
  complete: { label: "Complete", tone: "ok" },
  partial: { label: "Partial", tone: "warn" },
  failed: { label: "Failed", tone: "bad" },
  skipped_overlap: { label: "Skipped (overlap)", tone: "muted" },
  skipped_window: { label: "Skipped (window)", tone: "muted" },
};

export function runStatus(status: string): { label: string; tone: RunTone } {
  return RUN_STATUS[status] ?? { label: status || "Unknown", tone: "muted" };
}

export function runIsActive(status: string): boolean {
  return status === "queued" || status === "running";
}

const COUNTER_LABELS: Record<string, string> = {
  tool_calls: "Tool calls",
  active_probes: "Active probes",
  refusals: "Refusals",
  // Tool calls cut by the run's end (window close, operator stop, token budget); the second counts those of them that
  // never started. Both are written by the server since #334/#335.
  interrupted: "Interrupted tool calls",
  interrupted_not_started: "Interrupted before start",
  // Hosts whose port scan stopped early as FILTERED (no answer on the first ports), so only partly scanned (#336).
  filtered_hosts: "Filtered hosts (partial port scan)",
  llm_calls: "LLM calls",
  input_tokens: "Input tokens",
  output_tokens: "Output tokens",
  cache_read_tokens: "Cached input tokens",
  cache_write_tokens: "Cache write tokens",
  assets: "Assets",
  findings: "Findings",
  seed_domains: "Seed domains",
  owned_asns: "Owned ASNs",
  frozen_prefixes: "Frozen prefixes",
  asn_freeze_failed: "ASN freeze failures",
  discovery_ok: "Discovery ran",
};

// runCounters turns the counters object of a run into label and value rows. Known keys come first in a stable order,
// keys of the form asn_frozen_<n> are folded away, anything else is shown under its own name.
export function runCounters(counters: Record<string, number> | null | undefined): { label: string; value: number }[] {
  if (!counters || typeof counters !== "object") return [];
  const rows: { label: string; value: number }[] = [];
  const seen = new Set<string>();
  for (const key of Object.keys(COUNTER_LABELS)) {
    const v = counters[key];
    if (typeof v === "number") {
      rows.push({ label: COUNTER_LABELS[key], value: v });
      seen.add(key);
    }
  }
  for (const key of Object.keys(counters).sort()) {
    const v = counters[key];
    if (seen.has(key) || typeof v !== "number" || /^asn_frozen_\d+$/.test(key)) continue;
    rows.push({ label: key.replace(/_/g, " "), value: v });
  }
  return rows;
}

// outOfWindowLabel states a confirmed run outside the window and who confirmed it; "" for an ordinary run.
export function outOfWindowLabel(run: Pick<ASMRun, "out_of_window" | "out_of_window_by">): string {
  if (!run.out_of_window) return "";
  return run.out_of_window_by
    ? `Outside the run window, confirmed by ${run.out_of_window_by}`
    : "Outside the run window";
}

// runDuration is a short "1h 02m" text for a finished run, "" while it has no end.
export function runDuration(run: Pick<ASMRun, "started_at" | "finished_at">): string {
  if (!run.finished_at) return "";
  const ms = Date.parse(run.finished_at) - Date.parse(run.started_at);
  if (!Number.isFinite(ms) || ms < 0) return "";
  const s = Math.round(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m > 0) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${s}s`;
}

// ---- Run overview of a schedule: the last complete baseline and the latest run, kept apart (#282) ----

// ASM_RUNS_LIST_LIMIT is how many runs the schedule view loads (api.asmRuns, newest first by id).
export const ASM_RUNS_LIST_LIMIT = 50;

export interface RunOverview {
  latest: ASMRun | null; // the newest run, whatever its status
  lastComplete: ASMRun | null; // the newest run that is a complete baseline (ASMRun.complete, not the status)
  latestIsBaseline: boolean; // latest and lastComplete are the same run
  loaded: number; // how many runs the overview looked at
  // noBaseline says why there is no lastComplete, bounded by what was loaded: never "no complete run" when older runs
  // may exist beyond the list.
  noBaseline: string;
}

// idHref is a link to pathname with ?param=id, built only from a positive safe integer id (a run, a task), as a URL
// object, so no text of a response can reach the href as markup or as another URL part. null: render the id as text.
export function idHref(
  pathname: string,
  param: string,
  id: unknown,
): { pathname: string; query: Record<string, string> } | null {
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) return null;
  return { pathname, query: { [param]: String(id) } };
}

// runOverview reads the loaded runs (newest first; sorted again by id here). A partial, failed or skipped run is never
// a baseline, and a run that is not complete concludes no absence and resolves nothing.
export function runOverview(runs: readonly ASMRun[], limit: number = ASM_RUNS_LIST_LIMIT): RunOverview {
  const sorted = [...runs].sort((a, b) => b.id - a.id);
  const latest = sorted[0] ?? null;
  const lastComplete = sorted.find((r) => r.complete === true) ?? null;
  let noBaseline = "";
  if (!lastComplete) {
    if (sorted.length === 0) noBaseline = "No run yet.";
    else if (sorted.length >= limit)
      noBaseline = `None in the last ${sorted.length} runs; older runs are not loaded here.`;
    else noBaseline = `None of the ${sorted.length} run${sorted.length === 1 ? "" : "s"} of this schedule.`;
  }
  return {
    latest,
    lastComplete,
    latestIsBaseline: latest !== null && lastComplete !== null && latest.id === lastComplete.id,
    loaded: sorted.length,
    noBaseline,
  };
}

// ageText says how long ago an instant was, against now: "3 days ago", "5 hours ago", "12 minutes ago", "just now". An
// unreadable or missing instant is "time unknown"; an instant after now (clock skew) is "in the future", never negative.
export function ageText(iso: string | null | undefined, now: number): string {
  if (!iso) return "time unknown";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "time unknown";
  const ms = now - t;
  if (ms < 0) return "in the future (clock skew)";
  const min = Math.floor(ms / 60_000);
  if (min < 1) return "just now";
  const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"} ago`;
  if (min < 60) return plural(min, "minute");
  const h = Math.floor(min / 60);
  if (h < 48) return plural(h, "hour");
  return plural(Math.floor(h / 24), "day");
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export interface ASMChangeRow {
  key: string;
  label: string;
  items: string[];
}

export interface ASMChangesView {
  initial: boolean;
  complete: boolean;
  // coverageError is changes.json's coverage_error (#381): "coverage_missing" when a run created with coverage support
  // had no usable coverage manifest and failed closed; empty otherwise (and for every run before coverage support).
  coverageError: string;
  rows: ASMChangeRow[];
}

const CHANGE_SECTIONS: [string, string][] = [
  ["new_assets", "New assets"],
  ["removed_assets", "Removed assets"],
  ["pending_removal", "Pending removal"],
  ["ownership_changes", "Ownership changes"],
  ["opened_ports", "Opened ports"],
  ["closed_ports", "Closed ports"],
  ["version_changes", "Version changes"],
  ["certificate_changes", "Certificate changes"],
  ["new_findings", "New findings"],
  ["existing_findings", "Existing findings"],
  ["resolved_findings", "Resolved findings"],
  ["pending_resolution", "Pending resolution"],
  ["shadow_it_candidates", "Shadow IT candidates"],
  ["possibly_decommissioned", "Possibly decommissioned"],
  ["unverified", "Unverified absences (carried over, not changes)"],
];

function describeItem(v: unknown): string {
  if (typeof v === "string") return v;
  if (!v || typeof v !== "object") return String(v);
  const o = v as Record<string, unknown>;
  if (typeof o.severity === "string" && typeof o.title === "string") {
    return `[${o.severity}] ${o.title}${typeof o.asset === "string" ? ` (${o.asset})` : ""}`;
  }
  if (typeof o.kind === "string" && typeof o.reason === "string") {
    // An unverified absence (#381): the fact, then why its absence was not proven.
    const port = typeof o.port === "number" ? ` ${o.port}/${String(o.proto ?? "")}` : "";
    const finding = typeof o.finding_id === "string" ? ` finding ${o.finding_id.slice(0, 12)}` : "";
    return `${o.kind} ${String(o.asset)}${port}${finding}: ${String(o.status ?? "")} ${o.reason}`;
  }
  if (typeof o.missed_runs === "number" && typeof o.id === "string") {
    // A finding pending resolution (#468): qualifying misses below the threshold.
    return `${String(o.asset)} finding ${o.id.slice(0, 12)} (missed ${o.missed_runs} runs)`;
  }
  if (typeof o.missed_runs === "number") return `${String(o.asset)} (missed ${o.missed_runs} runs)`;
  if ("from" in o && "to" in o) {
    const where = [o.asset, o.field].filter((x) => typeof x === "string" && x).join(" ");
    return `${where}: ${String(o.from)} -> ${String(o.to)}`;
  }
  return Object.entries(o)
    .map(([k, x]) => `${k}=${typeof x === "object" ? JSON.stringify(x) : String(x)}`)
    .join(" ");
}

// parseChanges reads the text of changes.json for the rendered view (new, removed, resolved and the rest). It returns
// null when the text is not the document, for example a truncated file; the caller then shows the raw text.
export function parseChanges(text: string): ASMChangesView | null {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const o = doc as Record<string, unknown>;
  const rows: ASMChangeRow[] = [];
  for (const [key, label] of CHANGE_SECTIONS) {
    const list = o[key];
    if (Array.isArray(list)) rows.push({ key, label, items: list.map(describeItem) });
  }
  if (rows.length === 0) return null;
  const coverageError = typeof o.coverage_error === "string" ? o.coverage_error : "";
  return { initial: o.initial === true, complete: o.complete === true, coverageError, rows };
}

// ---- Cross-run change explorer of one schedule (#513, gap 2 of #282) ----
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
  const view = parseChanges(text);
  if (!view) return base;
  const doc = JSON.parse(text) as Record<string, unknown>;
  const concluded = view.complete && view.coverageError === "" && run.complete === true;
  const records: ASMChangeRecord[] = [];
  for (const row of view.rows) {
    const kind = ASM_CHANGE_SECTION_KIND[row.key];
    if (!kind) continue;
    const raw = doc[row.key] as unknown[];
    row.items.forEach((text, i) => {
      records.push({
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

// runChangesUnavailable is the state of a run whose changes.json could not be fetched, or that writes none.
export function runChangesUnavailable(run: ASMRun, error: string): ASMRunChanges {
  return {
    run,
    state: runHasNoDiff(run.status) ? "not_applicable" : "unavailable",
    error,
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

// The coverage outcomes in the server's precedence order (asm.CoverageOutcomes), the fixed order of every count list.
export const ASM_COVERAGE_OUTCOMES = [
  "failed",
  "timeout",
  "interrupted",
  "budget_exhausted",
  "out_of_scope",
  "partial",
  "ok",
  "empty",
  "not_run",
] as const;

export interface ASMOutcomeCount {
  outcome: string;
  count: number;
}

export interface ASMCoverageView {
  version: number;
  // available is false when the run's coverage manifest could not be read: there are no counts then, never zeros.
  available: boolean;
  coverageError: string;
  entriesTotal: number;
  attemptsRetained: number;
  attemptsTruncated: number;
  // truncated: the entries list was cut at the file's cap; the counts below are still exact.
  truncated: boolean;
  entriesOmitted: number;
  totals: ASMOutcomeCount[];
  checks: { check: string; counts: ASMOutcomeCount[] }[];
  // The (check, target) entries the file lists (all of them unless truncated), in the file's order (check, then target).
  entries: ASMCoverageEntry[];
  // Entries of the list that are not an entry object with a string check and target: counted, never guessed.
  entriesUnreadable: number;
}

// One attempt of an entry (asm.CoverageAttempt).
export interface ASMCoverageAttempt {
  seq: number | null;
  outcome: string;
  detail: string;
}

// One (check, target) entry of coverage.json (asm.CoverageEntry): its effective outcome, detail token, opaque evidence
// reference, whether any attempt observed something, and the retained attempts (attemptsTruncated more were not kept).
export interface ASMCoverageEntry {
  check: string;
  target: string;
  outcome: string;
  detail: string;
  evidence: string;
  observed: boolean;
  attempts: ASMCoverageAttempt[];
  attemptsTruncated: number;
}

function outcomeCounts(v: unknown): ASMOutcomeCount[] | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const out: ASMOutcomeCount[] = [];
  for (const outcome of ASM_COVERAGE_OUTCOMES) {
    const n = o[outcome];
    if (n === undefined) continue;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0) return null;
    if (n > 0) out.push({ outcome, count: n });
  }
  return out;
}

function count(v: unknown): number | null {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null;
}

// parseCoverage reads the text of coverage.json (schema asm-coverage/1) for the rendered coverage summary: the counts
// per effective outcome, overall and per check. It returns null when the text is not that document; the caller then
// shows the raw text.
export function parseCoverage(text: string): ASMCoverageView | null {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const o = doc as Record<string, unknown>;
  if (o.schema !== "asm-coverage/1" || typeof o.available !== "boolean") return null;
  const version = count(o.coverage_version);
  const entriesTotal = count(o.entries_total);
  const attemptsRetained = count(o.attempts_retained);
  const attemptsTruncated = count(o.attempts_truncated);
  const entriesOmitted = count(o.entries_omitted);
  if (
    version === null ||
    entriesTotal === null ||
    attemptsRetained === null ||
    attemptsTruncated === null ||
    entriesOmitted === null
  ) {
    return null;
  }
  const view: ASMCoverageView = {
    version,
    available: o.available,
    coverageError: typeof o.coverage_error === "string" ? o.coverage_error : "",
    entriesTotal,
    attemptsRetained,
    attemptsTruncated,
    truncated: o.truncated === true,
    entriesOmitted,
    totals: [],
    checks: [],
    entries: [],
    entriesUnreadable: 0,
  };
  if (!view.available) return view;
  const totals = outcomeCounts(o.totals);
  if (!totals || !Array.isArray(o.checks)) return null;
  view.totals = totals;
  for (const c of o.checks) {
    if (!c || typeof c !== "object") return null;
    const r = c as Record<string, unknown>;
    const counts = outcomeCounts(r.totals);
    if (typeof r.check !== "string" || !counts) return null;
    view.checks.push({ check: r.check, counts });
  }
  if (o.entries !== undefined && !Array.isArray(o.entries)) return null;
  for (const e of (o.entries as unknown[] | undefined) ?? []) {
    const entry = parseCoverageEntry(e);
    if (entry) view.entries.push(entry);
    else view.entriesUnreadable++;
  }
  return view;
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");

function parseCoverageEntry(v: unknown): ASMCoverageEntry | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const e = v as Record<string, unknown>;
  if (typeof e.check !== "string" || typeof e.target !== "string") return null;
  const attempts: ASMCoverageAttempt[] = [];
  if (Array.isArray(e.attempts)) {
    for (const a of e.attempts) {
      if (!a || typeof a !== "object" || Array.isArray(a)) continue;
      const r = a as Record<string, unknown>;
      attempts.push({ seq: count(r.seq), outcome: str(r.outcome), detail: str(r.detail) });
    }
  }
  return {
    check: e.check,
    target: e.target,
    outcome: str(e.outcome),
    detail: str(e.detail),
    evidence: str(e.evidence),
    observed: e.observed === true,
    attempts,
    attemptsTruncated: count(e.attempts_truncated) ?? 0,
  };
}

// ---- Coverage entries for analysts (#282 on coverage.json of #379/#444) ----

// isCoverageOutcome: one of the nine outcomes of asm.CoverageOutcomes. Any other value is never mapped to one of them.
export const isCoverageOutcome = (v: string): boolean => (ASM_COVERAGE_OUTCOMES as readonly string[]).includes(v);

// coverageOutcomeLabel: a known outcome as is, anything else "unknown <token>".
export function coverageOutcomeLabel(outcome: string): string {
  return isCoverageOutcome(outcome) ? outcome : `unknown ${outcome || "(none)"}`;
}

// The grammar of a coverage detail token (asm validCoverageDetail): A-Z, a-z, 0-9, '_', '.', ':', '-', at most 64 bytes.
// Details are fixed tokens of the checks (no closed list); a value outside the grammar is shown as unknown.
const COVERAGE_DETAIL_RE = /^[A-Za-z0-9_.:-]{1,64}$/;

// coverageDetailLabel: "-" for no detail, a token as is, anything else "unknown <text>".
export function coverageDetailLabel(detail: string): string {
  if (detail === "") return "-";
  return COVERAGE_DETAIL_RE.test(detail) ? detail : `unknown ${detail}`;
}

// The outcome filter value of the unknown group (not a server token: it has a space).
export const COVERAGE_UNKNOWN_OUTCOME = "unknown outcome";

export interface CoverageEntryFilter {
  check: string; // "" for every check
  outcome: string; // "" for every outcome; COVERAGE_UNKNOWN_OUTCOME for the outcomes outside the nine
}

export function filterCoverageEntries(
  entries: readonly ASMCoverageEntry[],
  f: CoverageEntryFilter,
): ASMCoverageEntry[] {
  return entries.filter(
    (e) =>
      (f.check === "" || e.check === f.check) &&
      (f.outcome === "" ||
        (f.outcome === COVERAGE_UNKNOWN_OUTCOME ? !isCoverageOutcome(e.outcome) : e.outcome === f.outcome)),
  );
}

export interface CoverageEntryGroup {
  outcome: string; // a known outcome, or COVERAGE_UNKNOWN_OUTCOME
  label: string;
  entries: ASMCoverageEntry[];
  total: number; // entries of the group before the display bound
}

// groupCoverageEntries groups entries by effective outcome in the server's precedence order, then one group of every
// unknown outcome; within a group the file's order is kept. limit bounds the entries drawn over all groups (in group
// order); total keeps each group's full count, so the view can say how many are not drawn.
export function groupCoverageEntries(entries: readonly ASMCoverageEntry[], limit = Infinity): CoverageEntryGroup[] {
  const by = new Map<string, ASMCoverageEntry[]>();
  for (const e of entries) {
    const k = isCoverageOutcome(e.outcome) ? e.outcome : COVERAGE_UNKNOWN_OUTCOME;
    const list = by.get(k);
    if (list) list.push(e);
    else by.set(k, [e]);
  }
  let left = Math.max(0, limit);
  const out: CoverageEntryGroup[] = [];
  for (const k of [...ASM_COVERAGE_OUTCOMES, COVERAGE_UNKNOWN_OUTCOME]) {
    const list = by.get(k);
    if (!list) continue;
    const shown = list.slice(0, left);
    left -= shown.length;
    out.push({
      outcome: k,
      label: k === COVERAGE_UNKNOWN_OUTCOME ? "unknown outcomes" : k,
      entries: shown,
      total: list.length,
    });
  }
  return out;
}

// coverageChecks lists the checks of the entries, sorted, once each (the check filter's options).
export function coverageChecks(entries: readonly ASMCoverageEntry[]): string[] {
  return [...new Set(entries.map((e) => e.check))].sort();
}

// The entries drawn at first, and added by each "show more".
export const ASM_COVERAGE_ENTRIES_PAGE = 200;

// coverageEntriesNotice says what the list does not show: entries the file left out at its size cap (entries_omitted,
// the totals stay exact), entries that could not be read, and entries past the display bound. null: nothing missing.
export function coverageEntriesNotice(view: ASMCoverageView, shown: number, matching: number): string | null {
  const parts: string[] = [];
  if (view.truncated)
    parts.push(
      `the file lists ${view.entries.length + view.entriesUnreadable} of ${view.entriesTotal} entries: ${view.entriesOmitted} were left out at its size cap (the counts above are exact; download the file for what it holds)`,
    );
  if (view.entriesUnreadable > 0) parts.push(`${view.entriesUnreadable} entries could not be read and are not listed`);
  if (shown < matching) parts.push(`${shown} of ${matching} matching entries are shown`);
  return parts.length ? `Not every entry is listed: ${parts.join("; ")}.` : null;
}

// formatOutcomeCounts lists counts as "failed 1, ok 3"; "none" for an empty list.
export function formatOutcomeCounts(counts: ASMOutcomeCount[]): string {
  return counts.length === 0 ? "none" : counts.map((c) => `${c.outcome} ${c.count}`).join(", ");
}

// previewText cuts a long artifact for display; truncated says the view is not the whole file.
export function previewText(text: string, max: number = ASM_PREVIEW_MAX_CHARS): { text: string; truncated: boolean } {
  return text.length > max ? { text: text.slice(0, max), truncated: true } : { text, truncated: false };
}

// prettyJson indents a JSON artifact for reading; text that is not JSON (a cut file) is returned as is.
export function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

// inventoryFileProblem checks the CSV before upload, the way the server does: 1 byte to 2 MiB (db.ASMInventoryMaxBytes) and a header with a host or an ip column.
export const ASM_INVENTORY_MAX_BYTES = 2 << 20;

export function inventoryProblem(csv: string): string {
  if (csv.length === 0) return "The file is empty.";
  if (new TextEncoder().encode(csv).length > ASM_INVENTORY_MAX_BYTES) return "The file is larger than 2 MiB.";
  const head = csv.replace(/^﻿/, "").split(/\r?\n/, 1)[0] ?? "";
  const cols = head.split(/[,;\t]/).map((c) => c.trim().replace(/^"|"$/g, "").toLowerCase());
  if (!cols.includes("host") && !cols.includes("ip")) return "The header row needs a host or an ip column.";
  return "";
}
