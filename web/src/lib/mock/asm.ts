// Mock ASM data for the demo build (NEXT_PUBLIC_MOCK=1) and its browser tests: one synthetic schedule with a small API
// inventory, shaped like the JSON of server/asm_api_inventory.go (apiInvPage) and db/asm_api_inventory.go. Every name is
// clearly fake: hosts under example.test (RFC 2606), addresses in 192.0.2.0/24 (RFC 5737). The schedule list holds it,
// with three runs (the newest partial, then a complete baseline, then a failed one) for the run overview (#282).

export const MOCK_ASM_SCHEDULE_ID = 9001;

const ORIGIN_HTTPS = "d".repeat(64);
const ORIGIN_HTTP = "e".repeat(64);
const OP_ITEMS = "a".repeat(64);
const OP_ORDER = "b".repeat(64);
const OP_STATUS = "c".repeat(64);
const OP_UNKNOWN = "f".repeat(64);

const coverage = { status: "partial", sources_by_latest_coverage: { partial: 2 }, operations: 4, parameters: 3 };

function page(items: unknown[], extra: Record<string, unknown> = {}) {
  return { items, limit: 200, truncated: false, partial: true, coverage, ...extra };
}

export const mockASMSchedule = {
  id: MOCK_ASM_SCHEDULE_ID,
  name: "Synthetic demo schedule",
  enabled: false,
  company_id: null,
  cron: "0 2 * * *",
  timezone: "UTC",
  window_start: "02:00",
  window_end: "05:00",
  scope: { seed_domains: ["demo.example.test"], owned_cidrs: ["192.0.2.0/25"] },
  scope_allow_private: false,
  limits: {},
  prompt: "",
  summary_language: "en",
  roe_id: "ROE-DEMO",
  roe_approver: "demo approver",
  roe_valid_until: "2099-12-31T23:59:59Z", // far future: the demo shows an authorised schedule
  retention_runs: 10,
  actions_log_runs: 3,
  inventory_name: "",
  inventory_size: 0,
  last_slot: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};

const origins = [
  {
    id: ORIGIN_HTTPS,
    scheme: "https",
    host: "api.demo.example.test",
    port: 443,
    base_path: "/",
    first_seen_at: "2026-12-01T02:10:00Z",
    last_seen_at: "2026-12-08T02:10:00Z",
  },
  {
    id: ORIGIN_HTTP,
    scheme: "http",
    host: "legacy.demo.example.test",
    port: 80,
    base_path: "/",
    first_seen_at: "2026-12-01T02:12:00Z",
    last_seen_at: "2026-12-01T02:12:00Z",
  },
];

const operations = [
  {
    id: OP_ITEMS,
    service_id: "demo-shop",
    origin_id: ORIGIN_HTTPS,
    method: "GET",
    kind: "observed_safe_path",
    safe_path: "/v1/items",
    observed_first_at: "2026-12-01T02:10:00Z",
    observed_last_at: "2026-12-08T02:10:00Z",
  },
  {
    id: OP_ORDER,
    service_id: "demo-shop",
    origin_id: ORIGIN_HTTPS,
    method: "POST",
    kind: "declared_template",
    safe_path: "/v1/orders/{orderId}",
    documented_first_at: "2026-12-02T09:00:00Z",
    documented_last_at: "2026-12-02T09:00:00Z",
  },
  {
    id: OP_STATUS,
    service_id: "demo-legacy",
    origin_id: ORIGIN_HTTP,
    method: "GET",
    kind: "observed_safe_path",
    safe_path: "/status",
    observed_first_at: "2026-12-01T02:12:00Z",
    observed_last_at: "2026-12-01T02:12:00Z",
  },
  { id: OP_UNKNOWN, service_id: "demo-legacy", method: "GET", kind: "observed_safe_path", safe_path: "/health" },
];

const parameters: Record<string, unknown[]> = {
  [OP_ITEMS]: [
    {
      id: "1".repeat(64),
      operation_id: OP_ITEMS,
      direction: "response",
      response_selector: "200",
      location: "body",
      media_type: "application/json",
      body_path: [{ Kind: "property", Name: "items" }],
      observed_first_at: "2026-12-01T02:10:00Z",
      observed_last_at: "2026-12-08T02:10:00Z",
    },
  ],
  [OP_ORDER]: [
    {
      id: "2".repeat(64),
      operation_id: OP_ORDER,
      direction: "request",
      location: "path",
      name: "orderId",
      body_path: [],
      documented_first_at: "2026-12-02T09:00:00Z",
      documented_last_at: "2026-12-02T09:00:00Z",
    },
  ],
};

const sources = [
  { id: `scan-${ORIGIN_HTTPS}`, kind: "observation", revisions: 2, latest_coverage: "partial" },
  { id: `import-${ORIGIN_HTTPS}`, kind: "specification", revisions: 1, latest_coverage: "partial" },
];

function mockRun(id: number, status: string, complete: boolean, finished: string, stop: string) {
  return {
    id,
    schedule_id: MOCK_ASM_SCHEDULE_ID,
    task_id: null,
    conversation_id: null,
    status,
    started_at: finished.replace("T03:", "T02:"),
    finished_at: finished,
    window_end: finished.replace("T03:", "T05:"),
    complete,
    owned_prefixes: null,
    counters: { tool_calls: 12, assets: 3, findings: 0 },
    stop_reason: stop,
    out_of_window: false,
    out_of_window_by: "",
  };
}

// Newest first, as the server lists them (ORDER BY id DESC).
export const mockASMRuns = [
  mockRun(13, "partial", false, "2026-12-08T03:40:00Z", "The run window closed before every host was scanned (demo)."),
  mockRun(12, "complete", true, "2026-12-07T03:20:00Z", ""),
  mockRun(11, "failed", false, "2026-12-06T03:05:00Z", "The demo target did not answer (synthetic failure)."),
];

// ---- coverage.json of the demo runs (asm.MarshalCoverageArtifact, schema asm-coverage/1), synthetic ----

type MockCoverageEntry = {
  check: string;
  target: string;
  outcome: string;
  detail?: string;
  evidence?: string;
  observed: boolean;
  attempts?: { seq: number; outcome: string; detail?: string; evidence?: string }[];
  attempts_truncated: number;
};

const EP_HTTPS = "1a".repeat(32); // endpoint keys (64 hex) of api.demo.example.test:443 and :8443
const EP_ALT = "2b".repeat(32);

// Run 13 (partial): mixed outcomes. A retried port scan keeps both attempts and stays failed; a filtered host and an
// interrupted TLS check never qualify an absence.
const coverage13: MockCoverageEntry[] = [
  { check: "asm_dns_query", target: "api.demo.example.test", outcome: "ok", observed: true, attempts_truncated: 0 },
  { check: "asm_dns_query", target: "old.demo.example.test", outcome: "empty", observed: false, attempts_truncated: 0 },
  {
    check: "asm_http",
    target: EP_HTTPS,
    outcome: "ok",
    evidence: "run-13-asm_http_fingerprint-000000000001",
    observed: true,
    attempts_truncated: 0,
  },
  {
    check: "asm_http",
    target: EP_ALT,
    outcome: "not_run",
    detail: "WINDOW_CLOSED",
    observed: false,
    attempts_truncated: 0,
  },
  {
    check: "asm_port_scan",
    target: "192.0.2.10",
    outcome: "failed",
    detail: "CONNECT",
    observed: true,
    attempts: [
      { seq: 1, outcome: "failed", detail: "CONNECT" },
      { seq: 2, outcome: "ok", evidence: "run-13-asm_port_scan-000000000002" },
    ],
    attempts_truncated: 0,
  },
  {
    check: "asm_port_scan",
    target: "192.0.2.11",
    outcome: "partial",
    detail: "FILTERED",
    observed: false,
    attempts_truncated: 0,
  },
  { check: "asm_port_scan", target: "192.0.2.12", outcome: "empty", observed: false, attempts_truncated: 0 },
  {
    check: "asm_port_scan",
    target: "198.51.100.7",
    outcome: "out_of_scope",
    detail: "excluded",
    observed: false,
    attempts_truncated: 0,
  },
  { check: "asm_tls", target: EP_HTTPS, outcome: "interrupted", observed: false, attempts_truncated: 0 },
  { check: "asm_tls", target: EP_ALT, outcome: "timeout", detail: "deadline", observed: false, attempts_truncated: 2 },
];

// Run 12 (complete): its file was cut at the size cap; three entries are omitted and the counts stay exact.
const coverage12: MockCoverageEntry[] = [
  { check: "asm_dns_query", target: "api.demo.example.test", outcome: "ok", observed: true, attempts_truncated: 0 },
  { check: "asm_http", target: EP_HTTPS, outcome: "ok", observed: true, attempts_truncated: 0 },
];

function mockCoverageDoc(runId: number, entries: MockCoverageEntry[], omitted: MockCoverageEntry[] = []) {
  const all = [...entries, ...omitted];
  const totals: Record<string, number> = {};
  const per = new Map<string, Record<string, number>>();
  for (const e of all) {
    totals[e.outcome] = (totals[e.outcome] ?? 0) + 1;
    const t = per.get(e.check) ?? {};
    t[e.outcome] = (t[e.outcome] ?? 0) + 1;
    per.set(e.check, t);
  }
  return JSON.stringify({
    schema: "asm-coverage/1",
    run_id: runId,
    coverage_version: 1,
    available: true,
    coverage_error: "",
    entries_total: all.length,
    attempts_retained: all.reduce((n, e) => n + (e.attempts?.length ?? 0), 0),
    attempts_truncated: all.reduce((n, e) => n + e.attempts_truncated, 0),
    totals,
    checks: [...per.keys()].sort().map((check) => ({ check, totals: per.get(check) })),
    truncated: omitted.length > 0,
    entries_omitted: omitted.length,
    entries,
  });
}

const mockArtifacts: Record<number, Record<string, string>> = {
  13: { "coverage.json": mockCoverageDoc(13, coverage13) },
  12: {
    "coverage.json": mockCoverageDoc(12, coverage12, [
      { check: "asm_port_scan", target: "192.0.2.10", outcome: "ok", observed: true, attempts_truncated: 0 },
      { check: "asm_port_scan", target: "192.0.2.12", outcome: "empty", observed: false, attempts_truncated: 0 },
      { check: "asm_tls", target: EP_HTTPS, outcome: "ok", observed: true, attempts_truncated: 0 },
    ]),
  },
};

// mockASMArtifact is the stored text of one demo run file, or undefined when the demo run has none.
export function mockASMArtifact(runId: number, name: string): string | undefined {
  return mockArtifacts[runId]?.[name];
}

function mockArtifactRows(runId: number) {
  return Object.entries(mockArtifacts[runId] ?? {}).map(([name, text]) => ({
    name,
    sha256: "0".repeat(64),
    size: text.length,
    truncated: false,
    created_at: "2026-12-08T03:40:00Z",
  }));
}

// mockASM answers the routes of the synthetic schedule, or undefined for any other path (the caller's fallback runs).
export function mockASM(m: string, seg: string[]): unknown {
  if (seg[0] !== "asm") return undefined;
  if (seg[1] === "runs" && seg.length === 3 && m === "GET") {
    const run = mockASMRuns.find((r) => String(r.id) === seg[2]);
    return run ? { run, artifacts: mockArtifactRows(run.id) } : undefined;
  }
  if (seg[1] !== "schedules") return undefined;
  if (seg.length === 2 && m === "GET") return [mockASMSchedule];
  if (seg[2] !== String(MOCK_ASM_SCHEDULE_ID)) return undefined;
  if (m !== "GET") throw new Error("ASM changes are not available in the demo");
  if (seg.length === 3) return mockASMSchedule;
  if (seg.length === 4 && seg[3] === "runs") return mockASMRuns;
  if (seg[3] !== "api-inventory") return undefined;
  const rest = seg.slice(4);
  if (rest.length === 1) {
    if (rest[0] === "origins") return page(origins);
    if (rest[0] === "services")
      return page([
        { id: "demo-legacy", operations: 2 },
        { id: "demo-shop", operations: 2 },
      ]);
    if (rest[0] === "operations") return page(operations);
    if (rest[0] === "sources") return page(sources);
  }
  if (rest[0] === "operations" && rest.length >= 2) {
    const op = operations.find((o) => o.id === rest[1]);
    if (!op) throw Object.assign(new Error("not found"), { status: 404 });
    if (rest.length === 2)
      return page(
        op.observed_first_at
          ? [
              {
                source_id: `scan-${op.origin_id ?? ORIGIN_HTTPS}`,
                revision_id: "demo-revision-2",
                fact_kind: "observed",
                evidence_ref: "run-2-asm_http_fingerprint-000000000000",
                observed_at: op.observed_last_at,
              },
            ]
          : [],
        { operation: op },
      );
    if (rest.length === 3 && rest[2] === "parameters") return page(parameters[op.id] ?? []);
  }
  if (rest[0] === "sources" && rest[2] === "revisions" && rest.length === 3) return page([]);
  return undefined;
}
