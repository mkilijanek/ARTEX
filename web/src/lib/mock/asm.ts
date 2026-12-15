// Mock ASM data for the demo build (NEXT_PUBLIC_MOCK=1) and its browser tests: one synthetic schedule with a small API
// inventory, shaped like the JSON of server/asm_api_inventory.go (apiInvPage) and db/asm_api_inventory.go. Every name is
// clearly fake: hosts under example.test (RFC 2606), addresses in 192.0.2.0/24 (RFC 5737). It is reachable only by its
// id (MOCK_ASM_SCHEDULE_ID); the schedule list stays empty, so no other demo page changes.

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
  roe_valid_until: null,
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

// mockASM answers the routes of the synthetic schedule, or undefined for any other path (the caller's fallback runs).
export function mockASM(m: string, seg: string[]): unknown {
  if (seg[0] !== "asm" || seg[1] !== "schedules" || seg[2] !== String(MOCK_ASM_SCHEDULE_ID)) return undefined;
  if (m !== "GET") throw new Error("ASM changes are not available in the demo");
  if (seg.length === 3) return mockASMSchedule;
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
