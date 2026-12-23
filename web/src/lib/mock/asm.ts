// Mock ASM data for the demo build (NEXT_PUBLIC_MOCK=1) and its browser tests: one synthetic schedule with a small API
// inventory, shaped like the JSON of server/asm_api_inventory.go (apiInvPage) and db/asm_api_inventory.go. Every name is
// clearly fake: hosts under example.test (RFC 2606), addresses in 192.0.2.0/24 (RFC 5737). The schedule list holds it,
// with three runs (the newest partial, then a complete baseline, then a failed one) for the run overview (#282). A second
// schedule (MOCK_ASM_GAP_SCHEDULE_ID) has an authorisation gap (no approver), so the list draws its warning; it has no run.

export const MOCK_ASM_SCHEDULE_ID = 9001;

const ORIGIN_HTTPS = "d".repeat(64);
const ORIGIN_HTTP = "e".repeat(64);
const OP_ITEMS = "a".repeat(64);
const OP_ORDER = "b".repeat(64);
const OP_STATUS = "c".repeat(64);
const OP_UNKNOWN = "f".repeat(64);
// Observed/declared correlation (#431 requirement 2; the detail of #282). Base-path origins of imported documents: one
// declared operation of /v1 is the one GET /v1/items was observed as (a literal link); two declared templates of /api
// both match the observed GET /api/orders/42, so that one is not linked (ambiguous_template).
const ORIGIN_V1 = "da".repeat(32);
const ORIGIN_LEGACY_API = "ea".repeat(32);
const OP_V1_ITEMS = "ad".repeat(32);
const OP_LEGACY_ORDER = "ce".repeat(32);
const OP_API_ORDER_A = "be".repeat(32);
const OP_API_ORDER_B = "bf".repeat(32);

const coverage = { status: "partial", sources_by_latest_coverage: { partial: 2 }, operations: 8, parameters: 6 };

function page(items: unknown[], extra: Record<string, unknown> = {}) {
  return { items, limit: 200, truncated: false, partial: true, coverage, ...extra };
}

export const mockASMSchedule = {
  id: MOCK_ASM_SCHEDULE_ID,
  name: "Synthetic demo schedule",
  enabled: true,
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

export const MOCK_ASM_GAP_SCHEDULE_ID = 9002;

export const mockASMGapSchedule = {
  ...mockASMSchedule,
  id: MOCK_ASM_GAP_SCHEDULE_ID,
  name: "Synthetic schedule without approver",
  roe_id: "ROE-DEMO-2",
  roe_approver: "",
  scope: { seed_domains: ["other.example.test"], owned_cidrs: ["198.51.100.0/25"] },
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
  {
    id: ORIGIN_V1,
    scheme: "https",
    host: "api.demo.example.test",
    port: 443,
    base_path: "/v1",
    first_seen_at: "2026-12-02T09:00:00Z",
    last_seen_at: "2026-12-02T09:00:00Z",
  },
  {
    id: ORIGIN_LEGACY_API,
    scheme: "http",
    host: "legacy.demo.example.test",
    port: 80,
    base_path: "/api",
    first_seen_at: "2026-12-02T09:05:00Z",
    last_seen_at: "2026-12-02T09:05:00Z",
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
  {
    id: OP_V1_ITEMS,
    service_id: "demo-shop",
    origin_id: ORIGIN_V1,
    method: "GET",
    kind: "declared_template",
    safe_path: "/items",
    documented_first_at: "2026-12-02T09:00:00Z",
    documented_last_at: "2026-12-02T09:00:00Z",
  },
  {
    id: OP_LEGACY_ORDER,
    service_id: "demo-legacy",
    origin_id: ORIGIN_HTTP,
    method: "GET",
    kind: "observed_safe_path",
    safe_path: "/api/orders/42",
    observed_first_at: "2026-12-01T02:12:00Z",
    observed_last_at: "2026-12-01T02:12:00Z",
  },
  {
    id: OP_API_ORDER_A,
    service_id: "demo-legacy",
    origin_id: ORIGIN_LEGACY_API,
    method: "GET",
    kind: "declared_template",
    safe_path: "/orders/{orderId}",
    documented_first_at: "2026-12-02T09:05:00Z",
    documented_last_at: "2026-12-02T09:05:00Z",
  },
  {
    id: OP_API_ORDER_B,
    service_id: "demo-legacy",
    origin_id: ORIGIN_LEGACY_API,
    method: "GET",
    kind: "declared_template",
    safe_path: "/orders/{id}",
    documented_first_at: "2026-12-02T09:05:00Z",
    documented_last_at: "2026-12-02T09:05:00Z",
  },
];

// The correlation field of the operation detail (server apiOpCorrelation), by operation; an operation without one gets
// no field, as the server answers.
const correlations: Record<string, Record<string, unknown>> = {
  [OP_ITEMS]: { declared_by: OP_V1_ITEMS, basis: "base_path_literal" },
  [OP_V1_ITEMS]: { observed_as: [OP_ITEMS] },
  [OP_LEGACY_ORDER]: { reason: "ambiguous_template", candidates: [OP_API_ORDER_A, OP_API_ORDER_B] },
};

const P_ITEMS = "1".repeat(64);
const P_ORDER_ID = "2".repeat(64);
const P_ITEM = "3".repeat(64);
const P_ITEM_ID = "4".repeat(64);
const P_ITEM_NAME = "5".repeat(64);
const P_LIMIT = "6".repeat(64);

const itemsBody = (id: string, path: unknown[]) => ({
  id,
  operation_id: OP_ITEMS,
  direction: "response",
  response_selector: "200",
  location: "body",
  media_type: "application/json",
  body_path: path,
  observed_first_at: "2026-12-01T02:10:00Z",
  observed_last_at: "2026-12-08T02:10:00Z",
});

const parameters: Record<string, Record<string, unknown>[]> = {
  [OP_ITEMS]: [
    {
      id: P_LIMIT,
      operation_id: OP_ITEMS,
      direction: "request",
      location: "query",
      name: "limit",
      body_path: [],
      observed_first_at: "2026-12-08T02:10:00Z",
      observed_last_at: "2026-12-08T02:10:00Z",
    },
    itemsBody(P_ITEMS, [{ Kind: "property", Name: "items" }]),
    itemsBody(P_ITEM, [
      { Kind: "property", Name: "items" },
      { Kind: "array_item", Name: "" },
    ]),
    itemsBody(P_ITEM_ID, [
      { Kind: "property", Name: "items" },
      { Kind: "array_item", Name: "" },
      { Kind: "property", Name: "id" },
    ]),
    itemsBody(P_ITEM_NAME, [
      { Kind: "property", Name: "items" },
      { Kind: "array_item", Name: "" },
      { Kind: "property", Name: "name" },
    ]),
  ],
  [OP_ORDER]: [
    {
      id: P_ORDER_ID,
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

// ---- #486 per-operation reads (server/asm_api_read_routes.go), synthetic ----

const SCAN = `scan-${ORIGIN_HTTPS}`;
const IMPORT = `import-${ORIGIN_HTTPS}`;
const unknownSet = { status: "not_exported", conflict: false, claims: [] };
const observedSet = (value: string) => ({
  status: "claimed",
  conflict: false,
  claims: [{ value, provenance: "observed", confidence: "medium", source_id: SCAN, provenance_kind: "observed" }],
});
const documentedSet = (value: string) => ({
  status: "claimed",
  conflict: false,
  claims: [
    {
      value,
      provenance: "documented",
      confidence: "high",
      source_id: IMPORT,
      provenance_kind: "documented-imported",
      revision_id: "demo-import-revision-1",
    },
  ],
});

// The canonical schema of a parameter: only the kinds below are claimed; every other kind is not_exported (unknown).
function canonSchema(
  type: Record<string, unknown>,
  requiredness = "not_exported",
  req: Record<string, unknown> = unknownSet,
) {
  return {
    requiredness,
    type,
    requiredness_claims: req,
    media_type: unknownSet,
    nullable: unknownSet,
    format: unknownSet,
    deprecated: unknownSet,
    read_only: unknownSet,
    write_only: unknownSet,
    unique_items: unknownSet,
    has_pattern: unknownSet,
    has_enum: unknownSet,
    has_default: unknownSet,
    bounds: {},
  };
}

const schemaOf: Record<string, Record<string, unknown>> = {
  [P_LIMIT]: canonSchema(unknownSet),
  [P_ITEMS]: canonSchema(observedSet("array")),
  [P_ITEM]: canonSchema(observedSet("object")),
  [P_ITEM_ID]: canonSchema({
    status: "claimed",
    conflict: false,
    claims: [
      { value: "integer", provenance: "observed", confidence: "medium", source_id: SCAN, provenance_kind: "observed" },
      { value: "string", provenance: "observed", confidence: "low", source_id: SCAN, provenance_kind: "observed" },
    ],
  }),
  [P_ITEM_NAME]: canonSchema(observedSet("string")),
  [P_ORDER_ID]: canonSchema(documentedSet("string"), "required", documentedSet("required")),
};

function schemaParam(p: Record<string, unknown>) {
  const observed = Boolean(p.observed_first_at);
  return {
    ...p,
    identity: "verified",
    schema: schemaOf[p.id as string] ?? canonSchema(unknownSet),
    latest_evidence: observed
      ? { source_id: SCAN, provenance_kind: "observed", evidence_ref: "run-13-asm_http_fingerprint-000000000000" }
      : null,
  };
}

// The groups of an operation as the server counts them (direction, status, media type, location).
function schemaGroups(params: Record<string, unknown>[]) {
  const out: Record<string, unknown>[] = [];
  for (const p of params) {
    const g = {
      direction: p.direction,
      ...(p.response_selector ? { status: p.response_selector } : {}),
      ...(p.media_type ? { media_type: p.media_type } : {}),
      location: p.location,
    };
    const hit = out.find((o) => JSON.stringify({ ...o, parameters: 0 }) === JSON.stringify({ ...g, parameters: 0 }));
    if (hit) hit.parameters = (hit.parameters as number) + 1;
    else out.push({ ...g, parameters: 1 });
  }
  return out;
}

// The declared responses of the documented operations (canonical declared_responses, #324): POST /v1/orders/{orderId}
// declares 204, 404 and 5XX with their text and withholds 418 (markup); GET /items of /v1 was stored before declared
// responses were kept (unknown). An operation only observed has no declared_responses member.
function declaredResponsesOf(op: (typeof operations)[number]): Record<string, unknown> | undefined {
  if (op.id === OP_ORDER)
    return {
      status: "declared",
      responses: [
        { status: "204", declares_content: false, description_status: "retained", description: "Deleted." },
        { status: "404", declares_content: false, description_status: "retained", description: "No such order." },
        { status: "418", declares_content: false, description_status: "markup" },
        { status: "5XX", declares_content: true, description_status: "retained", description: "Server error." },
      ],
    };
  if (op.id === OP_V1_ITEMS) return { status: "unknown", responses: [] };
  return undefined;
}

function schemaHeader(op: (typeof operations)[number]) {
  const documented = op.id === OP_ORDER;
  const declared = declaredResponsesOf(op);
  return {
    schema: "artex-api-operation-schema/1",
    canonical_schema_version: 4,
    operation: {
      ...op,
      origin_status: op.origin_id ? "known" : "unknown",
      identity: "verified",
      authentication: documented ? "documented" : "unknown",
      authentication_claims: documented ? documentedSet("http-bearer") : unknownSet,
      latest_evidence: null,
      ...(declared ? { declared_responses: declared } : {}),
    },
    groups: schemaGroups(parameters[op.id] ?? []),
    groups_truncated: false,
    max_groups: 200,
    max_claims: 20000,
    limitations: ["(demo) Synthetic answer of the mock build: no stored inventory, no target was contacted."],
  };
}

// The schema of GET /v1/items comes in two pages: the first ends at the claim bound, so the nested fields of items[] are
// on the second page, with the contains edges from items[] (on the first page) to them.
function schemaPage(op: (typeof operations)[number], cursor: string | null) {
  const header = { schema: schemaHeader(op), max_bytes: 4 << 20 };
  const all = (parameters[op.id] ?? []).map(schemaParam);
  if (op.id !== OP_ITEMS) return page(all, { ...header, operation: op, relationships: [] });
  if (cursor === "demo-schema-2")
    return page(all.slice(3), {
      ...header,
      operation: op,
      relationships: [
        { from: P_ITEM, to: P_ITEM_ID, kind: "contains" },
        { from: P_ITEM, to: P_ITEM_NAME, kind: "contains" },
      ],
    });
  if (cursor) throw Object.assign(new Error("invalid cursor"), { status: 400 });
  return page(all.slice(0, 3), {
    ...header,
    operation: op,
    truncated: true,
    next_cursor: "demo-schema-2",
    truncated_by: "max_claims",
    relationships: [{ from: P_ITEMS, to: P_ITEM, kind: "contains" }],
  });
}

const claimChange = (seq: number, entity: string, id: string, claim: string, kind: string, added: string[]) => ({
  source_id: IMPORT,
  provenance_kind: "documented-imported",
  revision_id: `demo-import-revision-${seq}`,
  revision_seq: seq,
  fact_kind: "documented",
  entity,
  operation_id: OP_ORDER,
  ...(entity === "parameter" ? { parameter_id: id } : {}),
  claim_kind: claim,
  kind,
  added,
  removed: [],
});

// The claim changes of POST /v1/orders/{orderId}: three entries, two per page (truncated_by limit). GET /v1/items lost
// the details of a revision to retention, so its single entry is not the whole history.
const claimChanges: Record<string, { status: string; items: unknown[] }> = {
  [OP_ORDER]: {
    status: "recorded",
    items: [
      claimChange(1, "operation", OP_ORDER, "auth", "documented_changed", ["http-bearer"]),
      claimChange(1, "parameter", P_ORDER_ID, "type", "documented_changed", ["string"]),
      claimChange(1, "parameter", P_ORDER_ID, "requiredness", "documented_changed", ["required"]),
    ],
  },
  [OP_ITEMS]: {
    status: "details_pruned",
    items: [
      {
        source_id: SCAN,
        provenance_kind: "observed",
        revision_id: "demo-revision-2",
        revision_seq: 2,
        fact_kind: "observed",
        entity: "parameter",
        operation_id: OP_ITEMS,
        parameter_id: P_ITEM_ID,
        claim_kind: "type",
        kind: "type_union_changed",
        added: ["string"],
        removed: [],
      },
    ],
  },
};

function claimChangesPage(op: (typeof operations)[number], cursor: string | null) {
  const cc = claimChanges[op.id] ?? { status: "recorded", items: [] };
  const extra = { operation: op, selection: { operation: op.id }, claim_changes_status: cc.status, max_bytes: 4 << 20 };
  const per = 2;
  const start = cursor ? Number(/^demo-cc-(\d+)$/.exec(cursor)?.[1] ?? Number.NaN) : 0;
  if (!Number.isInteger(start) || start < 0) throw Object.assign(new Error("invalid cursor"), { status: 400 });
  const items = cc.items.slice(start, start + per);
  const more = start + per < cc.items.length;
  return page(items, {
    ...extra,
    limit: per,
    ...(more ? { truncated: true, next_cursor: `demo-cc-${start + per}`, truncated_by: "limit" } : {}),
  });
}

const evidenceRow = (seq: number, run: number, at: string) => ({
  source_id: SCAN,
  provenance_kind: "observed",
  source_kind: "observation",
  revision_id: `demo-revision-${seq}`,
  revision_seq: seq,
  run_id: run,
  fact_kind: "observed",
  evidence_ref: `run-${run}-asm_http_fingerprint-00000000000${seq}`,
  observed_at: at,
  source_first_seen_at: "2026-12-01T02:10:00Z",
  source_last_seen_at: "2026-12-08T02:10:00Z",
});

function evidencePage(op: (typeof operations)[number], p: Record<string, unknown>) {
  const items = p.observed_first_at
    ? [evidenceRow(1, 12, "2026-12-07T02:10:00Z"), evidenceRow(2, 13, "2026-12-08T02:10:00Z")]
    : [
        {
          source_id: IMPORT,
          provenance_kind: "documented-imported",
          source_kind: "specification",
          revision_id: "demo-import-revision-1",
          revision_seq: 1,
          fact_kind: "documented",
          observed_at: "2026-12-02T09:00:00Z",
          source_first_seen_at: "2026-12-02T09:00:00Z",
          source_last_seen_at: "2026-12-02T09:00:00Z",
        },
      ];
  const { id, operation_id, direction, response_selector, location, name, media_type, body_path } = p;
  return page(items, {
    operation: op,
    parameter: { id, operation_id, direction, response_selector, location, name, media_type, body_path },
    max_bytes: 4 << 20,
  });
}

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

// ---- A18 (#314, gap M5 of #325): a schedule whose stored names are hostile ----
// Everything a target or an imported document can name is text to the UI: markup, script URLs, a right-to-left override,
// template syntax, spreadsheet formulas and very long names. Schedule MOCK_ASM_HOSTILE_SCHEDULE_ID carries them in its
// name, a service, an origin, operation paths, parameters, a source, evidence and a run's stop reason; the browser test
// (e2e/asm-hostile-names.spec.ts) checks they render as inert text. Nothing here is a real payload: each would only set
// window.__artexXSS or open an alert, which the test watches for.

export const MOCK_ASM_HOSTILE_SCHEDULE_ID = 9003;

export const MOCK_ASM_HOSTILE = {
  img: '<img src=x onerror="window.__artexXSS=1;alert(1)">',
  script: "<script>window.__artexXSS=2;alert(2)</script>",
  svg: '<svg onload="window.__artexXSS=3;alert(3)">',
  jsURL: "javascript:window.__artexXSS=4;alert(4)",
  rtl: "invoice‮txt.exe",
  template: "{{constructor.constructor('window.__artexXSS=5')()}}",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal text "${...}" is the hostile value.
  templateLiteral: "${window.__artexXSS=6}",
  formula: '=HYPERLINK("javascript:alert(7)","x")',
  long: `long-${"x".repeat(600)}-end`,
};

const H = MOCK_ASM_HOSTILE;
const H_ORIGIN = "7".repeat(64);
const H_OP_A = "8".repeat(64);
const H_OP_B = "9".repeat(64);
const H_P_A = `${"0".repeat(63)}a`;
const H_P_B = `${"0".repeat(63)}b`;
const H_P_C = `${"0".repeat(63)}c`;
const H_SOURCE = `import-${H.img}`;

export const mockASMHostileSchedule = {
  ...mockASMSchedule,
  id: MOCK_ASM_HOSTILE_SCHEDULE_ID,
  name: `Hostile ${H.img} ${H.rtl}`,
  roe_id: "ROE-DEMO-3",
  inventory_name: `${H.formula}.csv`,
  inventory_size: 42,
  scope: { seed_domains: ["hostile.example.test"], owned_cidrs: ["192.0.2.128/25"] },
};

export const mockASMHostileRuns = [
  {
    ...mockRun(21, "partial", false, "2026-12-08T03:40:00Z", `${H.script} ${H.jsURL} ${H.rtl} ${H.long}`),
    schedule_id: MOCK_ASM_HOSTILE_SCHEDULE_ID,
  },
  { ...mockRun(20, "complete", true, "2026-12-07T03:20:00Z", ""), schedule_id: MOCK_ASM_HOSTILE_SCHEDULE_ID },
];

const hostileOrigin = {
  id: H_ORIGIN,
  scheme: "https",
  host: `${H.img}.hostile.example.test`,
  port: 443,
  base_path: `/${H.jsURL}/${H.rtl}/`,
  first_seen_at: "2026-12-07T02:10:00Z",
  last_seen_at: "2026-12-08T02:10:00Z",
};

const hostileServiceA = `${H.script}${H.template}`;
const hostileServiceB = H.long;

const hostileOps = [
  {
    id: H_OP_A,
    service_id: hostileServiceA,
    origin_id: H_ORIGIN,
    method: "GET",
    kind: "observed_safe_path",
    safe_path: `/v1/${H.svg}/${H.templateLiteral}`,
    observed_first_at: "2026-12-07T02:10:00Z",
    observed_last_at: "2026-12-08T02:10:00Z",
  },
  {
    id: H_OP_B,
    service_id: hostileServiceB,
    origin_id: H_ORIGIN,
    method: "POST",
    kind: "declared_template",
    safe_path: `/${H.jsURL}/{${H.rtl}}`,
    documented_first_at: "2026-12-07T09:00:00Z",
    documented_last_at: "2026-12-07T09:00:00Z",
  },
];

// Declared responses of the documented hostile operation as a hostile or faulty server could send them: retained texts
// with a right-to-left override, a newline, a zero-width space, Markdown, HTML and entities (all shown as plain text), a
// text next to a withheld status (never shown), and a selector, content flag and status outside their grammars.
export const MOCK_ASM_HOSTILE_DESCRIPTIONS = [
  "[x](javascript&colon;alert(1))",
  "![t](//evil.example/p.png)",
  "<b>x</b>",
  "www.evil.example",
];
const hostileDeclared = {
  status: "declared",
  responses: [
    { status: "200", declares_content: false, description_status: "retained", description: `${H.rtl}\n\u200Bend` },
    ...MOCK_ASM_HOSTILE_DESCRIPTIONS.map((description, i) => ({
      status: String(300 + i),
      declares_content: false,
      description_status: "retained",
      description,
    })),
    { status: "418", declares_content: false, description_status: "markup", description: H.script },
    { status: H.img, declares_content: "yes", description_status: H.svg },
  ],
};

const hostileParams: Record<string, Record<string, unknown>[]> = {
  [H_OP_A]: [
    {
      id: H_P_A,
      operation_id: H_OP_A,
      direction: "request",
      location: "query",
      name: H.img,
      body_path: [],
      observed_first_at: "2026-12-07T02:10:00Z",
      observed_last_at: "2026-12-08T02:10:00Z",
    },
    {
      id: H_P_B,
      operation_id: H_OP_A,
      direction: "response",
      response_selector: "200",
      location: "body",
      media_type: "application/json",
      body_path: [{ Kind: "property", Name: `${H.formula}${H.rtl}` }],
      observed_first_at: "2026-12-07T02:10:00Z",
      observed_last_at: "2026-12-08T02:10:00Z",
    },
  ],
  [H_OP_B]: [
    {
      id: H_P_C,
      operation_id: H_OP_B,
      direction: "request",
      location: "header",
      name: H.template,
      body_path: [],
      documented_first_at: "2026-12-07T09:00:00Z",
      documented_last_at: "2026-12-07T09:00:00Z",
    },
  ],
};

const hostileEvidence = (p: Record<string, unknown>) => ({
  source_id: H_SOURCE,
  provenance_kind: "documented-imported",
  source_kind: "specification",
  revision_id: `rev-${H.svg}`,
  revision_seq: 1,
  run_id: 21,
  fact_kind: p.observed_first_at ? "observed" : "documented",
  evidence_ref: H.jsURL,
  observed_at: "2026-12-08T02:10:00Z",
  source_first_seen_at: "2026-12-07T02:10:00Z",
  source_last_seen_at: "2026-12-08T02:10:00Z",
});

function hostileSchemaParam(p: Record<string, unknown>) {
  return {
    ...p,
    identity: "verified",
    schema: canonSchema({
      status: "claimed",
      conflict: false,
      claims: [{ value: H.script, provenance: "documented", confidence: "high", source_id: H_SOURCE }],
    }),
    latest_evidence: { source_id: H_SOURCE, provenance_kind: "documented-imported", evidence_ref: H.jsURL },
  };
}

// ---- openapi.json (#512): the mock answers only the omission manifest the page reads; downloads stay unavailable ----

// The document echoes the scope it answers, as the server does (schedule_id, selection, origin_id of x-artex-inventory).
function mockOpenAPIDocument(
  schedule: number,
  q: URLSearchParams | undefined,
  omissions: unknown[],
  exportOmissions: unknown[],
) {
  const selection: Record<string, string> = {};
  for (const k of ["operation", "service"]) {
    const v = q?.get(k);
    if (v) selection[k] = v;
  }
  return {
    openapi: "3.1.0",
    info: { title: "ARTEX reconstructed API inventory", version: "inventory-1" },
    paths: {},
    "x-artex-inventory": {
      reconstructed: true,
      partial: true,
      schedule_id: schedule,
      selection,
      origin_id: q?.get("origin") ?? "",
      omissions,
      export_omissions: exportOmissions,
    },
  };
}

// The demo schedule's OpenAPI reads, by scope (#512 review). The whole-schedule documents (Origins table) answer at once.
// In the service tree: demo-shop at the root https origin answers late (a stale answer when the focus moves on, or one
// to cancel), demo-legacy at its /api origin fails with 503, demo-legacy at its http origin carries no export_omissions
// (manifest unavailable). The operation GET /items answers with another origin's document (scope mismatch).
export const MOCK_OPENAPI_SLOW_MS = 2500;

function mockDemoOpenAPI(q: URLSearchParams | undefined): unknown {
  const service = q?.get("service");
  const origin = q?.get("origin");
  const doc = mockOpenAPIDocument(MOCK_ASM_SCHEDULE_ID, q, mockOpenAPIOmissions, mockOpenAPIExportOmissions);
  if (service === "demo-shop" && origin === ORIGIN_HTTPS)
    return new Promise((resolve) => setTimeout(() => resolve(doc), MOCK_OPENAPI_SLOW_MS));
  if (service === "demo-legacy" && origin === ORIGIN_LEGACY_API)
    throw Object.assign(new Error("the API inventory export exceeded its time limit"), { status: 503 });
  if (service === "demo-legacy" && origin === ORIGIN_HTTP) {
    const inv = doc["x-artex-inventory"] as Record<string, unknown>;
    delete inv.export_omissions;
    return doc;
  }
  if (q?.get("operation") === OP_V1_ITEMS)
    return { ...doc, "x-artex-inventory": { ...doc["x-artex-inventory"], origin_id: ORIGIN_HTTPS } };
  return doc;
}

// The two #324 entries are declared responses of GET /items whose description was withheld, named by status selector.
const mockOpenAPIOmissions = [
  { id: OP_UNKNOWN, reason: "unsupported_or_unknown_method" },
  { id: OP_ITEMS, reason: "response_description_markup", status: "404" },
  { id: OP_ITEMS, reason: "response_description_redacted", status: "5XX" },
];
const mockOpenAPIExportOmissions = [
  { entity: "operation", id: OP_STATUS, reason: "origin_unknown", scope: "selection" },
  { entity: "parameter_schema", id: P_ITEM_ID, reason: "schema_claim_invalid" },
];

// The hostile manifest: markup, a right-to-left override and an overlong value in every field, and more entries than
// the page shows (OPENAPI_OMISSIONS_SHOWN is 50).
const hostileOpenAPIOmissions: unknown[] = [
  { id: H.script, reason: H.img },
  { id: H_OP_A, reason: H.rtl, status: H.script },
  { id: H.long, reason: H.svg },
  "not an object",
  ...Array.from({ length: 56 }, () => ({ id: H_OP_B, reason: "nested_schema_type_unknown" })),
];
const hostileOpenAPIExportOmissions: unknown[] = [
  { entity: H.template, id: H_P_A, reason: H.jsURL },
  { entity: "parameter_schema", id: H_P_B, reason: "schema_claim_invalid", scope: H.script },
];

// mockASMHostile answers the routes of the hostile schedule (read only, like the demo schedule).
function mockASMHostile(m: string, seg: string[], q?: URLSearchParams): unknown {
  if (m !== "GET") throw new Error("ASM changes are not available in the demo");
  if (seg.length === 3) return mockASMHostileSchedule;
  if (seg.length === 4 && seg[3] === "runs") return mockASMHostileRuns;
  if (seg[3] !== "api-inventory") return undefined;
  const rest = seg.slice(4).map((x) => decodeURIComponent(x));
  if (rest.length === 1) {
    if (rest[0] === "origins") return page([hostileOrigin]);
    if (rest[0] === "services")
      return page([
        { id: hostileServiceA, operations: 1 },
        { id: hostileServiceB, operations: 1 },
      ]);
    if (rest[0] === "operations") return page(hostileOps);
    if (rest[0] === "sources")
      return page([{ id: H_SOURCE, kind: "specification", revisions: 1, latest_coverage: "partial" }]);
    if (rest[0] === "openapi.json")
      return mockOpenAPIDocument(
        MOCK_ASM_HOSTILE_SCHEDULE_ID,
        q,
        hostileOpenAPIOmissions,
        hostileOpenAPIExportOmissions,
      );
  }
  if (rest[0] === "operations" && rest.length >= 2) {
    const op = hostileOps.find((o) => o.id === rest[1]);
    if (!op) throw Object.assign(new Error("not found"), { status: 404 });
    const params = hostileParams[op.id] ?? [];
    if (rest.length === 2)
      return page(
        [
          {
            source_id: H_SOURCE,
            revision_id: `rev-${H.svg}`,
            fact_kind: "observed",
            evidence_ref: H.jsURL,
            observed_at: "2026-12-08T02:10:00Z",
          },
        ],
        { operation: op },
      );
    if (rest.length === 3 && rest[2] === "parameters") return page(params);
    if (rest.length === 3 && rest[2] === "schema") {
      if (q?.get("cursor")) throw Object.assign(new Error("invalid cursor"), { status: 400 });
      return page(params.map(hostileSchemaParam), {
        schema: {
          schema: "artex-api-operation-schema/1",
          canonical_schema_version: 4,
          operation: {
            ...op,
            origin_status: "known",
            identity: "verified",
            authentication: "documented",
            authentication_claims: {
              status: "claimed",
              conflict: false,
              claims: [{ value: H.img, provenance: "documented", confidence: "high", source_id: H_SOURCE }],
            },
            latest_evidence: null,
            ...(op.id === H_OP_B ? { declared_responses: hostileDeclared } : {}),
          },
          groups: schemaGroups(params),
          groups_truncated: false,
          max_groups: 200,
          max_claims: 20000,
          limitations: [`${H.svg} (demo) hostile limitation text`],
        },
        max_bytes: 4 << 20,
        operation: op,
        relationships: [],
      });
    }
    if (rest.length === 3 && rest[2] === "claim-changes")
      return page(
        [
          {
            source_id: H_SOURCE,
            provenance_kind: "documented-imported",
            revision_id: `rev-${H.svg}`,
            revision_seq: 1,
            fact_kind: "documented",
            entity: "operation",
            operation_id: op.id,
            claim_kind: "auth",
            kind: "documented_changed",
            added: [H.img, H.jsURL],
            removed: [H.template],
          },
        ],
        { operation: op, selection: { operation: op.id }, claim_changes_status: "recorded", max_bytes: 4 << 20 },
      );
    if (rest.length === 5 && rest[2] === "parameters" && rest[4] === "evidence") {
      const p = params.find((x) => x.id === rest[3]);
      if (!p) throw Object.assign(new Error("not found"), { status: 404 });
      const { id, operation_id, direction, response_selector, location, name, media_type, body_path } = p;
      return page([hostileEvidence(p)], {
        operation: op,
        parameter: { id, operation_id, direction, response_selector, location, name, media_type, body_path },
        max_bytes: 4 << 20,
      });
    }
  }
  if (rest[0] === "sources" && rest[2] === "revisions" && rest.length === 3) return page([]);
  return undefined;
}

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

// changes.json of the demo runs (asm.Changes), for the change explorer (#513). Run 12 (complete) recorded removals; run
// 13 (partial) records none, carries absences it could not prove as unverified and a finding pending resolution. Run 11
// (failed) has no changes.json: the explorer says so and never reads it as "no changes".
const changes12 = JSON.stringify({
  initial: false,
  complete: true,
  removal_after_runs: 2,
  new_assets: ["api.demo.example.test"],
  removed_assets: ["gone.demo.example.test"],
  pending_removal: [{ asset: "old.demo.example.test", missed_runs: 1 }],
  ownership_changes: [],
  opened_ports: [{ asset: "api.demo.example.test", port: 443, proto: "tcp" }],
  closed_ports: [{ asset: "192.0.2.10", port: 8080, proto: "tcp" }],
  version_changes: [
    {
      asset: "api.demo.example.test",
      port: 443,
      proto: "tcp",
      from_service: "https",
      to_service: "https",
      from_version: "nginx 1.24",
      to_version: "nginx 1.26",
    },
  ],
  certificate_changes: [],
  new_findings: [],
  existing_findings: [],
  resolved_findings: [{ id: "f".repeat(64), asset: "192.0.2.10", severity: "medium", title: "Directory listing" }],
  shadow_it_candidates: [],
  possibly_decommissioned: [],
  coverage_version: 1,
});

const changes13 = JSON.stringify({
  initial: false,
  complete: false,
  removal_after_runs: 2,
  new_assets: ["new.demo.example.test"],
  removed_assets: [],
  pending_removal: [],
  ownership_changes: [{ asset: "api.demo.example.test", from: "owned", to: "third_party" }],
  opened_ports: [],
  closed_ports: [],
  version_changes: [],
  certificate_changes: [],
  new_findings: [
    { id: "e".repeat(64), asset: "new.demo.example.test", severity: "high", title: "Exposed admin panel" },
  ],
  existing_findings: [],
  resolved_findings: [],
  shadow_it_candidates: [],
  possibly_decommissioned: [],
  coverage_version: 1,
  unverified: [
    {
      kind: "port",
      asset: "192.0.2.11",
      port: 22,
      proto: "tcp",
      check: "asm_port_scan",
      target: "192.0.2.11",
      outcome: "partial",
      status: "unverified",
      reason: "filtered_host",
    },
    {
      kind: "finding",
      asset: "api.demo.example.test",
      finding_id: "d".repeat(64),
      status: "unverified",
      reason: "interrupted",
    },
  ],
  pending_resolution: [{ id: "c".repeat(64), asset: "api.demo.example.test", missed_runs: 1 }],
});

// The hostile schedule's runs name hostile assets in changes.json; the explorer must show them as text.
const hostileChanges = (complete: boolean) =>
  JSON.stringify({
    initial: false,
    complete,
    new_assets: [`${H.img}.hostile.example.test`, H.rtl, H.long],
    removed_assets: complete ? [H.jsURL] : [],
    opened_ports: [{ asset: H.svg, port: 443, proto: "tcp" }],
    new_findings: [{ id: "a".repeat(64), asset: H.template, severity: "high", title: `${H.script} ${H.formula}` }],
    resolved_findings: [],
    unverified: complete
      ? []
      : [{ kind: "asset", asset: H.templateLiteral, status: "unverified", reason: H.script, missed_runs: 1 }],
  });

const mockArtifacts: Record<number, Record<string, string>> = {
  13: { "coverage.json": mockCoverageDoc(13, coverage13), "changes.json": changes13 },
  20: { "changes.json": hostileChanges(true) },
  21: { "changes.json": hostileChanges(false) },
  12: {
    "changes.json": changes12,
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
export function mockASM(m: string, seg: string[], q?: URLSearchParams): unknown {
  if (seg[0] !== "asm") return undefined;
  if (seg[1] === "runs" && seg.length === 3 && m === "GET") {
    const run = [...mockASMRuns, ...mockASMHostileRuns].find((r) => String(r.id) === seg[2]);
    return run ? { run, artifacts: mockASMRuns.includes(run) ? mockArtifactRows(run.id) : [] } : undefined;
  }
  if (seg[1] !== "schedules") return undefined;
  if (seg.length === 2 && m === "GET") return [mockASMSchedule, mockASMGapSchedule, mockASMHostileSchedule];
  if (seg[2] === String(MOCK_ASM_HOSTILE_SCHEDULE_ID)) return mockASMHostile(m, seg, q);
  if (seg[2] === String(MOCK_ASM_GAP_SCHEDULE_ID)) {
    if (m !== "GET") throw new Error("ASM changes are not available in the demo");
    if (seg.length === 3) return mockASMGapSchedule;
    if (seg.length === 4 && seg[3] === "runs") return [];
    return undefined;
  }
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
        { id: "demo-legacy", operations: 5 },
        { id: "demo-shop", operations: 3 },
      ]);
    if (rest[0] === "operations") return page(operations);
    if (rest[0] === "sources") return page(sources);
    if (rest[0] === "openapi.json") return mockDemoOpenAPI(q);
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
        { operation: op, ...(correlations[op.id] ? { correlation: correlations[op.id] } : {}) },
      );
    if (rest.length === 3 && rest[2] === "parameters") return page(parameters[op.id] ?? []);
    const cursor = q?.get("cursor") ?? null;
    if (rest.length === 3 && rest[2] === "schema") return schemaPage(op, cursor);
    if (rest.length === 3 && rest[2] === "claim-changes") return claimChangesPage(op, cursor);
    if (rest.length === 5 && rest[2] === "parameters" && rest[4] === "evidence") {
      const p = (parameters[op.id] ?? []).find((x) => x.id === rest[3]);
      if (!p) throw Object.assign(new Error("not found"), { status: 404 });
      return evidencePage(op, p);
    }
  }
  if (rest[0] === "sources" && rest[2] === "revisions" && rest.length === 3) return page([]);
  return undefined;
}
