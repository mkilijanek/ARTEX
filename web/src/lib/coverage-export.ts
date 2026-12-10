// Pure builders for the asset coverage graph export. They take exactly the data the graph is
// rendered from (nodes/edges as returned by the coverage API), so nothing else can leak.
import { buildCsv, buildJson } from "./data-export.ts";
import type { CoverageGraphEdge, CoverageGraphNode } from "./types";

export const COVERAGE_CSV_HEADERS = [
  "record_type",
  "key",
  "kind",
  "label",
  "tested",
  "in_scope",
  "asset_id",
  "company_id",
  "domain",
  "root_domain",
  "ip",
  "url",
  "port",
  "service_type",
  "app_name",
  "page_title",
  "status_code",
  "source",
  "target",
];

// One CSV: a "node" row per node and an "edge" row per edge (source/target hold node keys).
export function coverageCsv(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  opts: { bom?: boolean } = {},
): string {
  const rows: unknown[][] = [];
  for (const n of nodes) {
    rows.push([
      "node",
      n.key,
      n.kind,
      n.label,
      n.tested,
      n.in_scope,
      n.asset_id,
      n.company_id,
      n.domain,
      n.root_domain,
      n.ip,
      n.url,
      n.port,
      n.service_type,
      n.app_name,
      n.page_title,
      n.status_code,
      "",
      "",
    ]);
  }
  for (const e of edges) {
    rows.push(["edge", ...new Array(COVERAGE_CSV_HEADERS.length - 3).fill(""), e.src, e.dst]);
  }
  return buildCsv(COVERAGE_CSV_HEADERS, rows, opts);
}

export function coverageJson(
  taskId: string,
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  now: Date = new Date(),
): string {
  return buildJson({ task_id: taskId, exported_at: now.toISOString(), nodes, edges });
}
