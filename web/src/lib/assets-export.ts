// Pure builders for the "export all rows" feature of the assets views (task Test assets tab and the global page).
import { buildCsvFromRecords, buildJson } from "./data-export.ts";
import type { Asset } from "./types";

export const ASSET_EXPORT_COLUMNS = [
  "id",
  "type",
  "domain",
  "root_domain",
  "ip",
  "c_segment",
  "port",
  "icp",
  "bound_domains",
  "open_ports",
  "record_type",
  "record_value",
  "app_name",
  "category",
  "page_title",
  "url",
  "service_type",
  "service_name",
  "status_code",
  "content_length",
  "technologies",
  "auth",
  "method",
  "params",
  "last_seen",
  "task_source",
  "task_source_summary",
];

// Same fields the tables show. Auth is reduced to what the UI shows (type or username): secrets
// that may sit in the auth objects, and the free-form `extra` blob, are never exported.
export function assetExportRecord(a: Asset): Record<string, unknown> {
  return {
    id: a.id,
    type: a.type,
    domain: a.domain,
    root_domain: a.root_domain,
    ip: a.ip,
    c_segment: a.c_segment,
    port: a.port,
    icp: a.icp,
    bound_domains: a.bound_domains ?? [],
    open_ports: (a.open_ports ?? []).map((p) => (p.service ? `${p.port}/${p.service}` : String(p.port))),
    record_type: a.record_type,
    record_value: a.record_value,
    app_name: a.app_name,
    category: a.category,
    page_title: a.page_title,
    url: a.url,
    service_type: a.service_type,
    service_name: a.service_name,
    status_code: a.status_code,
    content_length: a.content_length,
    technologies: a.technologies ?? [],
    auth: (a.auth ?? []).map((x) => {
      const item = x as Record<string, unknown>;
      return String(item.type || item.username || "Auth");
    }),
    method: a.method,
    params: (a.params ?? []).map((x) => {
      const item = x as Record<string, unknown>;
      return item.name ? `${item.name}(${item.location || item.in || "?"})` : "?";
    }),
    last_seen: a.last_seen,
    task_source: a.task_source,
    task_source_summary: a.task_source_summary,
  };
}

export const assetsExportRecords = (assets: Asset[]) => assets.map(assetExportRecord);
export const assetsCsv = (assets: Asset[], opts: { bom?: boolean } = {}) =>
  buildCsvFromRecords(ASSET_EXPORT_COLUMNS, assetsExportRecords(assets), opts);
export const assetsJson = (assets: Asset[]) => buildJson(assetsExportRecords(assets));
