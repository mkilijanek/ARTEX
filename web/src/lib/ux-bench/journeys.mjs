// Scripted journeys and their oracles (issue #288). A journey is judged by the observed outcome, not by
// completion: a wrong outcome is a failed sample no matter how fast it was.
import { createHash } from "node:crypto";

export const JOURNEYS = [
  "find-known-finding",
  "finding-to-evidence",
  "triage-20",
  "find-blocked-reason",
  "reconstruct-event-history",
  "create-task-review-scope-no-start",
  "filter-scroll",
  "keyboard-only",
  "reconnect",
  "export-exact",
];

/** The exact CSV the export journey must produce for the fixture (header plus one row per finding). */
export function expectedExportCsv(ds) {
  const rows = ds.findings.map((f) => [f.id, f.severity, f.status, f.vulnclass].join(","));
  return `id,severity,status,vulnclass\n${rows.join("\n")}\n`;
}
export const sha256 = (s) => createHash("sha256").update(s).digest("hex");

/**
 * Judges one observation. `observed` shapes: find-known-finding {findingId}; triage-20 {decisions:{id:status}};
 * export-exact {csv}; create-task-review-scope-no-start {taskState}; other journeys have no oracle yet.
 * Returns { ok, reason }.
 */
export function judge(journey, observed, ds) {
  if (!JOURNEYS.includes(journey)) throw new Error(`unknown journey: ${journey}`);
  switch (journey) {
    case "find-known-finding":
      return observed?.findingId === ds.oracle.knownFindingId ? { ok: true } : { ok: false, reason: "wrong finding" };
    case "triage-20": {
      const d = observed?.decisions ?? {};
      const wrong = Object.entries(ds.oracle.triage)
        .filter(([id, v]) => d[id] !== v)
        .map(([id]) => id);
      return wrong.length === 0 ? { ok: true } : { ok: false, reason: `${wrong.length} wrong or missing decisions` };
    }
    case "export-exact":
      return typeof observed?.csv === "string" && sha256(observed.csv) === sha256(expectedExportCsv(ds))
        ? { ok: true }
        : { ok: false, reason: "export differs from the exact expected content" };
    case "create-task-review-scope-no-start":
      return observed?.taskState === "pending"
        ? { ok: true }
        : { ok: false, reason: "task was started or not created" };
    default:
      // No data oracle exists yet for the UI-only journeys; they stay failed (never silently passed) until a browser
      // runner supplies a judged observation.
      return { ok: false, reason: "no oracle defined for this journey yet" };
  }
}
