// Raw-sample schema, aggregation, comparability and report recomputation for the UX benchmark (issue #288).
// Unknown measurements are null and are never replaced by zero. Warmup samples are kept but never aggregated.
export const SCHEMA = "ux-bench-raw/1";
export const MIN_N_FOR_P95 = 20;
export const MANIFEST_KEYS = [
  "sourceSha",
  "node",
  "os",
  "cpu",
  "ramBytes",
  "browser",
  "viewport",
  "role",
  "fixtureVersion",
  "seed",
  "size",
];
export const COMPARE_KEYS = [
  "node",
  "os",
  "cpu",
  "ramBytes",
  "browser",
  "viewport",
  "role",
  "fixtureVersion",
  "seed",
  "size",
];
const METRICS = ["durationMs", "interactions", "requests", "payloadBytes", "heapBytes", "longTasks"];

/** Nearest-rank quantile (p in (0,1]) of numbers; null for an empty list. */
export function quantile(values, p) {
  if (!(p > 0 && p <= 1)) throw new Error("p must be in (0, 1]");
  const xs = values.filter((v) => v !== null && v !== undefined);
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.max(1, Math.ceil(p * s.length)) - 1];
}

/** Throws on a malformed raw document; null metrics are allowed, absent keys are not. */
export function validateRaw(raw) {
  if (!raw || raw.schema !== SCHEMA) throw new Error(`schema must be ${SCHEMA}`);
  for (const k of MANIFEST_KEYS)
    if (!(k in (raw.manifest ?? {}))) throw new Error(`manifest.${k} is missing (use null when unknown)`);
  if (!Array.isArray(raw.samples)) throw new Error("samples must be an array");
  for (const [i, s] of raw.samples.entries()) {
    if (!s.journey) throw new Error(`sample ${i}: journey missing`);
    if (s.phase !== "warmup" && s.phase !== "measure") throw new Error(`sample ${i}: phase must be warmup or measure`);
    if (typeof s.ok !== "boolean") throw new Error(`sample ${i}: ok must be boolean`);
    for (const m of METRICS)
      if (!(m in s)) throw new Error(`sample ${i}: metric ${m} is missing (use null when unknown)`);
  }
  return raw;
}

/** Aggregates measured samples per journey. A failed sample counts as a failure and its metrics are excluded. */
export function aggregate(raw) {
  validateRaw(raw);
  const byJourney = {};
  for (const s of raw.samples) {
    if (s.phase !== "measure") continue;
    byJourney[s.journey] ??= { n: 0, failures: 0, values: Object.fromEntries(METRICS.map((m) => [m, []])) };
    const a = byJourney[s.journey];
    a.n += 1;
    if (!s.ok) {
      a.failures += 1;
      continue;
    }
    for (const m of METRICS) a.values[m].push(s[m]);
  }
  const out = {};
  for (const j of Object.keys(byJourney).sort()) {
    const a = byJourney[j];
    const metrics = {};
    for (const m of METRICS) {
      const known = a.values[m].filter((v) => v !== null && v !== undefined);
      metrics[m] = {
        known: known.length,
        p50: known.length ? quantile(known, 0.5) : null,
        p95: known.length >= MIN_N_FOR_P95 ? quantile(known, 0.95) : null,
      };
    }
    out[j] = { n: a.n, failures: a.failures, metrics };
  }
  return out;
}

export function buildReport(raw) {
  return { schema: "ux-bench-report/1", manifest: raw.manifest, aggregates: aggregate(raw) };
}

/** Recomputes the aggregates from the raw samples and throws when the report disagrees. */
export function verifyReport(report, raw) {
  const fresh = JSON.stringify(buildReport(raw));
  if (JSON.stringify(report) !== fresh) throw new Error("report does not match a recomputation from the raw samples");
  return true;
}

/** Candidate and baseline are comparable only when every environment key is equal; returns the differing keys. */
export function incompatibilities(baseline, candidate) {
  return COMPARE_KEYS.filter((k) => JSON.stringify(baseline.manifest[k]) !== JSON.stringify(candidate.manifest[k]));
}
