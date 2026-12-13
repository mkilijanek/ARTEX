// Deterministic synthetic fixtures for the UX benchmark (issue #288, UX-025). The same (seed, FIXTURE_VERSION, size)
// always yields byte-identical data; the fingerprint pins that. No clock, no Math.random, no production data.
import { createHash } from "node:crypto";

export const FIXTURE_VERSION = "ux-bench-fixtures/1";
export const SIZES = {
  small: { findings: 200, traffic: 1_000, graphNodes: 50, tasks: 10, assets: 50 },
  full: { findings: 10_000, traffic: 100_000, graphNodes: 5_000, tasks: 200, assets: 2_000 },
};
const EPOCH = Date.UTC(2026, 0, 1);
const SEVERITIES = ["critical", "high", "medium", "low"];
const CLASSES = ["xss", "sqli", "ssrf", "idor", "open-redirect", "csrf", "info-leak", "auth-bypass"];
const METHODS = ["GET", "POST", "PUT", "DELETE"];
const STATUSES = [200, 200, 200, 301, 302, 400, 401, 403, 404, 500];

/** mulberry32: a small seeded PRNG, stable across Node versions (integer arithmetic only). */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, xs) => xs[Math.floor(r() * xs.length)];
const iso = (i) => new Date(EPOCH + i * 1000).toISOString();
const pad = (n, w) => String(n).padStart(w, "0");

export function makeFindings(seed, n) {
  const r = rng(seed);
  const out = [];
  for (let i = 0; i < n; i++) {
    const vulnclass = pick(r, CLASSES);
    out.push({
      id: `F-${pad(i + 1, 6)}`,
      vulnclass,
      name: `${vulnclass} on host-${pad(Math.floor(r() * 500), 3)}.synthetic.invalid`,
      severity: pick(r, SEVERITIES),
      status: "pending",
      summary: `Synthetic finding ${i + 1}`,
      evidence: `evidence-${pad(Math.floor(r() * 1e6), 6)}`,
      ts: iso(i),
    });
  }
  return out;
}

export function makeTraffic(seed, n) {
  const r = rng(seed ^ 0x9e3779b9);
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push({
      id: `T-${pad(i + 1, 7)}`,
      ts: iso(i),
      host: `host-${pad(Math.floor(r() * 500), 3)}.synthetic.invalid`,
      method: pick(r, METHODS),
      url: `/path/${Math.floor(r() * 1000)}?q=${Math.floor(r() * 1e6)}`,
      status: pick(r, STATUSES),
      content_type: "application/json",
      resp_len: Math.floor(r() * 50_000),
    });
  }
  return out;
}

export function makeGraph(seed, nodes) {
  const r = rng(seed ^ 0x85ebca6b);
  const ns = [];
  const es = [];
  for (let i = 0; i < nodes; i++) {
    ns.push({ id: `N-${pad(i, 5)}`, kind: pick(r, ["host", "service", "finding"]) });
    if (i > 0) es.push({ from: `N-${pad(Math.floor(r() * i), 5)}`, to: `N-${pad(i, 5)}` });
  }
  return { nodes: ns, edges: es };
}

export function makeTasks(seed, n) {
  const r = rng(seed ^ 0xc2b2ae35);
  return Array.from({ length: n }, (_, i) => ({
    id: `K-${pad(i + 1, 4)}`,
    description: `Synthetic task ${i + 1}`,
    state: pick(r, ["pending", "running", "done", "blocked"]),
  }));
}

export function makeAssets(seed, n) {
  const r = rng(seed ^ 0x27d4eb2f);
  return Array.from({ length: n }, (_, i) => ({
    id: `A-${pad(i + 1, 5)}`,
    host: `asset-${pad(i, 5)}.synthetic.invalid`,
    port: pick(r, [22, 80, 443, 8080, 8443]),
  }));
}

/** Builds the whole dataset plus the oracle (ground truth) the journeys are judged against. */
export function makeDataset(seed, sizeName) {
  const sz = SIZES[sizeName];
  if (!sz) throw new Error(`unknown fixture size: ${sizeName}`);
  const findings = makeFindings(seed, sz.findings);
  const r = rng(seed ^ 0x165667b1);
  const knownIndex = Math.floor(r() * findings.length);
  const triageIds = findings.slice(0, 20).map((f) => f.id);
  const triage = Object.fromEntries(triageIds.map((id) => [id, r() < 0.5 ? "confirmed" : "false_positive"]));
  return {
    meta: { fixtureVersion: FIXTURE_VERSION, seed, size: sizeName, ...sz },
    findings,
    traffic: makeTraffic(seed, sz.traffic),
    graph: makeGraph(seed, sz.graphNodes),
    tasks: makeTasks(seed, sz.tasks),
    assets: makeAssets(seed, sz.assets),
    oracle: { knownFindingId: findings[knownIndex].id, triage },
  };
}

/** SHA-256 over the dataset, hashed row by row so 100k rows do not build one giant string. */
export function fingerprint(ds) {
  const h = createHash("sha256");
  h.update(JSON.stringify(ds.meta));
  for (const k of ["findings", "traffic", "tasks", "assets"]) {
    h.update(k);
    for (const row of ds[k]) h.update(JSON.stringify(row));
  }
  h.update(JSON.stringify(ds.graph));
  h.update(JSON.stringify(ds.oracle));
  return h.digest("hex");
}
