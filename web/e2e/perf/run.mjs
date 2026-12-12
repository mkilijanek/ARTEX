// Browser runner for the UX benchmark (issue #288). It drives scripted journeys against the NON-mock static export with
// the #302 fixtures served by an in-test fake API (fake-api.mjs), measures them and writes `ux-bench-raw/1` samples plus
// the recomputable report. Journeys without a scripted flow here are listed as NOT_RUN in the docs, never faked.
//
//   NEXT_EXPORT=1 npm run build:static && cp -r out out-fixture      (non-mock export; kept apart from the mock one)
//   node e2e/perf/run.mjs --browser chromium --size full --runs 20 --warmup 2 --out bench/ux-baseline
//   node e2e/perf/run.mjs --smoke                                    (CI: small, 3 runs, oracles only, no baseline compare)

import { chromium, firefox } from "@playwright/test";

import { makeDataset } from "../../src/lib/ux-bench/fixtures.mjs";
import { judge } from "../../src/lib/ux-bench/journeys.mjs";
import { buildReport, SCHEMA, validateRaw } from "../../src/lib/ux-bench/metrics.mjs";
import { installFakeApi } from "./fake-api.mjs";
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const webDir = join(here, "..", "..");

function arg(name, def) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : def;
}
const smoke = process.argv.includes("--smoke");
const browserName = arg("browser", "chromium");
const size = smoke ? "small" : arg("size", "full");
const runs = Number(smoke ? 3 : arg("runs", 20));
const warmup = Number(smoke ? 1 : arg("warmup", 2));
const outBase = arg("out", null);
const port = Number(arg("port", 4175));
const seed = 42;
const VIEWPORT = { width: 1280, height: 720 };

const ds = makeDataset(seed, size);
const pad6 = (n) => String(n).padStart(6, "0");

// ---- page-side instrumentation (installed before any app script) ----
const initScript = () => {
  localStorage.setItem("artex_token", "synthetic");
  window.__lt = { n: 0, ms: 0 };
  try {
    if (PerformanceObserver.supportedEntryTypes?.includes("longtask")) {
      new PerformanceObserver((l) => {
        for (const e of l.getEntries()) {
          window.__lt.n += 1;
          window.__lt.ms += e.duration;
        }
      }).observe({ type: "longtask", buffered: true });
    } else window.__lt = null;
  } catch {
    window.__lt = null;
  }
  // React commit counter through the DevTools hook contract. If the production build never calls it the count stays 0
  // and the metric is recorded as null (unknown), never as 0.
  window.__commits = 0;
  window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
    supportsFiber: true,
    renderers: new Map(),
    inject: () => 1,
    checkDCE: () => undefined,
    onCommitFiberRoot: () => {
      window.__commits += 1;
    },
    onCommitFiberUnmount: () => undefined,
    onPostCommitFiberRoot: () => undefined,
  };
};

const rowsText = (page) => page.evaluate(() => [...document.querySelectorAll("tbody tr")].map((tr) => tr.innerText));
const waitRows = (page, n) =>
  page.waitForFunction((count) => document.querySelectorAll("tbody tr").length >= count, n, {
    polling: "raf",
    timeout: 30_000,
  });

// A journey: setup (not measured) -> measured segment -> observation judged by an oracle.
const JOURNEY_DEFS = {
  "findings-cold-load": {
    interactions: 1,
    async setup() {
      // Cold load: the measured segment is the navigation itself.
    },
    async measure(page, base) {
      await page.goto(`${base}/function/findings/`);
      await waitRows(page, 20);
    },
    async judge(page) {
      const rows = await rowsText(page);
      const ok = rows.length === 20 && (await page.locator("main").innerText()).includes(String(ds.findings.length));
      return ok ? { ok: true } : { ok: false, reason: `rows=${rows.length}` };
    },
  },
  "find-known-finding": {
    interactions: 1,
    async setup(page, base) {
      await page.goto(`${base}/function/findings/`);
      await waitRows(page, 20);
    },
    async measure(page) {
      const needle = `Synthetic finding ${Number(ds.oracle.knownFindingId.slice(2))}`;
      await page
        .getByLabel("Search findings")
        .or(page.getByPlaceholder("Search findings"))
        .first()
        .fill(ds.oracle.knownFindingId);
      await page.waitForFunction(
        (t) => {
          const rows = [...document.querySelectorAll("tbody tr")];
          return rows.length === 1 && rows.some((r) => r.innerText.includes(t));
        },
        needle,
        { polling: "raf", timeout: 30_000 },
      );
    },
    async judge(page) {
      const rows = await rowsText(page);
      const m = rows.map((r) => r.match(/Synthetic finding (\d+)/)?.[1]).filter(Boolean);
      const wanted = Number(ds.oracle.knownFindingId.slice(2));
      const hit = m.find((x) => Number(x) === wanted);
      // The UI shows the summary "Synthetic finding N"; the fixture maps N to the id F-00000N, which #302's judge() checks.
      return judge("find-known-finding", { findingId: hit ? `F-${pad6(Number(hit))}` : null }, ds);
    },
  },
  "filter-scroll": {
    interactions: 2,
    async setup(page, base) {
      await page.goto(`${base}/function/findings/`);
      await waitRows(page, 20);
    },
    async measure(page) {
      await page
        .getByTitle("Filter by Critical severity")
        .or(page.getByLabel("Filter by Critical severity"))
        .first()
        .click();
      await page.waitForFunction(
        () => {
          const rows = [...document.querySelectorAll("tbody tr")];
          return rows.length === 20 && rows.every((r) => /\bCritical\b/.test(r.innerText));
        },
        null,
        { polling: "raf", timeout: 30_000 },
      );
      await page.mouse.move(640, 400);
      await page.mouse.wheel(0, 2000);
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
    },
    async judge(page) {
      const rows = await rowsText(page);
      // Local oracle (no data oracle exists in #302 for this UI journey): every shown row is Critical and the page is full.
      return rows.length === 20 && rows.every((r) => /\bCritical\b/.test(r))
        ? { ok: true }
        : { ok: false, reason: "rows are not all Critical" };
    },
  },
  "route-nav-findings-to-traffic": {
    interactions: 1,
    async setup(page, base) {
      await page.goto(`${base}/function/findings/`);
      await waitRows(page, 20);
    },
    async measure(page) {
      await page.getByRole("link", { name: "Traffic", exact: true }).click();
      await page.waitForFunction(() => document.querySelectorAll("tbody tr").length >= 50, null, {
        polling: "raf",
        timeout: 30_000,
      });
    },
    async judge(page) {
      const rows = await rowsText(page);
      const text = await page.locator("main").innerText();
      return rows.length === 50 && text.includes(String(ds.traffic.length))
        ? { ok: true }
        : { ok: false, reason: `rows=${rows.length}` };
    },
  },
  "traffic-cold-load": {
    interactions: 1,
    async setup() {
      // Cold load: the measured segment is the navigation itself.
    },
    async measure(page, base) {
      await page.goto(`${base}/function/traffic/`);
      await waitRows(page, 50);
    },
    async judge(page) {
      const rows = await rowsText(page);
      const text = await page.locator("main").innerText();
      return rows.length === 50 && text.includes(String(ds.traffic.length))
        ? { ok: true }
        : { ok: false, reason: `rows=${rows.length}` };
    },
  },
};

async function oneSample(browser, name, base, isChromium) {
  const def = JOURNEY_DEFS[name];
  const ctx = await browser.newContext({ viewport: VIEWPORT });
  const page = await ctx.newPage();
  const counters = { apiCalls: 0, unknown: new Set() };
  const acc = { requests: 0, bytes: 0, pending: [] };
  let counting = false;
  page.on("response", (r) => {
    if (!counting) return;
    acc.requests += 1;
    acc.pending.push(
      r
        .body()
        .then((b) => b.length)
        .catch(() => null),
    );
  });
  await page.addInitScript(initScript);
  await installFakeApi(page, ds, counters);
  const cdp = isChromium ? await ctx.newCDPSession(page) : null;
  if (cdp) await cdp.send("Performance.enable");
  try {
    await def.setup(page, base);
    // A cold-load journey starts on about:blank: the counters of the page it opens start at zero.
    const blank = page.url() === "about:blank";
    const lt0 = blank ? { n: 0, ms: 0 } : await page.evaluate(() => (window.__lt ? { ...window.__lt } : null));
    const c0 = blank ? 0 : await page.evaluate(() => window.__commits);
    counting = true;
    const t0 = performance.now();
    await def.measure(page, base);
    const durationMs = performance.now() - t0;
    counting = false;
    const verdict = await def.judge(page);
    const sizes = await Promise.all(acc.pending);
    const lt1 = await page.evaluate(() => (window.__lt ? { ...window.__lt } : null));
    const c1 = await page.evaluate(() => window.__commits);
    let heapBytes = null;
    if (cdp) {
      await cdp.send("HeapProfiler.collectGarbage");
      const { metrics } = await cdp.send("Performance.getMetrics");
      heapBytes = metrics.find((m) => m.name === "JSHeapUsedSize")?.value ?? null;
    }
    const totalCommits = c1;
    return {
      sample: {
        journey: name,
        ok: verdict.ok === true,
        ...(verdict.ok ? {} : { reason: verdict.reason ?? "oracle failed" }),
        durationMs: Math.round(durationMs * 10) / 10,
        interactions: def.interactions,
        requests: acc.requests,
        payloadBytes: sizes.every((s) => s !== null) ? sizes.reduce((a, b) => a + b, 0) : null,
        heapBytes,
        longTasks: lt0 && lt1 ? lt1.n - lt0.n : null,
        longTaskMs: lt0 && lt1 ? Math.round(lt1.ms - lt0.ms) : null,
        // Commits of the measured segment; null when the page never reported any commit (hook not called by this build).
        renderCommits: totalCommits > 0 ? c1 - c0 : null,
      },
      unknown: [...counters.unknown],
    };
  } finally {
    await ctx.close();
  }
}

function sh(cmd, args) {
  try {
    return execFileSync(cmd, args, { cwd: webDir, encoding: "utf8" }).trim();
  } catch {
    return null;
  }
}

async function main() {
  const outDir = process.env.E2E_OUT_DIR ?? join(webDir, "out-fixture");
  const server = spawn(process.execPath, [join(here, "..", "static-server.mjs")], {
    env: { ...process.env, E2E_OUT_DIR: outDir, E2E_PORT: String(port) },
    stdio: "ignore",
  });
  const base = `http://127.0.0.1:${port}`;
  try {
    for (let i = 0; ; i++) {
      try {
        if ((await fetch(`${base}/function/findings/`)).ok) break;
      } catch {
        // not listening yet
      }
      if (i > 50) throw new Error("static server did not start");
      await new Promise((r) => setTimeout(r, 100));
    }
    const type = browserName === "firefox" ? firefox : chromium;
    const browser = await type.launch();
    const isChromium = browserName === "chromium";
    const names = Object.keys(JOURNEY_DEFS);
    const samples = [];
    const unknown = new Set();
    for (let run = 0; run < warmup + runs; run++) {
      for (const name of names) {
        const { sample, unknown: u } = await oneSample(browser, name, base, isChromium);
        for (const x of u) unknown.add(x);
        samples.push({ run, phase: run < warmup ? "warmup" : "measure", ...sample });
      }
    }
    const version = browser.version();
    await browser.close();
    const raw = {
      schema: SCHEMA,
      manifest: {
        sourceSha: sh("git", ["rev-parse", "HEAD"]),
        node: process.version,
        os: `${os.type()} ${os.release()} ${os.arch()}`,
        cpu: os.cpus()[0]?.model ?? null,
        ramBytes: os.totalmem(),
        browser: `${browserName} ${version}`,
        viewport: `${VIEWPORT.width}x${VIEWPORT.height}`,
        role: "admin",
        fixtureVersion: ds.meta.fixtureVersion,
        seed,
        size,
      },
      samples,
    };
    validateRaw(raw);
    const report = buildReport(raw);
    const failed = samples.filter((s) => s.phase === "measure" && !s.ok);
    console.log(
      `samples=${samples.length} failed(measure)=${failed.length} unknownEndpoints=${JSON.stringify([...unknown])}`,
    );
    for (const [j, a] of Object.entries(report.aggregates)) {
      console.log(
        `${j}: n=${a.n} fail=${a.failures} p50=${a.metrics.durationMs.p50}ms p95=${a.metrics.durationMs.p95}`,
      );
    }
    if (outBase) {
      mkdirSync(dirname(join(webDir, outBase)), { recursive: true });
      writeFileSync(join(webDir, `${outBase}.raw.json`), `${JSON.stringify(raw, null, 2)}\n`);
      writeFileSync(join(webDir, `${outBase}.report.json`), `${JSON.stringify(report, null, 2)}\n`);
    }
    if (failed.length) {
      console.error("FAILED samples:", JSON.stringify(failed.slice(0, 5)));
      process.exitCode = 1;
    }
  } finally {
    server.kill();
  }
}

await main();
