// Gate over the real-backend Playwright JSON report (#325): the run counts only when every expected browser ran at
// least the minimum number of tests and every one of them passed on its first attempt. A skipped, flaky (passed on a
// retry), failed or missing test fails the gate, and so does a report with no tests at all.
//
//   node e2e-real/check-report.mjs <report.json> <min-per-browser> <browser>...
import { readFileSync } from "node:fs";

const [file, minArg, ...browsers] = process.argv.slice(2);
const min = Number.parseInt(minArg ?? "", 10);
if (!file || !Number.isInteger(min) || min < 1 || browsers.length === 0) {
  console.error("usage: check-report.mjs <report.json> <min-per-browser> <browser>...");
  process.exit(2);
}

const report = JSON.parse(readFileSync(file, "utf8"));
const counts = new Map();
const problems = [];
if (Array.isArray(report.errors) && report.errors.length > 0)
  problems.push(`${report.errors.length} error(s) outside the tests (global setup, a spec file)`);

function walk(suite) {
  for (const s of suite.suites ?? []) walk(s);
  for (const spec of suite.specs ?? []) {
    for (const t of spec.tests ?? []) {
      const c = counts.get(t.projectName) ?? { passed: 0, failed: 0, flaky: 0, skipped: 0 };
      const name = `${t.projectName} › ${spec.file} › ${spec.title}`;
      if (t.status === "expected") c.passed++;
      else if (t.status === "flaky") {
        c.flaky++;
        problems.push(`flaky: ${name}`);
      } else if (t.status === "skipped") {
        c.skipped++;
        problems.push(`skipped: ${name}`);
      } else {
        c.failed++;
        problems.push(`failed: ${name}`);
      }
      counts.set(t.projectName, c);
    }
  }
}
for (const s of report.suites ?? []) walk(s);

for (const b of browsers) {
  const c = counts.get(b);
  if (!c) {
    problems.push(`${b}: no tests ran`);
    continue;
  }
  console.log(
    `${b}: passed=${c.passed} failed=${c.failed} flaky=${c.flaky} skipped=${c.skipped} (minimum passed: ${min})`,
  );
  if (c.passed < min) problems.push(`${b}: ${c.passed} passed, fewer than the minimum ${min}`);
}
for (const p of counts.keys()) if (!browsers.includes(p)) problems.push(`unexpected project ${p}`);

if (problems.length > 0) {
  for (const p of problems) console.error(`::error::real-backend e2e: ${p}`);
  process.exit(1);
}
console.log("real-backend e2e: OK");
