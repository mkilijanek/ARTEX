// Accessibility regression suite, static layer (issue #287, UX-024). See docs/ux-accessibility-baseline.md for the
// method and for what this layer cannot prove. Run: npm test (or node --test src/lib/a11y-static.test.mjs).
// To accept an intentional change of the baseline: UPDATE_A11Y_BASELINE=1 npm test, then review the diff.
import { countByRuleFile, RULES, scanSource, scanTree } from "./a11y-static.mjs";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = join(here, "..", "..");
const baselinePath = join(here, "a11y-baseline.json");
const rulesOf = (src, rel = "src/x.tsx") => scanSource(rel, src).map((f) => f.rule);

// Rule self-tests: each rule must fire on a bad fixture and stay quiet on the good one, otherwise the baseline
// below could be "clean" only because a rule broke.
test("img-alt", () => {
  assert.deepEqual(rulesOf("const a = <img src='x' />;"), ["img-alt"]);
  assert.deepEqual(rulesOf("const a = <img src='x' alt='' />;"), []);
});

test("icon-only-name", () => {
  const head = 'import { Settings } from "lucide-react";\n';
  assert.deepEqual(rulesOf(`${head}const a = <Button><Settings /></Button>;`), ["icon-only-name"]);
  assert.deepEqual(rulesOf(`${head}const a = <Button aria-label="Settings"><Settings /></Button>;`), []);
  assert.deepEqual(rulesOf(`${head}const a = <Button><Settings /> Settings</Button>;`), []);
  assert.deepEqual(
    rulesOf(`${head}const a = <Button><Settings /><span className="sr-only">Settings</span></Button>;`),
    [],
  );
});

test("click-on-static", () => {
  assert.deepEqual(rulesOf("const a = <div onClick={f} />;"), ["click-on-static"]);
  assert.deepEqual(rulesOf("const a = <div role='button' tabIndex={0} onClick={f} />;"), ["click-on-static"]);
  assert.deepEqual(rulesOf("const a = <div role='button' tabIndex={0} onClick={f} onKeyDown={g} />;"), []);
  assert.deepEqual(rulesOf("const a = <button onClick={f} />;"), []);
});

test("positive-tabindex", () => {
  assert.deepEqual(rulesOf("const a = <div tabIndex={3} />;"), ["positive-tabindex"]);
  assert.deepEqual(rulesOf("const a = <div tabIndex={0} />;"), []);
  assert.deepEqual(rulesOf("const a = <div tabIndex={-1} />;"), []);
});

test("outline-no-focus", () => {
  assert.deepEqual(rulesOf("const a = <div className='outline-none' />;"), ["outline-no-focus"]);
  assert.deepEqual(rulesOf("const a = <div className='outline-none focus-visible:ring-2' />;"), []);
});

test("control-no-name", () => {
  assert.deepEqual(rulesOf("const a = <input type='text' />;"), ["control-no-name"]);
  assert.deepEqual(rulesOf("const a = <input aria-label='q' />;"), []);
  assert.deepEqual(rulesOf("const a = <label>Name <input /></label>;"), []);
  assert.deepEqual(rulesOf("const a = <input type='hidden' />;"), []);
});

test("custom-dialog", () => {
  assert.deepEqual(rulesOf("const a = <div role='dialog' />;"), ["custom-dialog"]);
  assert.deepEqual(rulesOf("const a = <div role='dialog' />;", "src/components/ui/dialog.tsx"), []);
});

test("scan is deterministic and sorted", () => {
  const a = scanTree(join(webRoot, "src"), webRoot);
  const b = scanTree(join(webRoot, "src"), webRoot);
  assert.deepEqual(a, b);
  for (const f of a) assert.ok(f.rule in RULES);
});

// Ratchet: counts per rule and file may not grow (a new violation fails), and may not shrink silently either (the
// baseline must be tightened in the same change, so fixed defects cannot come back unnoticed).
test("static a11y findings match the committed baseline", () => {
  const current = countByRuleFile(scanTree(join(webRoot, "src"), webRoot));
  if (process.env.UPDATE_A11Y_BASELINE === "1") {
    writeFileSync(baselinePath, `${JSON.stringify({ version: 1, counts: current }, null, 2)}\n`);
    return;
  }
  const base = JSON.parse(readFileSync(baselinePath, "utf8"));
  assert.equal(base.version, 1);
  const worse = [];
  const better = [];
  for (const k of new Set([...Object.keys(current), ...Object.keys(base.counts)])) {
    const c = current[k] ?? 0;
    const b = base.counts[k] ?? 0;
    if (c > b) worse.push(`${k}: ${b} -> ${c}`);
    if (c < b) better.push(`${k}: ${b} -> ${c}`);
  }
  assert.deepEqual(worse, [], "new accessibility violations; fix them rather than raising the baseline");
  assert.deepEqual(better, [], "violations fixed; tighten the baseline with UPDATE_A11Y_BASELINE=1");
});

// Document-level and primitive-level checks that a rendered-DOM suite would otherwise cover.
test("root layout declares the document language", () => {
  assert.match(readFileSync(join(webRoot, "src/app/layout.tsx"), "utf8"), /<html[^>]*\blang=/);
});

test("modal primitives are built on libraries that trap and restore focus", () => {
  for (const f of ["dialog", "alert-dialog", "sheet", "drawer"]) {
    const src = readFileSync(join(webRoot, "src/components/ui", `${f}.tsx`), "utf8");
    assert.match(src, /from "(radix-ui|vaul|@base-ui\/react[^"]*)"/, `${f}.tsx must wrap a focus-managing primitive`);
  }
});

test("button primitive keeps a visible keyboard focus style", () => {
  assert.match(readFileSync(join(webRoot, "src/components/ui/button.tsx"), "utf8"), /focus-visible:/);
});

// KNOWN DEFECT (recorded, not fixed here): globals.css has no global prefers-reduced-motion rule (only the shimmer utility in the built CSS has one). The assertion pins the
// current state so adding the rule flips this test and forces the baseline note below to be removed.
test("reduced-motion support is tracked as a known defect", () => {
  const css = readFileSync(join(webRoot, "src/app/globals.css"), "utf8");
  const has = /prefers-reduced-motion/.test(css);
  assert.equal(has, false, "prefers-reduced-motion rule now exists: delete this known-defect test and update the doc");
});
