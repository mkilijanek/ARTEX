// Provenance of the PDF fonts (issue #311): the committed files, FONTS.json and the generated metrics module must be
// exactly what scripts/sync-pdf-fonts.mjs produces from the installed `geist` package (npm ci, pinned by the lockfile).

import { FONT_SPECS } from "./finding-report-font-metrics.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const web = fileURLToPath(new URL("../../", import.meta.url));
const manifest = JSON.parse(readFileSync(join(web, "public/fonts/pdf/FONTS.json"), "utf8"));

test("fonts, FONTS.json and metrics are reproducible from the geist package (sync-pdf-fonts --check)", () => {
  const out = execFileSync("node", ["scripts/sync-pdf-fonts.mjs", "--check"], { cwd: web, encoding: "utf8" });
  assert.match(out, /reproducible/);
});

test("FONTS.json records source package, version, integrity, licence and the SHA-256 of every file on disk", () => {
  assert.equal(manifest.source.package, "geist");
  assert.match(manifest.source.version, /^\d+\.\d+\.\d+$/);
  assert.match(manifest.source.integrity, /^sha512-/);
  assert.equal(manifest.license.spdx, "OFL-1.1");
  assert.ok(statSync(join(web, "public/fonts/pdf", manifest.license.file)).size > 1000);
  const lock = JSON.parse(readFileSync(join(web, "package-lock.json"), "utf8")).packages["node_modules/geist"];
  assert.equal(lock.version, manifest.source.version);
  assert.equal(lock.integrity, manifest.source.integrity);
  let total = 0;
  for (const [file, rec] of Object.entries(manifest.files)) {
    const buf = readFileSync(join(web, "public/fonts/pdf", file));
    assert.equal(createHash("sha256").update(buf).digest("hex"), rec.sha256, file);
    assert.equal(buf.length, rec.bytes, file);
    assert.equal(FONT_SPECS[rec.slot].sha256, rec.sha256);
    assert.equal(FONT_SPECS[rec.slot].path, `/fonts/pdf/${file}`);
    total += buf.length;
  }
  assert.equal(total, manifest.totalBytes);
  assert.ok(total <= 524_288, `PDF fonts ${total} B <= 524288 B`);
});

test("the licence text shipped next to the fonts is the one of the geist package", () => {
  const shipped = readFileSync(join(web, "public/fonts/pdf", manifest.license.file), "utf8");
  const pkg = readFileSync(join(web, "node_modules/geist/LICENSE.txt"), "utf8");
  assert.equal(shipped.trim(), pkg.trim());
});
