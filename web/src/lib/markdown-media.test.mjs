import { blockedImageLabel, markdownImage } from "./markdown-media.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

const PNG =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

test("inline raster data images are shown", () => {
  for (const src of [PNG, "data:image/jpeg;base64,/9j/", "data:image/gif;base64,R0lG", "data:image/webp;base64,UklG"]) {
    assert.deepEqual(markdownImage(src), { kind: "inline", src });
  }
});

test("every source that would fetch is blocked", () => {
  const cases = [
    ["https://collector.example/p.png?d=secret", true],
    ["http://collector.example/p.png", true],
    ["HTTPS://collector.example/p.png", true],
    ["//collector.example/p.png", false],
    ["/api/tasks", false],
    ["api/tasks", false],
    ["./x.png", false],
    ["blob:http://127.0.0.1/abc", false],
    ["data:image/svg+xml;base64,PHN2Zz4=", false],
    ["data:image/png,rawnotbase64", false],
    ["data:text/html;base64,PGgxPg==", false],
    ["javascript:alert(1)", false],
    ["ftp://collector.example/p.png", false],
    ["file:///etc/passwd", false],
    [" https://collector.example/p.png", true],
    ["", false],
  ];
  for (const [src, openable] of cases) {
    const got = markdownImage(src);
    assert.equal(got.kind, "blocked", src);
    assert.equal(got.openable, openable, src);
  }
  assert.equal(markdownImage(undefined).kind, "blocked");
  assert.equal(markdownImage(42).kind, "blocked");
});

test("the placeholder names the image like the PDF export", () => {
  assert.equal(blockedImageLabel("chart"), "[image: chart]");
  assert.equal(blockedImageLabel(""), "[image: untitled]");
  assert.equal(blockedImageLabel(undefined), "[image: untitled]");
});
