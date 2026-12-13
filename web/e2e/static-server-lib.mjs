// Static server factory for the `build:static` export (web/out), used only by the Playwright suites. It has no
// import.meta so that Playwright's CommonJS transform can load it from a spec; the CLI is e2e/static-server.mjs.
// Minimal static server for the `build:static` export (web/out), used only by the Playwright suites.
// No dependency: the export has trailingSlash=true, so /a/b/ maps to out/a/b/index.html. Binds to 127.0.0.1 only.
// `createStaticServer` is also used by specs that need their own server with a request log (finding-report-export.spec.ts):
// the log of served paths is a browser-independent oracle for "this asset was (not) requested", including requests made
// by Web Workers, which not every browser reports to the page.
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".txt": "text/plain; charset=utf-8",
};

/** @param {string} rootDir @param {(path: string) => void} [onRequest] called with the URL path of every request */
export function createStaticServer(rootDir, onRequest) {
  const root = resolve(rootDir);
  return createServer((req, res) => {
    let path;
    try {
      path = normalize(decodeURIComponent(new URL(req.url ?? "/", "http://x").pathname));
    } catch {
      res.writeHead(400).end();
      return;
    }
    onRequest?.(path);
    let file = join(root, path);
    if (file !== root && !file.startsWith(root + sep)) {
      res.writeHead(403).end();
      return;
    }
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, "index.html");
    if (!existsSync(file)) file = join(root, "404.html");
    const found = existsSync(file) && !file.endsWith("404.html") ? 200 : 404;
    if (!existsSync(file)) {
      res.writeHead(404).end("not found");
      return;
    }
    res.writeHead(found, { "Content-Type": TYPES[extname(file)] ?? "application/octet-stream" });
    createReadStream(file).pipe(res);
  });
}
