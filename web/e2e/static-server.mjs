// Minimal static server for the `build:static` export (web/out), used only by the Playwright suites.
// No dependency: the export has trailingSlash=true, so /a/b/ maps to out/a/b/index.html. Binds to 127.0.0.1 only.
// The server itself lives in static-server-lib.mjs (specs that need their own server with a request log use it too).

import { createStaticServer } from "./static-server-lib.mjs";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(process.env.E2E_OUT_DIR ?? fileURLToPath(new URL("../out", import.meta.url)));
const port = Number(process.env.E2E_PORT ?? 4173);

if (!existsSync(root)) {
  console.error(`static export not found at ${root}: run NEXT_PUBLIC_MOCK=1 npm run build:static first`);
  process.exit(1);
}

createStaticServer(root).listen(port, "127.0.0.1", () => console.log(`serving ${root} on http://127.0.0.1:${port}`));
