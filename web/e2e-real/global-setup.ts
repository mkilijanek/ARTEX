import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// Global setup of the real-backend ASM scenario (playwright.real-backend.config.ts). Opt-in: it refuses to run unless
// ARTEX_E2E_REAL_BACKEND=1. It
//   1. starts postgres:16-alpine (the CI image) on an OS-assigned loopback port, unless ARTEX_E2E_PG_DSN names one;
//   2. builds the server package's test binary and runs only TestASMRealBackendBrowserFixture, which seeds the
//      fixtures through the real persistence and serves the real handler plus the static export (out-fixture);
//   3. hands the manifest path to the spec (ARTEX_E2E_REAL_MANIFEST) and returns the teardown that closes the
//      server's stdin (it exits), then removes the container and the temporary directory.

const webDir = resolve(__dirname, "..");
const repoDir = resolve(webDir, "..");

function sh(cmd: string, args: string[], opts: { cwd?: string; timeout?: number } = {}): string {
  return execFileSync(cmd, args, { cwd: opts.cwd, timeout: opts.timeout ?? 120_000, encoding: "utf8" }).trim();
}

async function waitFor(what: string, ms: number, ok: () => boolean, failed?: () => string | null) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const f = failed?.();
    if (f) throw new Error(`${what}: ${f}`);
    if (ok()) return;
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${what}: timed out after ${ms} ms`);
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  if (process.env.ARTEX_E2E_REAL_BACKEND !== "1")
    throw new Error("the real-backend scenario is opt-in: set ARTEX_E2E_REAL_BACKEND=1");
  const staticDir = resolve(process.env.E2E_REAL_OUT_DIR ?? join(webDir, "out-fixture"));
  if (!existsSync(join(staticDir, "index.html")))
    throw new Error(`no non-mock static export at ${staticDir}: run npm run build:fixture first`);

  const work = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "artex-rbe-"));
  let container = "";
  let server: ChildProcess | null = null;
  const teardown = async () => {
    if (server && server.exitCode === null) {
      server.stdin?.end();
      const exited = new Promise<void>((r) => server?.once("exit", () => r()));
      const timer = setTimeout(() => server?.kill("SIGKILL"), 15_000);
      await exited;
      clearTimeout(timer);
    }
    if (container) {
      try {
        sh("docker", ["rm", "-f", "-v", container]);
      } catch (e) {
        console.error(`[real-backend] removing container ${container}: ${e}`);
      }
    }
    rmSync(work, { recursive: true, force: true });
  };

  try {
    let dsn = process.env.ARTEX_E2E_PG_DSN ?? "";
    if (!dsn) {
      const pw = randomBytes(12).toString("hex");
      container = `artex-rbe-${process.pid}-${randomBytes(3).toString("hex")}`;
      sh("docker", [
        "run",
        "-d",
        "--name",
        container,
        "-e",
        "POSTGRES_USER=artex",
        "-e",
        `POSTGRES_PASSWORD=${pw}`,
        "-e",
        "POSTGRES_DB=artextest",
        "-p",
        "127.0.0.1::5432",
        "postgres:16-alpine",
      ]);
      const port = sh("docker", ["port", container, "5432/tcp"]).split("\n")[0].split(":").pop();
      // -h 127.0.0.1: the image's init server listens on the socket only, so this waits for the real one.
      await waitFor("postgres", 90_000, () => {
        try {
          sh("docker", ["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "artex", "-d", "artextest"]);
          return true;
        } catch {
          return false;
        }
      });
      dsn = `postgres://artex:${pw}@127.0.0.1:${port}/artextest?sslmode=disable`;
    }

    const bin = join(work, "rbe.test");
    sh("go", ["test", "-c", "-o", bin, "./server"], { cwd: repoDir, timeout: 900_000 });
    const manifest = join(work, "manifest.json");
    server = spawn(bin, ["-test.run", "^TestASMRealBackendBrowserFixture$", "-test.v", "-test.timeout", "0"], {
      cwd: join(repoDir, "server"),
      env: {
        ...process.env,
        ARTEX_PG_DSN: dsn,
        ARTEX_E2E_REAL_BACKEND: "1",
        ARTEX_E2E_STATIC_DIR: staticDir,
        ARTEX_E2E_MANIFEST: manifest,
      },
      stdio: ["pipe", "inherit", "inherit"],
    });
    const srv = server;
    await waitFor(
      "fixture server",
      240_000,
      () => existsSync(manifest),
      () => (srv.exitCode !== null ? `exited with ${srv.exitCode} before it was ready` : null),
    );
    process.env.ARTEX_E2E_REAL_MANIFEST = manifest;
  } catch (e) {
    await teardown();
    throw e;
  }
  return teardown;
}
