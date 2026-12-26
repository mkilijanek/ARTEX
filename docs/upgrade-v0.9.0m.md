# Upgrading to v0.9.0m

> **Status: draft.** This page is filled in as the v0.9.0m release blockers merge (tracker #559).
> Items marked *(pending #NNN)* describe owner-approved behaviour whose PR has not merged yet.
> The page is final only when every item is linked to a merged commit on the release candidate.

v0.9.0m is a stabilization release. It changes some defaults to **fail closed**. Read the
breaking changes before upgrading a deployment that runs without root or without tool isolation.

## Breaking changes

### 1. Tool-capable agent sessions require enforced tool isolation *(pending #674, #673)*

Before v0.9.0m, a deployment whose tool isolation was not active (binary installs, non-root
containers, `cap_drop: ALL`, `ARTEX_TOOL_ISOLATION=off`) still ran agent sessions with tools and
only logged a warning. **From v0.9.0m on, such sessions are refused**, because an agent that reads
untrusted target content would run its tools as the server user. That user can read `jwt.key`, the
database, the evidence ID key and every account's archives.

Authorization matrix for sessions that hold tools:

| Isolation state | Admin | Analyst |
|---|---|---|
| `enforced` | allowed | allowed (RBAC applies) |
| `degraded`, LAB off | **denied** | **denied** |
| `degraded`, LAB on | allowed, flagged | **denied** |
| `disabled` / `unavailable`, LAB off | **denied** | **denied** |
| `disabled` / `unavailable`, LAB on | allowed, flagged | **denied** |
| unknown or failed | **denied** | **denied** |

- The check runs when a session is created **and** before every tool execution. A running session
  loses its tools if isolation stops being verified.
- **Read-only use keeps working** in every state: tasks, findings, reports and ASM views.
- When isolation is not `enforced`, analysts are read-only: non-GET routes answer
  `403 isolation_not_enforced`.

**Migration paths**

1. **Recommended:** run the supported container image as root with isolation `enforced`. This is
   the default `docker compose` deployment. Check `GET /api/stats` → `tool_isolation.status`.
2. **Trusted single-admin lab only:** set `ARTEX_INSECURE_ADMIN_LAB=1`. Only the exact value `1`
   counts, it is read from the environment at start, and it is never set automatically.
   - Admin sessions then run and are flagged "not a secure multi-user deployment" in the startup
     log, the admin UI and the audit records.
   - Analysts stay denied.
   - LAB does not relax RBAC, network restrictions or tool policies.
   - **This is not a supported multi-user deployment.**

### 2. Task archives are admin-only *(pending #674, #673)*

Creating, listing, reading, restoring and deleting task archives, including the batch routes, now
requires the admin role. This supersedes #77 AC10. Every archive operation and every refused attempt
is audited (`[task-archive] …`, `[authz] denied …`).

### 3. `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION` is deprecated *(pending #674; removal: #689)*

Analyst account creation and read-only access no longer depend on tool isolation, so the variable
has no remaining purpose. Setting it logs a deprecation warning. It will be removed in the next
release.

### 4. Sigma compiler requires enforced isolation and trusted paths *(pending #677, #556)*

When `ARTEX_DETECT_SIGMA_COMPILER` is set, the compiler runs only while tool isolation is exactly
`enforced`. The check runs at startup and before every compile. At startup, the compiler path, its
venv, the server user's home, the pySigma cache, and the script and mapping files named in
`ARTEX_DETECT_SIGMA_ARGS` (with the script's directory and every parent directory) must be neither
group- nor other-writable, and must not be owned by the tool uid. Otherwise the compiler is
refused, and `GET /api/detection/status` reports `validation.sigma_compiler_refused`.

- Install the venv with `umask 022`.
- A `degraded` isolation state, such as a failed Signal socket check, disables the compiler until
  the status is `enforced` again.

### 5. Legacy ASM import refuses truncated or invalid artifacts *(pending #675, #386)*

The one-time import of pre-durable ASM history now **refuses the whole schedule** when an artifact in
its bounded import selection is truncated (`artifact_truncated`), invalid, empty or whitespace-only
(`artifact_invalid`), or schema-incompatible (`artifact_schema_incompatible`).

- Nothing is partially imported, and other schedules are unaffected.
- The refused schedule stays *pending* and is reported in the log at every start.
- Artifact retention keeps the legacy artifacts that the pending import still needs.
- Schedules already imported by v0.8.9m keep their markers and rows. See
  [schema-upgrade.md](schema-upgrade.md) for the SQL that finds historical `runs_truncated > 0`.
- **Recovery:** backups hold the same truncated bytes. Do not delete the run or the artifact; report
  it on #386. The disposition of permanently truncated originals is an open owner decision.

## Security changes (no action needed unless noted)

- **Recording proxy credentials** *(pending #662, #670, #656)*:
  - `Proxy-Authorization` and `Proxy-Authentication-Info` are removed from stored, served and
    exported evidence, including historical rows.
  - Evidence keeps the protocol headers (`Connection`, `Transfer-Encoding`, `TE`, `Upgrade`,
    `Content-Length`) and is marked `evidence_view.sanitized`. It is never presented as
    wire-exact.
  - **Rotate any proxy credential used through the recording proxy before this release.** Copies in
    PostgreSQL rows, TOAST, WAL, backups and earlier exports are not erased; this is not forensic
    erasure.
- **Public evidence IDs** *(pending #670)* are HMAC-derived (`ev1_…`) with a key in
  `<data>/secrets/evidence-id.key`.
  - **Back up this file with the data volume.**
  - If the key is missing while evidence exists, no IDs are served until an admin restores it and
    calls `POST /api/evidence/id-key/reload`, or explicitly rotates it.
  - A key created by an earlier build in the binary directory is migrated once, atomically.
- **One-time SQLite maintenance** *(pending #670)*: after the upgrade, traffic stores are sanitized in
  the background.
  - Stores up to 64 MiB are compacted (VACUUM) automatically.
  - Larger stores stay *physical cleanup pending* until an admin starts
    `POST /api/traffic/maintenance/physical-cleanup` in a maintenance window. Recording pauses
    during the VACUUM, and dropped observations are counted.
  - Status: `GET /api/traffic/maintenance`.
- **WebFetch / http tool:** domain targets in scope work again in sandbox-required mode (#658, #659).
- **Loopback detection** is hardened (#668, #671). Proxy loopback checks (#657, #664) *(pending)*.

## Dependency exception

- **diskcache 5.6.3** (GHSA-w8v5-vhqr-4h9v / CVE-2025-69872) remains in the optional,
  operator-built Sigma compiler venv only. No ARTEX image or release zip contains it.
- Owner exception: v0.9.0m only, expires 2027-01-24, never renewed automatically (#556, #676).
  Any other diskcache version fails the security audit until it is assessed.
- A runtime import block in `sigma_to_kql.py` is defense in depth, not remediation (#677).

## Upgrade procedure

1. **Back up** the data volume, including `<data>/secrets/`, `jwt.key` and the SQLite stores, plus
   the PostgreSQL database (`pg_dump`).
2. Check the deployment mode **before** upgrading. If `tool_isolation.status` is not `enforced`,
   choose a migration path from breaking change 1.
3. Upgrade the image or binary. Schema migrations run at start (latest: 5026); see
   [schema-upgrade.md](schema-upgrade.md).
4. After start, check:
   - the startup log `[isolation] deployment=…` line;
   - `GET /api/stats` → `tool_isolation`, `evidence_id_key`;
   - `GET /api/traffic/maintenance`;
   - the log for `asm legacy import refused`.
5. If physical traffic cleanup is pending, schedule a maintenance window.

## Rollback

- Restore the pre-upgrade backup of **both** the data volume and the PostgreSQL database. Schema
  migrations are forward-only.
- The restore-from-backup rollback procedure is verified on the release candidate (#559, section B)
  before publication.

## References

Tracker #559 · #673/#674 · #656/#662/#670 · #386/#675 · #556/#676/#677 · #658/#659 · #668/#671 · #689
