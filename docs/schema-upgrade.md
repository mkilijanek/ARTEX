# Schema upgrades: migrations and validation

ARTEX applies the embedded `db/schema.sql` on every start (`CREATE ... IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`,
CHECK constraints dropped and re-added, triggers recreated), then applies the numbered migrations of
`db/migrations/` that are not yet recorded in the table `schema_migrations`, then seeds the built-in rows.
`db/schema.sql` is **frozen** at its 0.5.13m bytes: every later schema change is a migration file.

Two parts, two decisions:

- **Validation** (Phase D.2 stage 1): tests, fixtures and a gate that show, on temporary databases, what startup does
  to an existing database, and that make every schema change pass a recorded procedure.
  [adr/0003-schema-upgrade-validation.md](adr/0003-schema-upgrade-validation.md).
- **Runner** (Phase D.2 stage 2, pull request S2-A): the ledger, the baseline adoption, the refusals and the
  override. [adr/0004-versioned-migrations-stage-2.md](adr/0004-versioned-migrations-stage-2.md). The stage 1 suite
  now runs on the runner.

This page starts with what an operator needs ("Upgrading to a release with migrations"), then what the validation
covers, how to run it, how to change the schema, and what is still missing.

Issue #24 asks for migration order and checksums. S2-A (release 0.5.15m) delivered both, but shipped no migration that
changes the schema (the baseline files are no-ops on every database a release has started). The pull request S2-C
ships the first real migration, upstream `0004` (the index `idx_llm_usage_ts`), and closes the issue.

## Upgrading to a release with migrations

### Before you start

1. **Take a full dump** (`scripts/backup.sh`; see the README, "Backups"). The first start writes to the database and
   that write is not undone by going back to the old binary (see "Rollback"). Run `umask 077` first or `chmod 600`
   the dump: it holds `auth.password_hash`.
2. **Stop every older ARTEX instance** that uses the database, and make sure **no `pg_dump` is running** against it.
   The baseline migrations take short table locks (`ACCESS EXCLUSIVE` on `llm_records` and `llm_usage`, `SHARE` on
   `task_scope` until the transaction ends). A session that holds a conflicting lock makes the start fail after 60
   seconds (see "Lock timeout"). Migration `0004` takes a longer lock: see "The index build of `0004`" below.
3. **Estimate the size of `llm_usage`.** This release builds an index on it at the first start (next section). Run
   this read-only query on the database:
   ```sql
   SELECT pg_size_pretty(pg_total_relation_size('llm_usage')) AS size,
          (SELECT reltuples::bigint FROM pg_class WHERE oid = 'llm_usage'::regclass) AS estimated_rows;
   ```
   `estimated_rows` is the planner's estimate and reads `-1` when the table was never analysed. The build time grows with
   the table and is not bounded. For a large table, build the index beforehand (see "Pre-building the index").
4. Read the release notes in the CHANGELOG for migrations that state `downgrade-safe: no`.

**`psql` with the shipped Compose file.** From the release after 0.5.17m on, the bundled PostgreSQL has no network and
is reached only through a Unix socket, so every command on this page goes through `docker compose exec`. A database
volume created by that release requires the password for every connection, also inside the container (a volume
created earlier keeps its `trust` lines until you change them; `.env.example` has the steps). Pass the password
through the environment, never on the command line: prefix each `docker compose exec ... psql` command below with
`PGPASSWORD="$POSTGRES_PASSWORD"` and add `-e PGPASSWORD` after `-T`, for example:

```bash
PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc 'SELECT version, name FROM schema_migrations ORDER BY version'
```

### What the first start does

On a database that an earlier release started (no ledger), the start does everything that earlier releases did
(`schema.sql`, the seeding of the built-in rows), and in addition writes **one new table, `schema_migrations`, with
four rows** (`0001`, `0002`, `0003`, `5001`), in one transaction. The four migration files are written so that they
change nothing on such a database: each statement is `IF NOT EXISTS`. If that transaction fails, neither the table
nor a row remains, and the next start tries again. After that, this release applies `0004` (a fifth row, its own
transaction): it **builds the index `idx_llm_usage_ts`**, the first migration that changes the catalog. A database that
already has the ledger from 0.5.15m gets only that one migration.

The start reads the ledger first and refuses a database it does not understand **before it writes anything**,
including before `schema.sql` runs. The order is: read the ledger, `schema.sql`, adopt the baseline (when there is
no ledger), apply later pending migrations (each in its own transaction together with its ledger row), seed the
built-in rows. All of it holds the schema advisory lock (key `7337741001`), so a second instance waits and then finds
a complete ledger.

The write of `schema_migrations` is **not undone when you roll the binary back**. Binaries up to 0.5.14m never read
the table and still start (see "Rollback").

A release that ships migration `5002` (Tool RAG observation, Phase D.3) then applies it in its own transaction, so
after a start the ledger holds **six** rows (`0001 0002 0003 0004 5001 5002`), the last one `5002`, and the database has one more table,
`tool_rag_observations`. See "Migration 5002" below.

A release that ships migration `5003` (detection storage, pull request 1a) applies it the same way, so after a start the
ledger holds **seven** rows (`0001 0002 0003 0004 5001 5002 5003`), the last one `5003`, and the database has four more
tables (`finding_detections`, `detection_rules`, `detection_steps`, `detection_query_results`), a function and a trigger.
They are empty and unused until a later pull request. See "Migration 5003" below.

A failure of an `llm_*` table migration (`0001`, `0002`, `5001`) now **stops the start**. Earlier releases only
logged it and went on.

What the log shows (content-free lines: versions and file names, no data):

| Line | When |
|---|---|
| `[schema] schema.sql sha256=<12 hex>` | every start |
| `[migrate] ledger absent: adopting baseline (4)`, then `[migrate] adopted baseline in <ms>ms` | the first start |
| `[migrate] applied <file> in <ms>ms` | each later migration; for `0004`: `[migrate] applied 0004_llm_usage_ts_index.sql in <ms>ms`. It is written **after** the commit, so nothing is logged while the index builds |
| `[migrate] up to date (upstream=<version>, fork=<version>)` | a successful start |
| `[detect] recovered stopped=<n> queued=<n>` | every start, after the migrations (release with `5003`): detection runs the recovery stopped or left queued; `0` and `0` without runs |
| `[migrate] refused: <label> (version <NNNN>, "<file>")` | a refusal (table below) |
| `[migrate] WARNING: ARTEX_SCHEMA_ALLOW_NEWER=<NNNN>; unknown migration <NNNN> ("<file>")` | every start while the override applies |
| `[migrate] lock timeout on <table> after 60s: another session holds a lock: ...` | a lock timeout |
| `[migrate] deadlock, retry <n>/4` | a deadlock that is being retried |

### The index build of `0004`

This release builds `idx_llm_usage_ts` on `llm_usage (ts)` at the first start (the migration file is
`db/migrations/0004_llm_usage_ts_index.sql`). The daily usage figures and the daily series of the judge statistics
filter `llm_usage` by `ts`; the table gains a row per LLM call and is never purged, so they scanned all of it. What to
expect:

- The build is a plain `CREATE INDEX`. It takes a `SHARE` lock on `llm_usage` for the **whole build**: reads continue,
  every `INSERT`, `UPDATE` and `DELETE` on that table waits. An ARTEX instance that still writes usage rows (an older
  release you did not stop, a second instance) **stalls for the duration**. Stop it first (step 2 above).
- The 60 second lock timeout bounds only the **wait to get the lock**, not the build. The runner sets no statement
  timeout, so the build time is not bounded by ARTEX (a timeout set on the role or the database applies).
- The build runs inside the database open step, **before the HTTP server listens**. On a large table the start looks
  hung: no web page and no further log line. When it ends the log shows `[migrate] applied 0004_llm_usage_ts_index.sql in <ms>ms`
  and then `[migrate] up to date (upstream=0004, fork=5001)`. Wait for them; do not restart the container, that
  cancels the build and the next start begins again. Another session can show the build in `pg_stat_activity` (a
  `CREATE INDEX` statement on `llm_usage`).
- If the build fails, its transaction rolls back: no index, no ledger row, and the next start tries again.

### Pre-building the index

Optional, for a table that is large enough for the lock above to matter. The old release keeps running while you do
it: `CREATE INDEX CONCURRENTLY` does not block writes. Do it **before** the upgrade, with no upgrade in progress, using
`psql` **outside a transaction** (no `-1`, no `BEGIN`, one statement per `-c`):

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
  -c 'CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_llm_usage_ts ON llm_usage (ts)'
```

Then **check that the index is valid**. A concurrent build that fails (a cancelled statement, a deadlock, a crash)
leaves an `INVALID` index under the same name. The migration's `IF NOT EXISTS` would skip it, the ledger would record
`0004` as applied, and the index would never be used.

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc \
  "SELECT i.indisvalid FROM pg_index i WHERE i.indexrelid = to_regclass('idx_llm_usage_ts')"
```

It must print `t`. If it prints `f`, drop the index and build it again, and repeat until the check prints `t`:

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
  -c 'DROP INDEX CONCURRENTLY idx_llm_usage_ts'
```

With a valid index in place, `0004` finds it, does nothing, and the first start of the new release is quick (the
ledger row is still written).

**After any upgrade, confirm the index.** The query below lists the index with its state. One row with `valid = t` is
correct; no row means the index is missing, `f` means it is invalid (drop it as above and build it again):

```sql
SELECT c.relname AS index, i.indisvalid AS valid, i.indisready AS ready
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname = 'idx_llm_usage_ts';
```

### When the start refuses

The start fails with `migration preflight: <message>` and the process exits. Nothing was written. There is **no
override** except for the "unknown migration" case.

| Log label | Message | What it means | Recovery |
|---|---|---|---|
| `ledger was edited` | `schema_migrations exists but is empty: the ledger was edited; restore the pre-upgrade dump` | The table exists with no rows. The runner never leaves an empty ledger, so someone deleted its rows. | Restore the pre-upgrade dump (full dump, fresh database). Do not insert rows by hand. |
| `ledger created by another binary` | `schema_migrations was created by another binary: it has no migration in the fork range 5000-9999, so this database was last used by an upstream build; this binary does not run on it, restore a dump made by this fork` | The ledger holds no fork migration, so an upstream build created it. | Restore a dump made by this fork, or use the upstream build on this database. |
| `applied migration changed` | `migration NNNN: database records file "<name>" but this binary has <name>; published migrations must not be renamed` or `migration NNNN (<name>): checksum changed since it was applied (database "<12 hex>", file <12 hex>); published migrations must not be edited` | A migration file of this binary differs from the one that was applied. | Run the release that applied it (the binary you have was built from a changed file). Do not edit `schema_migrations`: that is unsupported. |
| `unknown migration applied` | `migration NNNN ("<name>") is applied in the database but missing from this binary; run the release that applied it, or set ARTEX_SCHEMA_ALLOW_NEWER=NNNN to start anyway (see docs/schema-upgrade.md)` | A newer release applied a migration this binary does not ship (a downgrade). | Run the release that applied it, or restore the pre-upgrade dump. Only to keep the service up meanwhile: the override below. |
| `migration out of order` | `migration <file> (NNNN) is older than the applied migration "<file>" (NNNN); migrations must be appended, never inserted` | This binary ships a migration that is not applied and is numbered below one that is, in the same range. | Run a binary built from `main` (or the release that applied the newer one). Never renumber a shipped file. |

The checks run in this order and the first that matches wins: empty ledger, no fork-range row, changed name or
checksum, unknown version, out of order. The order rule applies **inside each numbering range** (`0001`-`4999`
upstream, `5000`-`9999` fork), and an unknown version counts as applied: a pending migration below an unknown
applied one of its range is refused even when the override is set.

An upstream-only ledger (for example `0001` to `0005` and no fork row) is refused as "created by another binary"
even with the override set.

### The override `ARTEX_SCHEMA_ALLOW_NEWER`

`ARTEX_SCHEMA_ALLOW_NEWER=<highest version accepted>` (four digits, for example `5002`) lets the start continue on a
database in which **unknown** migrations are applied, as long as every unknown version is at most the value.

- It permits only the "unknown migration" case. It does not permit an empty or foreign ledger, a changed
  name or checksum, or an out-of-order migration.
- **It expires at the next newer version:** an unknown version above the value is refused again, so a forgotten
  setting stops working when the next release adds a migration.
- The value each "Migration" section below names (`ARTEX_SCHEMA_ALLOW_NEWER=50NN`) holds while `50NN` is the newest
  migration recorded. On a database with later fork migrations the value must be the highest one recorded (for
  example `5019` on a database this release started), since every unknown version must be at most the value.
- This binary then runs its own `schema.sql` and its own pending migrations, leaves the unknown rows alone, and
  logs one warning per unknown version **on every start** while the override applies.
- Unset or blank means not set. Any other value that is not four digits (a sign, zero, letters, a different length)
  stops the start before the database is touched with `ARTEX_SCHEMA_ALLOW_NEWER must be a migration version of four
  digits, for example 5002`.
- **Risk.** This binary's `schema.sql` re-creates its triggers and functions, re-adds its CHECK constraints and
  re-runs its conditional data statements over a database that a newer release changed. If the newer release changed
  one of those objects, this start reverts it, and this binary's code may fail on newer columns (for example a NOT
  NULL column without a default).
- **Use it only to keep the service up** while the right binary or a restore is being prepared. Remove it after.

### Lock timeout

Each statement of a migration transaction waits at most **60 seconds** for a lock. After that it fails with
SQLSTATE `55P03`, and the error ends with a hint that names the table:
`another session holds a lock on <table>: a running ARTEX instance of an older release, pg_dump, or an open psql
transaction; stop it and restart`. Stop that session and start again; the failed transaction was rolled back. A
deadlock (SQLSTATE `40P01`) is retried up to 4 times, after 100 ms, 250 ms, 500 ms and 1 s.

`schema.sql` itself, and the wait for the schema advisory lock, still wait **without a limit**.

### Schema drift report

After the migrations and while it still holds the schema lock, every start compares the database catalog with the
catalog this binary expects (the embedded copy of `db/testdata/upgrade/reference-catalog-pg16.txt`) and logs the result.
The ledger says which files ran, not what the database looks like now; this report catches a same-named object with
another definition, an object made by hand, a missing trigger, and an index that a failed `CREATE INDEX CONCURRENTLY`
left INVALID. It is **report only**: a difference never stops the start and nothing is repaired. Every error of the
report itself is a warning. The report is at most 50 lines, names objects and kinds only (no row data, no definition,
no connection string) and states how long it took. It is built for PostgreSQL 16 only (see below).

| Log line (prefix `[schema] drift:`) | Meaning | What to do |
|---|---|---|
| `none (N objects checked in T)` | The catalog equals the reference. | Nothing. |
| `D differences from the reference of this version, report only, nothing is changed (checked in T)` | Summary, first line when there is a difference. | Read the lines below. |
| `missing <kind> <name>` | The reference has the object, the database does not (a dropped trigger, an index never built, a partial restore). | Find out why; re-create it from `db/schema.sql` or the migration file, or restore the database. A missing trigger or constraint means the rule it enforced is not enforced. |
| `extra <kind> <name>` | The database has an object the reference does not (a hand-made index, a leftover of a failed change). | Usually harmless. Keep it on purpose, or drop it if nobody remembers why it exists. |
| `changed <kind> <name>` | Same name, other definition or state: another column list in an index, a changed default, a constraint added `NOT VALID`, a disabled trigger. | Compare with `db/schema.sql` and `db/migrations/`, then `pg_get_indexdef`, `pg_get_triggerdef` or `\d table` on this one object. |
| `... (not valid)` or `(not ready)` on an index | A failed `CREATE INDEX CONCURRENTLY`: PostgreSQL keeps the index, never uses it, and `CREATE INDEX IF NOT EXISTS` skips it. | `DROP INDEX <name>;` then create it as the migration says (the `0004` runbook above). |
| `... (not validated)` on a constraint | Added `NOT VALID` and never validated. | `ALTER TABLE ... VALIDATE CONSTRAINT ...` after checking the data. |
| `... (disabled)` on a trigger | `ALTER TABLE ... DISABLE TRIGGER`. | `ALTER TABLE ... ENABLE TRIGGER ...`, unless it was meant. |
| `N more differences not listed` | The cap of 50 lines was reached. | Fix the first lines and restart; the rest then shows. |
| `report skipped (PostgreSQL M; the reference is for PostgreSQL 16)` | The server is not major version 16. No listing query was sent. | Nothing; the report is not offered for that version. |
| `WARNING report failed, the start continues (...)` | The report could not run (SQLSTATE in the text). | Nothing is wrong with the schema because of it; look at the SQLSTATE only if the line repeats. |

Notes.

- The comparison covers what the reference covers: tables (persistence), columns, constraints (with validation state),
  indexes (with `indisvalid` and `indisready`), non-internal triggers (with enabled state), functions, sequences,
  views, and schemas or extensions that should not exist. The list of what it does not cover (owners, grants,
  comments, storage parameters, row-level security, rules, user types and the rest) is in the header of the
  reference and in `db/catalog/catalog.go`.
- Constraint definitions (`pg_get_constraintdef`) are compared after one normalization, and only this one: the
  parentheses of an AND chain that is a whole operand of another AND chain are dropped, so `((a AND b) AND c)`,
  `(a AND (b AND c))` and `(a AND b AND c)` compare equal. PostgreSQL does not deparse every CHECK into a text that
  parses back into the same tree: the CHECK of `5024` (`x BETWEEN 1 AND 1024 AND y`) is stored nested, `pg_dump`
  writes the nested text, and the restore parses it flat. Without the normalization every database restored from a
  dump of 0.9.0m reported `changed constraint asm_api_response_declarations.asm_api_response_declarations_description_check`.
  AND is associative and the operand order is kept, so no real change is hidden: OR, NOT, CASE, literals, quoted
  identifiers and every other kind of object are compared as before, and a definition the normalization does not
  fully understand is compared unchanged (`db/catalog/normalize.go`). The test
  `TestUpgradeDumpAndRestoreIntoAFreshDatabaseHasNoDrift` dumps a fully migrated database with `pg_dump`, restores
  it with `psql` into a fresh database and requires `drift: none`; it needs the PostgreSQL 16 (or newer) client
  tools on `PATH`.
- `db/schema.sql` re-creates its own triggers and CHECK constraints on every start, before the report, so a hand
  change to those objects is repaired by the start and does not show. The report matters for what a migration
  created once: indexes, the triggers of `5003`, the tables.
- A start after an upgrade that the reference does not yet know (a binary older than the database, with
  `ARTEX_SCHEMA_ALLOW_NEWER`) shows the newer objects as `extra`.
- The listing is taken under the schema lock, so another instance that starts at the same time cannot change the
  catalog under it: a concurrent start yields no false difference. A person changing the schema by hand at that
  moment can still be seen half-way.
- The whole report is bounded to 30 seconds; a listing that waits longer (behind a long transaction of someone else)
  ends as the `WARNING report failed` line and the start goes on.
- It is a log line, not a metric or an API. Finding it: `grep 'drift:'` in the server log. A later, explicitly
  enabled mode that refuses to start on drift is not part of this.

### Rollback

Releases up to 0.5.14m never read `schema_migrations`, run their own `schema.sql` (same bytes as 0.5.13m) and start on
a database that has the ledger, with or without `0004`. The ledger stays valid if the new binary returns.

**Going back to 0.5.15m** (it reads the ledger and refuses a database with `0004`: "unknown migration applied"). Pick
one of two ways. The index is harmless to the older binary, so both are safe for the data. On a database that also has
`5002` (see "Migration 5002"), the override must be `ARTEX_SCHEMA_ALLOW_NEWER=5002` (it covers both rows); on a
database that also has `5003` (see "Migration 5003") it must be `ARTEX_SCHEMA_ALLOW_NEWER=5003` (it covers all three
rows). The recipe for `0004` comes after the drops of `5003` and `5002`: see "Order of the recipes" below.

1. **Set `ARTEX_SCHEMA_ALLOW_NEWER=0004`** and start 0.5.15m. It starts and logs one warning per start. The override
   has a general risk (the older `schema.sql` runs over a database a newer release changed): read "The override
   `ARTEX_SCHEMA_ALLOW_NEWER`" above. `0004` only adds an index, which the older binary never touches, but the setting stays until you remove it.
2. **Run the guarded `0004` recipe**, then start 0.5.15m with no override. Stop every ARTEX instance first.

```sql
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT array_agg(version ORDER BY version) FROM schema_migrations) IS DISTINCT FROM ARRAY[1,2,3,4,5001]
     OR NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 4 AND name = '0004_llm_usage_ts_index.sql') THEN
    RAISE EXCEPTION 'schema_migrations is not baseline + 0004: restore the pre-upgrade dump';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 4 AND name = '0004_llm_usage_ts_index.sql';
DROP INDEX IF EXISTS idx_llm_usage_ts;
COMMIT;
```

Save it as `rollback-0004-index.sql` and run it with `ON_ERROR_STOP` (the same text is
`db/testdata/upgrade/rollback-0004-index.sql` in the source tree, with a comment header):

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < rollback-0004-index.sql
```

The recipe drops the index and deletes the ledger row of `0004` **only when the ledger is exactly the baseline plus
`0004` and the row of `0004` has the name of the shipped file**. Otherwise it raises the error above and changes
nothing: a later migration has run (it refuses while `5002` or `5003` is recorded: drop them first), or the ledger was edited. **A second run raises that error too, and changes
nothing**, because the row is already gone. That is expected, not a fault. The next start of this release builds the
index again.

**Removing the ledger table** (only to restore the exact catalog of a database that never had it). Order: the drop of
`5002` first (when it is recorded), then the `0004` recipe, then the cleanup below (and before all of them, the drop of `5003` when it is recorded). Stop every ARTEX instance and run the cleanup SQL on the database that was rolled
back. It drops the ledger **only when it holds exactly the baseline versions** (1, 2, 3, 5001) and otherwise raises an
error and changes nothing: it **refuses while `0004`, `5002` or `5003` is recorded**, and so when a later migration has run or the ledger
was edited; then the right way back is the pre-upgrade dump. The next start of the new binary adopts the baseline
again.

**Order of the recipes.** On a database that this release started (ledger `0001 0002 0003 0004 5001` and `5002` through
`5026`, 30 rows) run them in this order, each only after the one before it succeeded, and stop at the first one that
raises. The headers of `rollback-drop-5026.sql` and `rollback-drop-5012.sql` give the same order:

| Step | Recipe | Ledger it accepts | What it refuses |
|---|---|---|---|
| 0d | drop `5026`, then `5025`, `5024`, `5023`, `5022`, `5021`, `5020`, `5019`, `5018`, `5017`, `5016`, `5015`, `5014`, `5013`, `5012` and `5011` (`rollback-drop-5026.sql` down to `rollback-drop-5011.sql`, see each "Migration" section), newest first | each accepts any ledger whose newest fork version (5000 and above) is its own and whose row has the shipped name; afterwards the ledger ends with `5010` | a ledger without its version, with a fork version above it, or with its version recorded under another name |
| 0c | drop `5010` (`rollback-drop-5010.sql`, see "Migration 5010") | any ledger whose newest fork version (5000 and above) is `5010` and whose `5010` row has the shipped name; afterwards the ledger ends with `5009` | a ledger without `5010`, with a fork version above it, or with `5010` recorded under another name |
| 0b | drop `5009` (`rollback-drop-5009.sql`, see "Migration 5009"), then the recipe of `5008` | any ledger whose newest fork version (5000 and above) is `5009` and whose `5009` row has the shipped name; afterwards the ledger ends with `5008` | a ledger without `5009`, with a fork version above it, or with `5009` recorded under another name |
| 0a | drop `5007` (`rollback-drop-5007.sql`, see "Migration 5007") | any ledger whose newest fork version (5000 and above) is `5007` and whose `5007` row has the shipped name; afterwards `1 2 3 4 5001 5002 5003 5004 5005 5006` | a ledger without `5007`, with a fork version above it, or with `5007` recorded under another name |
| 0 | drop `5006` (`rollback-drop-5006.sql`, see "Migration 5006") | any ledger whose newest fork version (5000 and above) is `5006` and whose `5006` row has the shipped name; afterwards `1 2 3 4 5001 5002 5003 5004 5005` | a ledger without `5006`, with `5007` recorded, or with `5006` recorded under another name |
| 1 | drop `5005` (`rollback-drop-5005.sql`, see "Migration 5005") | any ledger whose newest fork version (5000 and above) is `5005` and whose `5005` row has the shipped name; on a started database `1 2 3 4 5001 5002 5003 5004 5005`, afterwards `1 2 3 4 5001 5002 5003 5004` | a ledger without `5005`, with a fork version above it, or with `5005` recorded under another name |
| 2 | drop `5004` (`rollback-drop-5004.sql`, see "Migration 5004") | any ledger whose newest fork version (5000 and above) is `5004` and whose `5004` row has the shipped name; on a started database `1 2 3 4 5001 5002 5003 5004`, afterwards `1 2 3 4 5001 5002 5003` | a ledger without `5004`, with a fork version above it, or with `5004` recorded under another name |
| 3 | drop `5003` (`rollback-drop-5003.sql`, see "Migration 5003") | any ledger whose newest fork version (5000 and above) is `5003` and whose `5003` row has the shipped name; afterwards `1 2 3 4 5001 5002` | a ledger without `5003`, with a fork version above it (so `5004` recorded), or with `5003` recorded under another name |
| 4 | drop `5002` (`rollback-drop-5002.sql`, see "Migration 5002") | any ledger whose newest fork version (5000 and above) is `5002` and whose `5002` row has the shipped name; afterwards `1 2 3 4 5001` | a ledger without `5002`, with a fork version above it (so `5003` or `5004` recorded), or with `5002` recorded under another name |
| 5 | `0004` (`rollback-0004-index.sql`) | exactly `1 2 3 4 5001`, `0004` under the shipped name; afterwards `1 2 3 5001` | `5002`, `5003` or `5004` recorded, `0004` not recorded, or anything else |
| 6 | ledger cleanup (`rollback-cleanup-ledger.sql`) | exactly `1 2 3 5001`; afterwards no ledger table | `0004`, `5002`, `5003` or `5004` recorded, or anything else |

Steps 3 and 4 are only needed to go back without the override; 0.5.14m and older start with none of them. A
database that has `5002` but not `0004` (it never ran a release with the index) skips step 3. A database whose
newest migration is `5002` (a start of 0.5.17m) skips step 1.

```sql
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT array_agg(version ORDER BY version) FROM schema_migrations) IS DISTINCT FROM ARRAY[1,2,3,5001] THEN
    RAISE EXCEPTION 'schema_migrations is not the baseline set: do not drop it; restore the pre-upgrade dump';
  END IF;
END $$;
DROP TABLE schema_migrations;
COMMIT;
```

Save it as `rollback-cleanup-ledger.sql` and run it with `ON_ERROR_STOP` (the same text is
`db/testdata/upgrade/rollback-cleanup-ledger.sql` in the source tree):

```bash
docker compose exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 < rollback-cleanup-ledger.sql
```

Do **not** drop `schema_migrations` by hand on a database that has later migrations: they would run again.
Releases up to 0.5.14m start without any of these steps.

**Downgrade rule for future releases.** A binary older than the newest applied migration is refused ("unknown
migration applied") unless the override is set. Each fork migration states in its first line whether an older binary
is safe on a database that has it (`-- downgrade-safe: yes|no: <reason>`), and the CHANGELOG repeats it. After a
`no`, restore the pre-upgrade dump.

### Migration 5002 (Tool RAG observation)

`db/migrations/5002_tool_rag_observations.sql` creates the table `tool_rag_observations` and one index
(`CREATE ... IF NOT EXISTS`, first line `-- downgrade-safe: yes: additive table, older binaries do not read it`). The
table references `tasks(id) ON DELETE CASCADE`, so the migration takes a short lock on `tasks`. Design and runbook:
[adr/0005-tool-rag-observation.md](adr/0005-tool-rag-observation.md), [tool-rag-observation.md](tool-rag-observation.md).

- **Ledger.** After a start the ledger holds six rows and ends with `5002`: `0001`, `0002`, `0003`, `0004`, `5001`,
  `5002`. The reference catalog has one more table (59 tables).
- **Older binary.** A binary that does not ship `5002` refuses the database ("unknown migration applied") unless it is
  started with `ARTEX_SCHEMA_ALLOW_NEWER=5002`. The table is then ignored.
- **Drop recipe.** To remove the table after going back, stop every ARTEX instance and run
  `db/testdata/upgrade/rollback-drop-5002.sql` with `ON_ERROR_STOP`. It acts only when `5002` is the newest fork
  migration in the ledger and its row has the shipped name, and raises, changing nothing, on any other ledger,
  including `5002` recorded under another name (then restore the pre-upgrade dump):

  ```sql
  BEGIN;
  SELECT pg_advisory_xact_lock(7337741001);
  DO $$
  BEGIN
    IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5002 THEN
      RAISE EXCEPTION '5002 is not the newest fork migration: restore the pre-upgrade dump instead';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5002 AND name = '5002_tool_rag_observations.sql') THEN
      RAISE EXCEPTION '5002 is recorded under another name: restore the pre-upgrade dump instead';
    END IF;
  END $$;
  DELETE FROM schema_migrations WHERE version = 5002 AND name = '5002_tool_rag_observations.sql';
  DROP TABLE IF EXISTS tool_rag_observations;
  COMMIT;
  ```

- **Order.** Run this drop before the `0004` recipe and the ledger cleanup above, and **after** the drop of `5003`
  when `5003` is recorded (see "Order of the recipes"): it refuses a ledger with a fork version above `5002`, and the
  `0004` recipe and the cleanup both refuse while `5002` is recorded. This recipe accepts a ledger with `0004`
  recorded (`1 2 3 4 5001 5002`) and one without it.
- **Archives.** Task archiving deletes the task's rows of the table; restoring an archive does not bring them back.

### Migration 5003 (detection storage)

`db/migrations/5003_finding_detections.sql` (113 lines; first line `-- downgrade-safe: yes: additive tables, one function
and one trigger on conversations; older binaries do not read them`) is the storage of the detection work. It creates four tables, `finding_detections`, `detection_rules`, `detection_steps`
and `detection_query_results`, their indexes and CHECK constraints, the function `stop_deleted_conversation_detection()`
and the trigger `trg_conversation_detection_delete` on `conversations`. **Nothing writes to these tables in this
release except the recovery at start (below): there is no API, no UI and no worker yet, and no setting.** The first
start of this release applies the migration; no step is needed from the operator.

- **Ledger.** After a start the ledger holds seven rows and ends with `5003`: `0001`, `0002`, `0003`, `0004`, `5001`,
  `5002`, `5003`. The reference catalog has four more tables (63 tables).
- **Downgrade-safe: yes.** Older binaries never read the tables, and the trigger only acts when a conversation that a
  detection run points to is deleted (it then stops that run if it is pending or running); with no run it does nothing. A binary that does not
  ship `5003` refuses the database ("unknown migration applied") unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5003`. This is the way back to 0.5.17m (and to 0.5.16m and 0.5.15m, which
  need the override anyway for `5002` or `0004`): set it in `.env`, restart, remove it when the right binary runs. Read
  the risk in "The override" above. Detection rows written meanwhile stay, and the older binary has **no archive
  refusal** (next bullet).
- **Archives.** The storage release refused to archive a task whose findings had detection runs, because task archives
  did not carry the tables. A later release (issue 93) carries `finding_detections` and `detection_rules` in the
  package: a package with detections is format `4`, a package without them stays format `3`. What stays refused with
  `409 Conflict`: queuing the archive of a task with a run that is pending or running
  (`this task has a detection run in progress; stop it from the finding details, then archive the task`), and a purge
  whose detection rows differ from the package (`the detection runs of this task changed while the archive was being
  written; nothing was deleted, queue the archive again`; nothing is deleted). Details: [detections.md](detections.md).
  A binary from before the carrying release does not know either: it archives such a task and **deletes its
  detections** (they are not in its archive), and it refuses to restore a format 4 package.
- **Start log.** Every start prints `[detect] recovered stopped=<n> queued=<n>` after the migrations: how many
  detection runs the recovery stopped (a run that was running when the server stopped) and how many it left queued. On
  this release both are `0` unless the database has runs. If the recovery fails the start fails with
  `recover finding detections: <error>`.
- **Drop recipe (destructive).** To remove the tables after going back, stop every ARTEX instance, take a dump, and run
  `db/testdata/upgrade/rollback-drop-5003.sql` with `ON_ERROR_STOP`. **It destroys every detection run, rule, step and
  query result.** It acts only when `5003` is the newest fork migration and its row has the shipped name, and raises,
  changing nothing, on any other ledger (then restore the pre-upgrade dump). It is optional: the older binary ignores the
  tables. The text is the same as the file, which has a comment header:

  ```sql
  BEGIN;
  SELECT pg_advisory_xact_lock(7337741001);
  DO $$
  BEGIN
    IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5003 THEN
      RAISE EXCEPTION '5003 is not the newest fork migration: restore the pre-upgrade dump instead';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5003 AND name = '5003_finding_detections.sql') THEN
      RAISE EXCEPTION '5003 is recorded under another name: restore the pre-upgrade dump instead';
    END IF;
  END $$;
  DELETE FROM schema_migrations WHERE version = 5003 AND name = '5003_finding_detections.sql';
  DROP TRIGGER IF EXISTS trg_conversation_detection_delete ON conversations;
  DROP FUNCTION IF EXISTS stop_deleted_conversation_detection();
  DROP TABLE IF EXISTS detection_query_results;
  DROP TABLE IF EXISTS detection_steps;
  DROP TABLE IF EXISTS detection_rules;
  DROP TABLE IF EXISTS finding_detections;
  COMMIT;
  ```

- **Order.** Run this drop right after the drop of `5004` (see "Order of the recipes"). The drops of `5002`, the
  `0004` recipe and the cleanup all refuse while `5003` is recorded, and this recipe refuses while `5004` is recorded.

### Migration 5005 (chat bridge tables)

`db/migrations/5005_chat_bridges.sql` (first line `-- downgrade-safe: yes: additive (two tables); earlier releases
never reference them`) creates `chat_bridges` (one row per chat transport: enabled flag, configuration with the bot
token in clear JSON like `notification_channels.config`, the chat and user allowlists, `share_text`, the update cursor
and a config version) and `chat_bridge_chats` (the task a chat selected, a foreign key to `tasks` and to the bridge).
Issue #9, `docs/chat-bridge.md`. No row is inserted: a new install has no bridge, and a bridge is off until an
administrator enables it.

- **Ledger.** On the release that added it, a start left nine rows ending with `5005`; the ledger now has 27 rows ending with `5023` (see "Order of the recipes"). The reference catalog has two more tables
  (67 tables, 28 more lines).
- **Archive.** Archiving a task keeps its `tasks` row, so the foreign key does not cascade; the archive path deletes
  the task's `chat_bridge_chats` rows itself (`db/task_archives_restore.go`, tested in `TestTaskArchiveDatabaseRoundTrip`).
  Neither table is archived or restored.
- **Downgrade-safe: yes.** A binary that does not ship `5005` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5005`.
- **Drop recipe (destructive for the chat bridge configuration).** `db/testdata/upgrade/rollback-drop-5005.sql` acts
  only when `5005` is the newest fork migration under its shipped name, and drops the two tables and the ledger row in
  one transaction. Run it after the recipe of `5006`, which is recorded above it on a database this release started (see "Order of the recipes"); all the others refuse while `5005`
  is recorded. Tested by `TestMigrationChatBridgeDropRecipeIsGuardedAndReversible`; the older recipes' tests run it first.
- **Number.** `5005` was the next free fork number on `main` when this was written; an unmerged file that collides is
  renumbered, with its pin, manifest entry, expected-changes rows, recipe and reference regenerated.

### Migration 5006 (who decided an approval)

`db/migrations/5006_intercept_decision_actor.sql` adds two nullable text columns to `intercept_pending`, `decided_via`
(`web`, `chat:telegram`, `chat:signal`, `chat:signal-group`) and `approver_ref` (for a chat, a keyed hash of the approver's account
UUID, never a phone number; for the web, `user:<account id>` since migration 5008 gave the web accounts). Phase A0 of [ADR 0017](adr/0017-signal-inbound-chat-bridge.md): a remote approval must be
attributable before any chat can decide anything. `decision_source` keeps its meaning (what created the decision) and is
not overwritten, because the approvals list filters on it.

- **Downgrade-safe: yes.** Both columns are nullable with no default; older binaries neither read nor write them. A
  binary that does not ship `5006` refuses the database unless it is started with `ARTEX_SCHEMA_ALLOW_NEWER=5006`.
- **Ledger.** Ten rows on the release that added it, ending with `5006` (23 now, see "Order of the recipes"). The reference catalog has two more column lines and no new
  table.
- **Drop recipe.** `db/testdata/upgrade/rollback-drop-5006.sql` acts only when `5006` is the newest fork migration under
  its shipped name, drops the two columns and the ledger row in one transaction, and loses only the record of who decided.
  Run it right after the recipe of `5007`; the others refuse while `5006` is recorded. Tested by
  `TestMigrationInterceptActorDropRecipeIsGuardedAndReversible`.
- **Number.** `5006` was the next free fork number on `main` when this was written. `docs/design-analyst-accounts.md`
  plans `5006_finding_assignee.sql` as the next number; whichever merges second is renumbered, with its pin, manifest entry,
  expected-changes rows, recipe and reference regenerated.

### Migration 5007 (ASM schedules, runs and run artifacts)

`db/migrations/5007_asm_schedules.sql` (first line `-- downgrade-safe: yes: additive (three tables); earlier releases never
reference them`) creates `asm_schedules`, `asm_runs` and `asm_run_artifacts`, the storage of the ASM working mode
([ADR 0018](adr/0018-asm-working-mode.md) phase 2, issue #220). When it shipped, only the schedule and run API of
`server/asm_api.go` used them and the API refused to enable a schedule. Since phase 6 the scheduler and the runner
exist (`asmSchedulerAvailable` is true in `server/asm_api.go`): the run orchestration (`server/asm_run.go`) and the
ASM storage of `db/` read and write them, and an administrator can enable a schedule (it is still created disabled). `asm_runs.task_id` references `tasks` with `ON DELETE SET NULL`; the runs of a schedule and
their artifacts go with the schedule (`ON DELETE CASCADE`). No row is inserted.

- **Downgrade-safe: yes.** A binary that does not ship `5007` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5007`.
- **Ledger.** Eleven rows after a start, ending with `5007`. The reference catalog has the three tables, their
  columns, keys, the two indexes on `asm_runs` and the constraints (65 more lines); `expected-changes.json` has one
  `schema_migrations` row per shape.
- **Archive.** None of the three tables is archived or restored.
- **Drop recipe (destructive for the ASM configuration).** `db/testdata/upgrade/rollback-drop-5007.sql` acts only when
  `5007` is the newest fork migration under its shipped name and drops the three tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5008.sql` and before `rollback-drop-5006.sql` (see "Order of the recipes"); it refuses while a later fork migration is recorded, and the older recipes refuse while `5007` is recorded. Loss: the schedules (scope,
  limits, authorization record, uploaded inventory), the run records and the stored run artifacts. Tested by
  `TestMigrationAsmDropRecipeIsGuardedAndReversible`.
- **Number.** `5007` was the first free fork number on `main` when this was written (ADR 0018 question 14: the first free
  number at merge time); an unmerged file that collides is renumbered, with its pin, manifest entry, expected-changes rows,
  recipe and reference regenerated.

### Migration 5008 (user accounts)

`db/migrations/5008_users.sql` (first line `-- downgrade-safe: yes: additive (one table)`) creates `users`, the local
accounts of issue #77 ([design](design-analyst-accounts.md)). It seeds one row, the administrator `ARTEX`, with the hash of
the setting `auth.password_hash` when that setting is non-empty; a fresh database gets no row and `POST /api/auth/init`
creates the administrator. The setting is **never removed**: for one release the releases that ship `5008` write the
administrator's password to both places (init, change-password, `reset-password.sh`), so a rollback to a binary that reads
only the setting finds the current password.

- **Downgrade-safe: yes.** A binary that does not ship `5008` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5008`. Analysts cannot log in to the older binary, which has one account. A password changed
  on the older binary and then a re-upgrade is not synchronised into `users` (the administrator uses the password last set
  on the newer binary; reset it with `reset-password.sh`).
- **Ledger.** Twelve rows after a start, ending with `5008`. The reference catalog has the table, its columns,
  constraints and the three indexes (one unique on `lower(username)`, one admitting a single non-deleted administrator).
- **Archive.** `users` is not archived or restored.
- **Drop recipe (destructive for the accounts).** `db/testdata/upgrade/rollback-drop-5008.sql` acts only when `5008` is the
  newest fork migration under its shipped name and drops the table and the ledger row in one transaction. Run it right after
  `rollback-drop-5009.sql` and before `rollback-drop-5007.sql` (see "Order of the recipes"); the others refuse while `5008` is recorded. Loss: the analyst accounts and the record of used names.
  Tested by `TestMigrationUsersDropRecipeIsGuardedAndReversible`.
- **Number.** The design document reserved `5005`; `5005` to `5007` were taken on `main`, so this is `5008` (the finding
  assignee of issue #78 is `5010`).

### Migration 5009 (remote approvals from a chat)

`db/migrations/5009_chat_bridge_approvals.sql` (first line `-- downgrade-safe: yes: three defaulted columns on chat_bridges
and one new table; ...`) adds `chat_bridges.approval_chats` (JSON array, default `[]`), `approval_excerpt` (boolean, default
false) and `approval_key` (nullable bytes, the per-bridge key for code hashes and approver references), and creates
`chat_bridge_approvals` (one row per pending request and chat: keyed hash of the one-time code, attempt count, `used_at`,
`expires_at`; `ON DELETE CASCADE` from the request and from the bridge). It is [ADR 0017](adr/0017-signal-inbound-chat-bridge.md)
phase S6; the decision actor of phase A0 is migration `5006`. No row is inserted, and with `approval_chats` empty (the
default) nothing is pushed and no chat can decide.

- **Downgrade-safe: yes.** A binary that does not ship `5009` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5009`; it ignores the columns (its own save statement does not name them, so they keep their
  defaults) and the table.
- **Ledger.** Thirteen rows after a start, ending with `5009`. The reference catalog has the table, its columns, keys and
  index and the three columns of `chat_bridges`.
- **Archive.** `chat_bridge_approvals` is not archived; its rows go with the request.
- **Drop recipe (destructive for open codes only).** `db/testdata/upgrade/rollback-drop-5009.sql` acts only when `5009` is the
  newest fork migration under its shipped name and drops the table, the three columns and the ledger row in one
  transaction. Run it right after `rollback-drop-5010.sql` and before `rollback-drop-5008.sql` (see "Order of the recipes"); the others refuse while `5009` is recorded. Loss: open approval codes, the
  approval chat list, the excerpt setting and the key; the decisions already recorded on `intercept_pending` stay. Tested by
  `TestMigrationChatBridgeApprovalsDropRecipeIsGuardedAndReversible`.
- **Key.** Losing `approval_key` (the recipe, or a manual `UPDATE`) is not data loss: open codes stop working, and the
  approver references of later decisions differ from earlier ones (they are keyed hashes, kept only to tell approvers apart).
- **Number.** `5009` was the first free fork number on `main` when this was written; the note under 5008 reserved it for the
  finding assignee of issue #78, which was renumbered to `5010` when it merged after this one (the file, its pin, manifest entry,
  expected-changes rows, recipe and reference).

### Migration 5010 (finding assignee)

`db/migrations/5010_finding_assignee.sql` (first line `-- downgrade-safe: yes: one nullable column, one table and one partial
index`) adds `findings.assignee_id` (nullable, `REFERENCES users(id) ON DELETE SET NULL`, no default, so every existing
finding is unassigned and the change is metadata-only), the partial index `idx_findings_assignee` (`WHERE assignee_id IS NOT
NULL`) and the audit table `finding_assignment_events` (issue #78, [design](design-analyst-accounts.md) section 5). The column is
operator metadata: it is stripped from the retest snapshot and never reaches an agent.

- **Downgrade-safe: yes.** A binary that does not ship `5010` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5010`; it ignores the column and the table.
- **Ledger.** Fourteen rows after a start, ending with `5010`. The reference catalog has the column, its foreign key and
  index, and the new table with its constraints, index and sequence (73 tables).
- **Archive.** The findings snapshot carries `assignee_id` and, next to it, `assignee_username`. A restore keeps the
  assignment only when id and name both match an active account of this instance; otherwise the finding is restored
  unassigned and the restore reports one warning. The archive `format_version` does not change. The audit table is not
  archived.
- **Drop recipe (destructive for the assignments).** `db/testdata/upgrade/rollback-drop-5010.sql` acts only when `5010` is the
  newest fork migration under its shipped name and drops the table, the index, the column and the ledger row in one
  transaction. Run it right after `rollback-drop-5011.sql` and before `rollback-drop-5009.sql`; the others refuse while `5010` is
  recorded. Loss: the assignments and their history; findings are untouched. Tested by
  `TestMigrationFindingAssigneeDropRecipeIsGuardedAndReversible`.
- **Number.** The design document reserved `5006`; `5006` to `5009` were taken on `main` (`5009` by the chat approvals of issue #9, merged first), so this is `5010`.

### Migration 5011 (Benchmark Center tables)

`db/migrations/5011_benchmark_center.sql` (first line `-- downgrade-safe: yes: four new tables and their indexes`) adds
`benchmark_runs` (durable jobs with an idempotency key, a plan hash, a lease and fence, and a partial unique index that
allows one non-terminal run at a time), `benchmark_case_results`, `benchmark_samples` (write-once raw measurements, unique per
run, case, cohort, repetition, attempt and metric, `value` NULL when there is no number) and `benchmark_baselines`
(issue #251, [ADR 0019](adr/0019-benchmark-center.md)). Nothing references another table: `initiator_id` is a plain number.

- **Downgrade-safe: yes.** A binary that does not ship `5011` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5011`; it ignores the tables.
- **Ledger.** Fifteen rows after a start, ending with `5011`. The reference catalog has the four tables with their
  constraints, indexes and the sample sequence (77 tables).
- **Archive.** The tables hold no task data and are not part of a task archive.
- **Drop recipe (destructive for benchmark history).** `db/testdata/upgrade/rollback-drop-5011.sql` acts only when `5011` is
  the newest fork migration under its shipped name and drops the four tables and the ledger row in one transaction. Run it
  right after `rollback-drop-5012.sql` and before `rollback-drop-5010.sql`; the others refuse while `5011` is recorded. Loss: benchmark
  runs, samples and baseline labels; tasks and findings are untouched. Tested by
  `TestMigrationBenchmarkDropRecipeIsGuardedAndReversible`.
- **Number.** `5011` was the next free number on `main` after `5010`; no open pull request carried a migration when it was
  chosen (checked with `gh pr list`).

### Migration 5015 (ASM asset, endpoint and observation tables)

`db/migrations/5015_asm_inventory.sql` (first line `-- downgrade-safe: yes: three new tables, ...`) adds the durable
inventory of issue #383 (ADR 0022 decision 4): `asm_assets`, `asm_endpoints` and `asm_observations`. **Number.** `5015`
is the next free number after `5014` of the pull request that merges before it (ADR 0022 C10: numbers are assigned at
merge time and a pull request renumbers at its final sync).

- **Downgrade-safe: yes.** A binary that does not ship `5015` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5015`; it ignores the tables. No existing table or column changes.
- **Ledger.** Nineteen rows after a start, ending with `5015`. The reference catalog has the three tables with their
  constraints and indexes (90 tables).
- **Scope.** Every primary key starts with `schedule_id`; every foreign key between the tables is composite, and the
  observation's run reference `(run_id, schedule_id)` uses the index `asm_api_runs_scope_uq` of `5012`. Deleting a
  schedule cascades through all of them. Deleting a run removes only that run's observations; assets and endpoints keep
  their first/last seen history.
- **Evidence and assumption.** Asset classification (`ownership`, `third_party`, `external_hosting`) is the server's
  assessment and follows the newest observation; `first_seen`/`last_seen` only move outwards. An observation's `basis`
  is fixed by its kind (`inferred` only for `service_hint`). `fields` is an allow-listed JSON object (at most 1024 bytes
  from the write path, 2048 bytes by CHECK); raw values are never stored.
- **Archive.** The tables are not part of a task archive.
- **Drop recipe (destructive for the asset inventory).** `db/testdata/upgrade/rollback-drop-5015.sql` acts only when
  `5015` is the newest fork migration under its shipped name and drops the three tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5016.sql` and before `rollback-drop-5014.sql`; the others refuse while `5015` is
  recorded. Loss: the assets, endpoints and observations; schedules, runs, artifacts and the API inventory are
  untouched. Tested by `TestMigrationASMInventoryDropRecipeIsGuardedAndReversible`.

### Migration 5012 (ASM API inventory tables)

`db/migrations/5012_asm_api_inventory.sql` (first line `-- downgrade-safe: yes: eight new tables, one unique index on
asm_runs, ...`) adds the durable API inventory of issue #320 (parent #314): `asm_api_origins`, `asm_api_operations`,
`asm_api_parameters`, `asm_api_sources`, `asm_api_source_revisions` (the immutable revision ledger),
`asm_api_operation_observations`, `asm_api_parameter_observations` and `asm_api_revision_changes`, and the unique index
`asm_api_runs_scope_uq` on `asm_runs (id, schedule_id)` that lets a revision name its run through a composite foreign key.
The tables hold sanitized identity metadata and opaque evidence references only.

- **Downgrade-safe: yes.** A binary that does not ship `5012` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5012`; it ignores the tables. No existing column changes.
- **Ledger.** Sixteen rows after a start, ending with `5012`. The reference catalog has the eight tables with their
  constraints and indexes plus the index on `asm_runs` (85 tables).
- **Scope.** Every primary key starts with `schedule_id`; every foreign key between the tables is composite. Deleting a
  schedule cascades through all of them. Deleting a run clears the run reference of its revisions only.
- **Retention and replay.** Two layers with two bounds. The *details* of a revision (its operation and parameter
  observations and its change list) are kept for the newest 100 revisions per source and for the latest complete one (the
  baseline of the comparison); older details are deleted and the ledger row is stamped `details_pruned_at`. The *ledger
  row* (`asm_api_source_revisions`: revision id, digest, coverage, scope/parser/policy revision, counts, sequence)
  **survives** the retention of the details and is removed only with its source or schedule. The ledger has its own
  documented limit, `APILedgerMaxRevisions` = 10000 revisions per source: the 10001st new revision id is refused with
  `ErrAPILedgerFull` (an identity is never forgotten to make room; the operator starts a new source id). A row costs a few
  hundred bytes. Consequence for idempotency: a replay of a revision whose details were pruned finds its ledger row and is an
  exact-replay **no-op** (same sequence, `Replay` and `DetailsPruned` set, no row written, `last_seq` unchanged); the same
  revision id with another digest, coverage or origin is `ErrAPIRevisionConflict`. A revision is **never** stored again as a
  new revision. A replay does not restore pruned details. The digest (`api-revision/v2`) covers the source kind, scope,
  parser and policy revision, coverage, the operations with their origin and the parameters with their operation; evidence
  references and the observation time are not content. Operations and parameters are never removed: absence from a scan or an
  incomplete import is not removal.
- **Concurrency.** Default READ COMMITTED with explicit locks. Fixed lock order: the per-schedule advisory lock
  `pg_advisory_xact_lock(0x4150494e, schedule_id)`, then the `asm_api_sources` row `FOR UPDATE`, then the inventory rows.
  The schedule lock serializes the ingests of one schedule (the per-schedule limits of 50000 operations and 500000
  parameters are therefore exact; two sources of one schedule cannot both pass the check) and removes upsert deadlocks
  between sources; other schedules do not wait. A transaction the database aborts as a deadlock (40P01) or a serialization
  failure (40001) is tried at most 3 times in all (two retries; the ingest is idempotent per revision) and then fails with
  `ErrAPIIngestAborted`, with nothing written; a canceled context is never retried. Conflicts are explicit errors:
  `ErrAPIRevisionConflict` (same id, other content; an operation under another origin; another source kind),
  `ErrAPIInventoryLimit`, `ErrAPILedgerFull`.
- **Trust contract.** The repository is not an authority for authorization or completeness. It stores a sanitized revision
  that an already authorized caller hands it; it does not know whether the source or the scope revision is authorized for the
  schedule, and it takes `coverage` as claimed. A successful ingest means "stored", never "authorized" or "complete". It does
  enforce structure, sanitization and schedule isolation (identities of another schedule are refused, foreign keys are
  composite). Documented by `TestAPIInventoryRepositoryIsNotAnAuthorizationOrCompletenessAuthority`.
- **Reads.** Keyset pages only (`WHERE key > cursor ORDER BY key LIMIT n`, page size at most 200, no OFFSET).
- **Archive.** The tables are not part of a task archive.
- **Drop recipe (destructive for the API inventory).** `db/testdata/upgrade/rollback-drop-5012.sql` acts only when `5012` is
  the newest fork migration under its shipped name and drops the eight tables, the index and the ledger row in one
  transaction. Run it right after `rollback-drop-5013.sql` and before `rollback-drop-5011.sql`; the others refuse while `5012` is recorded. Loss: the inventory and its revision history; schedules, runs and artifacts are untouched. Tested by
  `TestMigrationAPIInventoryDropRecipeIsGuardedAndReversible`.
- **Number.** `5012` was the next free number on `main` after `5011`; no open pull request carried a migration when it was
  chosen (checked with `gh pr list --repo mkilijanek/ARTEX` and `git ls-tree origin/main`). The migration needs PostgreSQL 15 or later (`ON DELETE SET NULL (column)`); CI and the reference catalog use 16..

### Migration 5013 (ASM API schema claims)

`db/migrations/5013_asm_api_schema_claims.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds the schema
claims of issue #323 (parent #314, decisions D1-D5 on #323): `asm_api_schema_claims` (one sanitized claim per revision,
parameter, kind and value: a type, format, constraint name with an integer bound, requiredness, auth scheme, media type or
the parameter id of a referenced schema node; never a sample, example, enum member, pattern or default) and
`asm_api_claim_changes` (the field-level changes of `asm.DiffAPISchema`, kept apart from `asm_api_revision_changes`, whose
CHECK is not altered).

- **Downgrade-safe: yes.** A binary that does not ship `5013` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5013`; it ignores the tables. No existing table, column or constraint changes.
  Such a binary computes every digest as `api-revision/v2`, so a replay of a revision that was stored **with** claims is
  `ErrAPIRevisionConflict` there (revisions without claims replay as before), and its retention does not delete
  `asm_api_claim_changes` rows (they stay until the newer binary prunes or the schedule is deleted).
- **Ledger.** Seventeen rows after a start, ending with `5013`. The reference catalog has the two tables with their
  constraints and the index `asm_api_schema_claims_param_idx` (87 tables).
- **Scope and membership.** A claim carries the composite foreign key `(schedule_id, source_id, revision_id,
  parameter_id)` to `asm_api_parameter_observations`: the database refuses a claim for a parameter that is not a member of
  the same revision of the same schedule. `fact_kind` is copied from the revision by composite foreign key; an observed
  claim is only a type, a media type or an auth scheme (CHECK). `claim_value` admits only `^[a-z0-9][a-z0-9_.+/=-]{0,127}$`;
  a `ref` value is a 64-hex parameter id, and the ingest requires it to name a parameter of the same revision.
- **Digest (D1).** A revision without claims is hashed exactly as before (`api-revision/v2`, byte for byte), so every stored
  revision replays as a no-op after the upgrade (`TestMigrationAPISchemaClaimsUpgradeKeepsStoredRevisionsReplayable`, golden
  digest in `db/asm_api_schema_test.go`). A revision with claims is hashed as `api-revision/v3` with its sorted claims
  (parameter, kind, value, confidence); the same revision id with other claims is `ErrAPIRevisionConflict`.
- **Retention.** Claims follow the details of their revision: `pruneAPIDetails` deletes the operation observations, which
  cascade to the parameter observations and on to the claims, and deletes the claim changes explicitly. The ledger row stays.
- **Reads.** Keyset pages only: `ListAPISchemaClaims` (one parameter of one schedule) and `ListAPIClaimChanges` (one
  revision), page size 100 by default and at most 200.
- **Drop recipe (destructive for the claims only).** `db/testdata/upgrade/rollback-drop-5013.sql` acts only when `5013` is
  the newest fork migration under its shipped name and drops the two tables and the ledger row in one transaction. Run it
  right after `rollback-drop-5014.sql` and before `rollback-drop-5012.sql`; the others refuse while `5013` is recorded. The inventory
  of 5012 and the revision ledger stay; a revision whose claims were dropped keeps its digest, so its replay with the same
  claims is still a no-op. Tested by `TestMigrationAPISchemaClaimsDropRecipeIsGuardedAndReversible`.
- **Number.** `5013` was the next free number on `main` after `5012` (checked with `git ls-tree origin/main db/migrations`).

### Migration 5014 (ASM API partial reason)

`db/migrations/5014_asm_api_partial_reason.sql` (first line `-- downgrade-safe: yes: one added column ...`) adds
`asm_api_source_revisions.partial_reason` (issue #323 S4, parent #314): why an observation revision of the API inventory
is partial, as a fixed token. **Number.** `5014` was the next free number on `main`
after `5013` (checked with `git ls-tree origin/main db/migrations`).

- **Downgrade-safe: yes.** `TEXT NOT NULL DEFAULT ''` plus two CHECKs: `partial_reason ~ '^[a-z_]{0,32}$'` and
  `coverage <> 'complete' OR partial_reason = ''`. An older binary neither reads nor writes the column; its inserts get
  `''`. It refuses the database unless started with `ARTEX_SCHEMA_ALLOW_NEWER=5014`.
- **Values.** Only the tokens the scanner-side inventory produces (`db.APIPartial*`: `body_not_read`, `body_truncated`,
  `body_unparsed`, `body_fields_capped`, `body_redacted`), checked by `IngestAPIRevision`, and only on a `partial` revision.
  `''` means no reason recorded: a complete revision, a partial one without a reason, and every revision stored before
  this migration. Never target text.
- **Digest.** The reason is not part of the revision digest, so every stored revision replays as a no-op after the upgrade,
  also when the replay carries a reason (it is not backfilled). Leaving it out lets no two different revisions collide: the
  scanner keys its note into the revision id, and the same revision id with a different recorded reason is
  `ErrAPIRevisionConflict`, like a different coverage.
- **Ledger.** Eighteen rows after a start, ending with `5014`. The reference catalog gains the column and its two
  constraints (87 tables, unchanged).
- **Drop recipe (destructive for the reasons only).** `db/testdata/upgrade/rollback-drop-5014.sql` acts only when `5014`
  is the newest fork migration under its shipped name and drops the column, its constraints and the ledger row in one
  transaction. Run it right after `rollback-drop-5015.sql` and before `rollback-drop-5013.sql`; the others refuse while
  `5014` is recorded. The revisions and their digests stay. Tested by `TestMigrationAPIPartialReasonDropRecipeIsGuardedAndReversible`.

### Migration 5016 (ASM run coverage manifest)

`db/migrations/5016_asm_run_coverage.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds
`asm_run_coverage` (issue #377, part of #246 step 1, ADR 0022 with its clarification 3): the durable `asm.CoverageManifest`
of a run, one row per `(run_id, check_name, target)`. The row holds the effective attempt (`outcome`, one of the nine
`asm.CoverageOutcome` values by CHECK; `detail`, a fixed token of at most 64 bytes; `evidence`, an opaque reference of at
most 128 bytes), `observed` (any attempt was ok), `attempts` (every attempt in recording order, a JSON array of 1 to 16
`{seq, outcome, detail?, evidence?}` by CHECK, outcomes checked by a jsonpath CHECK), `attempts_truncated` and
`recorded_at`. Only fixed tokens are stored: a lower-case check name, a normalized host key or an endpoint key, never an
observed value or evidence content.

- **Downgrade-safe: yes.** A binary that does not ship `5016` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5016`; it ignores the tables. No existing table, column or constraint changes (`asm_runs` is
  only referenced).
- **Ledger.** Twenty rows after a start, ending with `5016`. The reference catalog has the two tables with their
  constraints and primary key indexes (92 tables).
- **Writes.** `db.RecordASMCoverage` (own transaction) and `ASMRunTx.RecordCoverage` (inside `WithASMRun`) record one
  attempt by applying `asm.MergeCoverageAttempt` to the stored row (read, merge, write). The rule is the asm one, not a copy
  in SQL:
  - The attempt is retained in order (a failed attempt followed by a successful retry stays auditable).
  - The effective outcome is the precedence over all attempts (failed > timeout > interrupted > budget_exhausted >
    out_of_scope > partial > ok > empty > not_run), so a worse outcome replaces a better one and never the reverse.
  - `observed` keeps any ok attempt.
  - An attempt identical to a retained one is a replay and writes nothing.
  - Past 16 attempts of a pair, attempts are counted in `attempts_truncated` and still decide the effective outcome and
    `observed`.
- **Bound.** A run retains at most `asm.MaxCoverageEntries` attempts (which also bounds its pairs). A new pair beyond the
  bound is `ErrASMCoverageFull`; an attempt of an existing pair is merged and counted as truncated. The run's retained
  total is one row of `asm_run_coverage_totals` (`run_id`, `attempts`, CHECK 0 to 200000), read and advanced in the
  write's transaction under the per-run lock, so a write costs O(1) and never scans the run's coverage rows. Truncated,
  refused and replayed attempts do not move it.
- **Concurrency.** Lock order: the run row, then the per-run advisory lock `pg_advisory_xact_lock(0x41434f56, run_id)`. That
  lock serializes the read-merge-write and makes the bound exact under concurrent writers.
- **Reads.** `db.ASMRunCoverage` reads the manifest back with its attempts and validates it (`ErrASMNotFound` for an
  unknown run). The result is identical to the in-memory manifest built from the same attempts.
- **Cascade.** Deleting a run or its schedule deletes its coverage and its total.
- **Drop recipe (destructive for the coverage manifests only).** `db/testdata/upgrade/rollback-drop-5016.sql` acts only
  when `5016` is the newest fork migration under its shipped name and drops the two tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5017.sql` (before `rollback-drop-5015.sql`); the others refuse while
  `5016` is recorded. Schedules, runs, artifacts and the API inventory stay. Tested by
  `TestMigrationASMRunCoverageDropRecipeIsGuardedAndReversible`.
- **Number.** `5016` is the next free number after `5015` of the pull request that merges before it (ADR 0022 C10); it
  was `5014` until its final sync.

### Migration 5019 (ASM API documented operation auth claims)

`db/migrations/5019_asm_api_operation_claims.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds the
documented operation-level auth claims of the API inventory (issue #442, Refs #323, #314, #324):

- `asm_api_operation_claims`: one row per `(schedule, source, revision, operation, claim_kind, claim_value)`. `fact_kind`
  is `documented` only and `claim_kind` is `auth` only (CHECK); `claim_value` is one of the closed tokens `apiKey-header`,
  `apiKey-query`, `apiKey-cookie`, `http-basic`, `http-bearer`, `http-other`, `oauth2`, `openIdConnect`, `mutualTLS`,
  `none` (CHECK). Each row is one alternative of the operation's documented security. Scoped like `5013`: composite
  foreign keys to the revision (with its fact kind, so an observed revision cannot carry one) and to the operation's
  observation in that revision (so a claim names a member operation), both `ON DELETE CASCADE`, and a deferred one to
  the schedule's operation. No scheme name, description, URL, scope or header name is stored.
- `asm_api_operation_claim_changes`: the change of an operation's tokens against the baseline revision of the source (the latest complete revision,
  otherwise the documented anchor of the membership diff),
  `kind = 'documented_changed'`, `added` a JSON array of 1 to 10 tokens. Additions only (#314 A11): there is no removed
  column. A change is recorded only when both revisions carry operation claims.

- **Downgrade-safe: yes.** A binary that does not ship `5019` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5019`; it ignores the tables. No existing table, column or constraint changes.
- **Ledger.** Twenty-three rows after a start, ending with `5019`. The reference catalog has the two tables with their
  constraints and indexes (96 tables).
- **Digest.** A revision with operation claims is digested as `api-revision/v4`; without them the v2/v3 digest is
  unchanged byte for byte, so revisions stored before `5019` replay as no-ops after the upgrade. The offline import's
  revision id gains an auth section only when an operation carries a claim.
- **Retention.** Pruning a revision's details deletes its operation claims and changes; the ledger row stays and replays.
- **Drop recipe (destructive for the operation auth claims only).** `db/testdata/upgrade/rollback-drop-5019.sql` acts only
  when `5019` is the newest fork migration under its shipped name and drops the two tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5021.sql` and `rollback-drop-5020.sql` (it refuses while either is recorded) and before
  `rollback-drop-5018.sql`; the older recipes refuse while `5019` is recorded. The API inventory, its schema claims and the revision ledger stay. Tested by
  `TestMigrationAPIOperationClaimsDropRecipeIsGuardedAndReversible`.
- **Number.** `5019` is the next free number after `5018` (ADR 0022 C10).

### Migration 5017 (ASM durable discovery work items)

`db/migrations/5017_asm_discovery_work.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds
`asm_discovery_work` (issue #388, part of #246 step 5, ADR 0022 section 2.5 with its clarification C5): the durable
`asm.DurableWorkItem` of a run, one row per `(run_id, item_id)`. `item_id` is `asm.WorkItemID`, a digest of the schedule,
the scope and policy revision and the item key; for `endpoint_probe` the key is `asm.EndpointKey` (#382), so two virtual
hosts on one ip:port are two rows, and `target` (`ip:port`) is only what the classifier and the gate check. The row
holds the attribution (`schedule_id`, `run_id`), the check type (`kind`, closed set), the target, the producing item
(`origin`) and `depth`, the parts of an endpoint identity (`endpoint_key`, `asset_key`, `transport`, `scheme`, `vhost`;
only on `endpoint_probe`, by CHECK), the effective `scope_revision` and `policy_revision`, the lifecycle `state`
(`planned`, `running`, `done`, `failed`, `skipped`), `attempts` and `max_attempts` (1 to 16), the coverage `outcome` of
the last settled attempt (one of the nine `asm.CoverageOutcome` values), an optional fixed `detail` token and an opaque
`evidence` reference. A CHECK ties state, attempts and outcome together (a done row has an attempt and ok, empty or
partial; a failed row has spent its attempts). Only fixed tokens are stored.

- **Downgrade-safe: yes.** A binary that does not ship `5017` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5017`; it ignores the tables. No existing table, column or constraint changes (`asm_runs` and
  `asm_schedules` are only referenced).
- **Ledger.** Twenty-one rows after a start, ending with `5017`. The reference catalog has the two tables with their
  constraints, primary key indexes and the claim index `asm_discovery_work_claim_idx` (94 tables).
- **Writes.** `db.EnqueueASMWork` records the items a running run planned (an item already there is a duplicate and
  changes nothing, so a replay is a no-op); `ClaimASMWork` claims planned items of the current revision in the order of
  `asm.SortWork` (depth, kind, target, endpoint fields, ID); `SettleASMWork` ends a claim with its coverage outcome;
  `RecoverASMWork` interrupts the running items after a restart; `RetireStaleASMWork` closes planned items of another
  revision as `skipped` / `not_run` / `STALE_REVISION`. Every change is the asm transition (`Claim`, `Settle`,
  `Interrupt`, `Skip`, `Truncate`) and the UPDATE repeats the state and attempt it was computed from.
- **Claim fence and retry bound.** The attempt number is the claim generation: a settle that names an older attempt is
  `asm.ErrWorkFenced`; a terminal item never changes (`asm.ErrWorkTransition`). A retryable outcome (failed, timeout,
  interrupted, budget_exhausted) plans the item again while attempts remain, and fails it when they are spent.
- **Revision.** An item is claimed only under the scope and policy revision it was planned under; under a new revision the
  same item is a new row, so nothing done under the old revision counts under the new one (ADR 0021 mode C).
- **Bound.** A run accepts at most its cap of items (at most `asm.MaxToolCalls`). A new item over the cap is recorded as
  `skipped` / `budget_exhausted` / `TRUNCATED` (at most the cap again); further offers are only counted.
  `asm_discovery_work_totals` (`items`, `truncated`, CHECK 0 to 20000; `truncated_unrecorded`) is read and advanced under
  the per-run lock, so the cap is checked without scanning the run.
- **Concurrency.** Lock order: the run row (FOR KEY SHARE), then the per-run advisory lock
  `pg_advisory_xact_lock(0x4157524b, run_id)`, then the item rows. Two concurrent claimers get disjoint items.
- **Reads.** `db.ASMRunWork` returns the items in the claim order with the totals; every row is validated by the asm
  model (its ID and endpoint key are re-derived).
- **Cascade.** Deleting a run or its schedule deletes its work items and its totals.
- **Drop recipe (destructive for the work items only).** `db/testdata/upgrade/rollback-drop-5017.sql` acts only when
  `5017` is the newest fork migration under its shipped name and drops the two tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5018.sql` (before `rollback-drop-5016.sql`); the others refuse while `5017` is
  recorded. Schedules, runs, artifacts, coverage manifests and the API inventory stay. Tested by
  `TestMigrationASMDiscoveryWorkDropRecipeIsGuardedAndReversible`.
- **Number.** `5017` is the next free number after `5016` (ADR 0022 C10); it was `5019` until its final sync.

### Migration 5018 (index of the parameter-observation foreign key)

`db/migrations/5018_asm_api_parameter_observation_fk_index.sql` (first line `-- downgrade-safe: yes: one new index on an
existing table, ...`) adds `asm_api_parameter_observations_opobs_idx` on `asm_api_parameter_observations (schedule_id,
source_id, revision_id, operation_id)` (issue #425, measured in #424). Those are the columns, in order, of the table's
`ON DELETE CASCADE` foreign key to `asm_api_operation_observations`. Without the index, every operation observation that
`db.pruneAPIDetails` deletes made the cascade scan the revision's whole primary-key range of parameter observations
(about 9 to 13 seconds for one revision of 2,000 operations and 20,000 parameters); with it each lookup is an index-only
scan of a few pages. The prune code is unchanged.

- **Downgrade-safe: yes.** A binary that does not ship `5018` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5018`; nothing it does depends on the index. No table, column, constraint or row changes.
- **Ledger.** Twenty-two rows after a start, ending with `5018`. The reference catalog has the one new index (94 tables, unchanged).
- **Cost.** About 26 bytes per parameter observation as measured (7.96 MB for an index grown by inserts after the
  migration, about 25.7 bytes per row; about 1 MiB per 40,000 rows); the earlier estimate of 18 bytes per row was low.
  No visible change to the ingest cost (#425).
- **Build.** A plain `CREATE INDEX IF NOT EXISTS` inside the migration transaction: it blocks writes to
  `asm_api_parameter_observations` while it builds, which is bounded by the table size at the upgrade.
- **Drop recipe (no data loss).** `db/testdata/upgrade/rollback-drop-5018.sql` acts only when `5018` is the newest fork
  migration under its shipped name and drops the index and the ledger row in one transaction. Run it right after
  `rollback-drop-5019.sql` (before `rollback-drop-5017.sql`); the others refuse while `5018` is recorded. Tested by
  `TestMigrationAPIPruneIndexDropRecipeIsGuardedAndReversible`.
- **Number.** `5018` is the next free number after `5017` (ADR 0022 C10); it was `5017` until its final sync.
- **Replaced by `5022`.** `5022` drops this index and builds the same four columns in another order (see "Migration
  5022"). The file of `5018` is unchanged; on a database this release started, the index of `5018` exists only between
  the two migrations of the first start, or after `rollback-drop-5022.sql`, which builds it again.

### Migration 5020 (ASM legacy history import: provenance and marker)

`db/migrations/5020_asm_legacy_import.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds the provenance
of the one-time import of the legacy ASM history (issue #386, parent #246 step 4, ADR 0022 C7): `asm_legacy_imports`, one
row per imported schedule (the marker: `source` = `legacy_import` and `coverage` = `unverified` by CHECK, `counts` the
JSON report of the import, `over_cap`, `completed_at`), and `asm_legacy_import_runs`, one row per imported run (the
source run of its imported observations, the sha256 of the `assets.json` that was read, the number of observations).

- **Downgrade-safe: yes.** A binary that does not ship `5020` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5020`; it ignores the tables. No existing table, column or constraint changes (`asm_schedules`
  and `asm_runs` are only referenced, the latter through the unique index `asm_api_runs_scope_uq` of `5012`).
- **Ledger.** Twenty-four rows after a start, ending with `5020`. The reference catalog has the two tables with their
  constraints and indexes (98 tables, with the two of `5019`).
- **The import (`db.ImportASMLegacyHistory`, started by the server at every start for the schedules without a marker).**
  - *Once per schedule.* One transaction per schedule, under the schedule's inventory lock: the marker is re-read under the
    lock and written with the imported rows, so concurrent starts import a schedule once and a schedule with a marker is a
    no-op (its counts are reported, nothing is read or checked). A failure (a database error, a refused artifact) rolls
    the schedule back, leaves no marker and no imported row, is logged, and is retried at the next start; the other
    schedules go on.
  - *Refused artifacts (owner decisions of 2026-12-25 on #386: option B, then A, B, C, Q1–Q4 of the #675 round).* A
    legacy run the import reads refuses the import of its whole schedule when its `assets.json`
    - was cut at its cap (`asm_run_artifacts.truncated`): `db.ErrASMLegacyArtifactTruncated`, `reason=artifact_truncated`.
      The flag decides, even when the cut leaves valid JSON;
    - is well-formed JSON that decodes as a list of assets but has a field this release does not know:
      `db.ErrASMLegacyArtifactSchemaIncompatible`, `reason=artifact_schema_incompatible`. No field of `assets.json` was
      removed or renamed from v0.8.5m (the first release with ASM) to v0.8.9m (the json tags of `asm/model.go` at
      each of those tags are a subset of this release's), so such a file comes from a build with another format, not
      from corruption;
    - is empty or whitespace only, or anything else that is not a valid `assets.json` (a syntax error, a cut the store
      did not flag, a value of the wrong type, trailing data): `db.ErrASMLegacyArtifactInvalid`,
      `reason=artifact_invalid`. An explicit `[]` is a valid, empty artifact. The empty check is the importer's only:
      `asm.ParseSnapshot` still reads empty input as an empty list.

    The log line names the schedule, the run, the reason and what the retention keeps for the schedule, and never quotes
    the artifact (no key, value or character; at most an offset and a field name of this release's model):
    `[asm] legacy import: schedule=<id> refused, nothing imported, still pending (not imported), refused again at every
    start; retention keeps the legacy artifacts it reads (<n> assets.json, <bytes> bytes); ...: asm legacy import:
    schedule <id> run <run id>: asm legacy import refused: reason=...`. Nothing of the schedule is imported, no marker is
    written, the runs, their artifacts and the baseline are not touched, and the schedule stays pending; it is never
    reported or marked as imported. Every start refuses it again, with the same reason.
  - *Preflight.* Before it takes the schedule's inventory lock or writes anything, the import walks its selection
    without a transaction: for each run, newest first, the truncated flag, then the content, until the observation stop.
    A refusal is found there, so a refused schedule costs reads only: it holds no lock, does not delay the live writes of
    its schedule and does not starve the schedules after it in the 10-minute budget of a start. The transaction then
    takes the lock, lists the runs again and repeats every check while it imports, so a change between the preflight and
    the lock (an artifact cut or replaced, a run deleted) is refused or imported consistently.
  - *Selection (only it is validated).* The runs the import reads: the legacy runs (below) up to the run bound, newest
    first, until the observation stop; the run at which the stop is decided is read and checked too (its observations
    decide the stop), so its artifact refuses like any other, although the run is then counted over the cap. A
    truncated or invalid artifact of any other run (a durable or unfinished run, a run past the run bound or after the
    observation stop) does not refuse the import, and the documented bounds, candidates and single facts the inventory
    does not accept are counted, not refused: an intentional limit is not corruption.
  - *Retention while the import is pending.* `db.PruneASMArtifacts` (after every run) does not delete the `assets.json`
    of the newest 500 legacy runs (`db.DefaultASMLegacyImportLimits.MaxRuns`, the run bound of the import) of a schedule
    without a marker, the baseline's are kept as before, and every other artifact (`findings.json`, `actions.log`, ...
    of those runs, every artifact of the durable runs and of the other schedules) follows `retention_runs`. Every run
    this release starts has a coverage marker and is never legacy, so the kept set does not grow with new runs; it is
    released (pruned at the next run) once the schedule has its marker. The marker is read in the statement that
    deletes, and the import writes it in its own transaction, so no interleaving deletes an artifact the import still
    reads; automatic pruning therefore never turns a refused import into an import that succeeds without the pruned
    history. After a prune that kept artifacts past `retention_runs` the server logs `[asm] retention: schedule=<id> keeps
    <n> legacy assets.json (<bytes> bytes) past retention_runs=<n>: its legacy import is pending ...`. The storage held
    per pending schedule:

    ```sql
    SELECT count(*), COALESCE(sum(a.size), 0) FROM asm_run_artifacts a JOIN asm_runs r ON r.id = a.run_id
    WHERE r.schedule_id = <id> AND a.name = 'assets.json'
      AND NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = r.schedule_id)
      AND NOT EXISTS (SELECT 1 FROM asm_run_coverage_totals t WHERE t.run_id = r.id);
    ```

    (an upper bound of the kept set; the exact set is `db.ASMLegacyImportProtection`, also excluding runs with a
    durable observation and capped at 500 runs). The bound per schedule: at most the 500 newest legacy `assets.json`
    stored at the upgrade, each at most the artifact cap, and nothing added later. The exact set is also
    `pending_import` of `GET /api/asm/schedules/{id}/legacy-protection` (admin, read-only; added with decision Q-R
    below). There is no metric or schema column for it: that endpoint, the `[asm]` log lines (also in the admin log
    view, `GET /api/logs` and `/api/logs/history`) and these queries are the operator's view.
  - *Operator recovery procedure for a refused schedule.*
    1. Find it: the `refused` log line of each start (schedule, run, reason), and the pending schedules:
       `SELECT s.id, s.name FROM asm_schedules s WHERE NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id
       = s.id)`. A schedule in this list has not been imported, whatever else it shows.
    2. Leave it pending. The schedule keeps running normally; its new runs are durable and unaffected; only its legacy
       history is missing from the durable model until it is imported. The retention keeps what the import reads
       (above), so waiting loses nothing; check the storage it holds with the query above.
    3. Do **not** restore a database backup to lift it: the artifact is cut (or malformed) as it was stored, so every
       backup holds the same bytes (compare `asm_run_artifacts.sha256`). Do **not** delete the run or its
       `assets.json`, or the schedule: deleting the run deletes its history (and its observations through `5015`), and
       removing the artifact makes the next start import the schedule without that run, which is exactly the silent
       loss the refusal prevents. There is no API that replaces the artifact of a finished run.
    4. Report it on #386 with the schedule id, the run id and the reason. For `artifact_schema_incompatible`, also the
       version that wrote the run (the file has a field this release does not know).
    5. Once a replacement artifact is stored for the run (no such path ships in v0.9.0m), the next start imports the
       schedule exactly once.
  - *Open: permanently truncated originals.* A cut `assets.json` cannot be recovered from the database or its backups.
    What happens to such a schedule (for example an explicit, audited operator action that imports it without the cut
    run, or one that records a disposition) is an open owner decision on #386; v0.9.0m keeps it pending and its legacy
    artifacts kept, and deletes no history.
  - *Schedules v0.8.9m already imported (decision Q1).* v0.8.9m skipped a truncated artifact, counted it in
    `runs_truncated` and imported the rest of the schedule. Those markers and imported rows are kept as they are: the
    schedule is not imported again and nothing is deleted. The skipped runs' history is not in the durable model. Find
    them with `SELECT schedule_id, (counts->>'runs_truncated')::int AS runs_truncated, completed_at FROM
    asm_legacy_imports WHERE (counts->>'runs_truncated')::int > 0`, or `GET /api/asm/schedules/{id}/legacy-protection`.
    This release never counts a truncated run (it refuses instead), so a non-zero value always comes from v0.8.9m.
  - *Retention of the originals of those schedules (owner decision Q-R of 2026-12-26 on #675, option 1).* For a schedule
    whose marker has `runs_truncated > 0`, `db.PruneASMArtifacts` does not delete the `assets.json` of any of its legacy
    runs (the definition below: the cut originals v0.8.9m skipped and the originals it imported); their `findings.json`
    and `actions.log`, the durable runs and every other schedule follow `retention_runs`. The protection is derived from
    the marker, which is kept, so it holds across restarts, upgrades and every retention cycle. The set never grows
    (legacy runs are never created again).
    - *Limit.* 500 per schedule (`db.ASMLegacyTruncatedProtectionLimit`, the bound of the pending import's protection).
      A schedule with more originals than that keeps **all** of them: the protection is reported as exhausted and
      nothing protected is deleted because of the limit; the operator decides what to release.
    - *Visible state.* `GET /api/asm/schedules/{id}/legacy-protection` (admin) returns `truncated_originals`
      (`runs_truncated`, `protected`, `artifacts`, `bytes`, `limit`, `exhausted`, and `release` once released) and
      `pending_import` (decision A's kept set). Every start logs `[asm] legacy protection: schedule=<id> imported by
      v0.8.9m with runs_truncated=<n>: retention keeps its <n> legacy assets.json originals (<bytes> bytes) until an admin
      releases them ...`, and every prune that keeps such an original past `retention_runs` logs `[asm] retention:
      schedule=<id> keeps <n> legacy assets.json originals ...`; an exhausted protection adds `EXHAUSTED: <n> originals
      exceed the protection limit of 500, all of them are kept and nothing is deleted; an admin decision is needed`.
    - *Release (the only way to remove it).* `POST /api/asm/schedules/{id}/legacy-protection/release` with the body
      `{"confirm": true}`, admin accounts only (an analyst gets 403). It records the operator, the time, `runs_truncated`
      and the number and bytes of the protected originals in the `settings` table (key
      `asm_legacy_truncated_protection_released:<id>`; no schema change), and writes one audit line per admin attempt:
      `[audit] asm legacy-protection release: schedule=<id> operator=<user> remote=<addr> runs_truncated=<n>
      artifacts=<n> bytes=<n> exhausted=<bool> result=ok|not_found|not_applicable|already_released|error` (no artifact
      content; on success the counts are what was protected), and `... result=unconfirmed` for a request without
      `{"confirm": true}` (400, nothing changes, the body is not logged). A non-admin request is refused by the admin route
      gate before the handler (403) and writes no line of its own. The response of a successful release is the state
      after it (`protected: false`, `release` set). 409 for a schedule without such a protection (a pending import's kept set is released only by its
      import) or one already released. From the next prune on, the originals follow `retention_runs`: release only once
      the disposition of the truncated originals is decided, and after a backup if they must be kept.
  - *`null` as `assets.json` (owner decision Q-N of 2026-12-26 on #675).* A legacy `assets.json` that is exactly the JSON
    literal `null` (surrounding whitespace allowed) is normalized to the empty list `[]` and imported as a run with no
    asset. Nothing else is normalized: malformed JSON, a value of another type (object, string, number, boolean),
    trailing data after `null` (including a stray closing bracket: `null]`, `[]]`, `[]}`) and a `null` entry inside the
    list are refused as `artifact_invalid`: the importer requires the whole document to be one valid JSON value before it
    decodes it (`asm.ParseSnapshot`, shared with the baseline reads, is unchanged).
  - *Legacy runs only.* Runs with a coverage marker or with an observation of another source (the durable path), runs
    that have not ended and runs without an `assets.json` are skipped and counted.
  - *Nothing manufactured.* An entry is an observation of its run only when the run's diff stamped it (`missed_runs` 0
    and `last_seen` not before the run's start); `observed_at` is that `last_seen`; the asset's `first_seen` is lowered to
    the artifact's `first_seen`. Every imported observation has source `legacy_import` and an empty evidence reference.
    No coverage row and no coverage marker is written: an imported run keeps coverage version 0 and an imported fact never
    qualifies an absence in the coverage diff.
  - *What the artifact pins down.* Owned assets only. A host name's `ips` become `dns_a`/`dns_aaaa`; only an IP
    literal's ports become `port_open` rows (the artifact names no address for the ports of a host name); service names
    become `service_hint` (inferred, the artifact does not record whether a banner named the service). The ports of host
    names and every `tls` and `http` block (no port, no scheme) are counted as unattributed.
  - *Bounded.* At most 500 runs (the newest), 5000 assets per run and 20000 observations per schedule
    (`db.DefaultASMLegacyImportLimits`), and at most 10 minutes per start. A bound that bites is counted and sets
    `over_cap`; a run is never imported in part. A run that is still queued or running when its schedule is imported is
    counted in `runs_unfinished` and is not imported later.
  - *Lock.* The import of a schedule holds its inventory lock for the whole transaction (measured: about 30 s per 10000
    observations on a loaded local PostgreSQL 16, so up to about a minute at the bound). A live observation write of the
    same schedule waits; one that waits longer than 5 s (`asmWriteTimeout`) is counted in the run's
    `observation_write_failures`. This happens once per schedule, at the first start after the upgrade, or again at a
    later start when that import failed for another reason (a database error, an interrupted start). A refused schedule
    never takes the lock: its preflight refuses it first.
- **Cascade.** Deleting a run deletes its provenance row (and, through `5015`, its observations); deleting a schedule
  deletes its marker and provenance.
- **Drop recipe (destructive for the markers and provenance only).** `db/testdata/upgrade/rollback-drop-5020.sql` acts
  only when `5020` is the newest fork migration under its shipped name and drops the two tables and the ledger row in one
  transaction. Run it right after `rollback-drop-5021.sql` (it refuses while `5021` is recorded) and before
  `rollback-drop-5019.sql`; the older recipes refuse while `5020` is
  recorded. The imported observations stay in the tables of `5015`; after a re-upgrade the import runs again and every
  identical observation is a replay that writes nothing. Tested by
  `TestMigrationASMLegacyImportDropRecipeIsGuardedAndReversible`.
- **Number.** `5020` is the next free number after `5019` (ADR 0022 C10); it was provisional until its final sync with
  `5019` (#461) on main.

### Migration 5021 (host-scan work kind)

`db/migrations/5021_asm_discovery_work_host_scan.sql` (first line `-- downgrade-safe: yes: widens one CHECK of
asm_discovery_work by one kind; ...`) replaces the kind CHECK of `asm_discovery_work` (migration 5017,
`asm_discovery_work_kind_check`, same name) with one that also accepts `host_scan` (issue #474, part of #392): the one
port scan of an owned asset of a run, as a durable work item. Its target is the asset's host (a name, or an address for
an asset recorded by its address); like every kind but `endpoint_probe` it has no endpoint fields, which the endpoint
CHECK of 5017 already enforces. The fingerprint executor plans one item per owned host under the run's revision, claims
them together with `db.ClaimASMWorkKind` (the claim of `ClaimASMWork` restricted to one kind) and settles each with its
scan's coverage outcome, so a host is scanned once per run across executors and restarts: a done scan is never claimed
again, and a scan cut by a stop or a restart is interrupted, planned again and resumed within its retry bound.

- **Downgrade-safe: yes.** A binary that does not ship `5021` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5021`. It never writes `host_scan` and refuses to read a stored `host_scan` item; it reads
  work items only while their run is running, so only a run still running across the rollback meets one (its executor
  then stops with an error); finished runs keep their done items unread. No table, column, row or other constraint
  changes.
- **Ledger.** Twenty-five rows after a start, ending with `5021`. The reference catalog has the one changed constraint
  line (98 tables).
- **Build.** Two `ALTER TABLE` statements inside the migration transaction; adding the CHECK validates the existing rows
  (all of them pass: they hold only the kinds of 5017) under an exclusive lock of `asm_discovery_work` while it scans.
- **Drop recipe (destructive for the host_scan items only).** `db/testdata/upgrade/rollback-drop-5021.sql` acts only
  when `5021` is the newest fork migration under its shipped name; in one transaction it deletes the `host_scan` items,
  restores the 5017 definition of the CHECK and deletes the ledger row. The port-scan coverage attempts, the scanned ports
  and the actions.log lines stay; `asm_discovery_work_totals` keeps counting the deleted items, so a run's cap stays
  conservative. Run it right after `rollback-drop-5022.sql` (it refuses while `5022` is recorded) and before
  `rollback-drop-5020.sql`; the others refuse while `5021` is recorded. Tested by `TestMigrationASMHostScanWorkDropRecipeIsGuardedAndReversible`.
- **Number.** `5021` is the next free number after `5020` (ADR 0022 C10); it was provisional until its final sync with
  `5019` (#461) and `5020` (#469) on main.

### Migration 5022 (index order of the parameter observations)

`db/migrations/5022_asm_api_parameter_observation_index_order.sql` (first line `-- downgrade-safe: yes: one index
replaced by another on the same table, ...`) builds `asm_api_parameter_observations_op_rev_idx` on
`asm_api_parameter_observations (schedule_id, operation_id, source_id, revision_id)` and drops the `5018` index
`asm_api_parameter_observations_opobs_idx` (issue #501, measured in #426 / PR #499).

- **Why.** The foreign key check of `asm_api_schema_claims` looks up `(schedule_id, source_id, revision_id,
  parameter_id)`, the primary key of the table. The `5018` index starts with the same three columns. While the table has
  no statistics (a new deployment, until autoanalyze has run), the planner rates every index whose leading columns the
  check binds by equality at one row, and it chose the `5018` index and filtered `parameter_id` over the whole revision:
  about 20,000 rows per check, 40,000 checks per maximum import. A unique index in the exact foreign key order does not
  win that tie (measured), so adding an index cannot fix it; the `5018` index has to go. The new index has the same
  columns, so the `ON DELETE CASCADE` lookup from `asm_api_operation_observations` (all four columns by equality) still
  uses it, but the claims check can bind only `schedule_id` as its leading column, so it is never rated as a one-row path
  for that check.
- **Measured (PostgreSQL 16, fresh database, maximum import-shape revision of 2,000 operations, 20,000 parameters and
  40,000 claims, `TestAPIInventoryFirstImportFKPlan`).** Three revisions into an empty schedule, on a shared host
  (load average 4–13), n=1 each:
  - before (main `8333bbd7`): 196.1 s, 175.1 s, 23.1 s. After the first ingest the check used the `5018` index with
    `Rows Removed by Filter: 19999`, 19,889 buffers and 8.4 ms per call. *Inference* (not measured): the second ingest was
    still slow because its plan was built before autoanalyze ran; the statistics were only read after each ingest.
  - after (this migration): 17.2 s, 21.7 s, 22.2 s. The check used `asm_api_parameter_observations_param_idx` (index
    condition on `parameter_id`, 5 buffers, 0.06 ms) with no statistics at all. The prune cascade used the new index
    (0.08–0.09 ms). One `ANALYZE` of the table took 247–277 ms; nothing runs it.
- **Downgrade-safe: yes.** A binary that does not ship `5022` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5022`; nothing it does depends on either index (its drift report lists the new index as
  `extra` and the `5018` index as `missing`). No table, column, constraint or row changes.
- **Ledger.** Twenty-six rows after a start, ending with `5022`. The reference catalog has the new index instead of the
  `5018` index (98 tables, unchanged).
- **Build.** A plain `CREATE INDEX IF NOT EXISTS` and `DROP INDEX IF EXISTS` inside the migration transaction: it blocks
  writes to `asm_api_parameter_observations` while it builds, which is bounded by the table size at the upgrade. The
  index has the same columns and about the size of the `5018` index.
- **Drop recipe (no data loss).** `db/testdata/upgrade/rollback-drop-5022.sql` acts only when `5022` is the newest fork
  migration under its shipped name; in one transaction it deletes the ledger row, builds the `5018` index again and drops
  the `5022` index, which is the schema of `5021`. Run it right after `rollback-drop-5023.sql` (it refuses while `5023`
  is recorded) and before `rollback-drop-5021.sql`; the others refuse while `5022` is recorded. Tested by `TestMigrationAPIIndexOrderDropRecipeIsGuardedAndReversible`.
- **Number.** `5022` is the next free number after `5021` (ADR 0022 C10); it was provisional until its final sync with
  `5021` (#481) on main.

### Migration 5023 (source in the observation key)

`db/migrations/5023_asm_observation_source_key.sql` (first line `-- downgrade-safe: yes: replaces the primary key of
asm_observations by the same columns plus source; ...`) replaces the primary key `asm_observations_pkey` of `5015`,
`(schedule_id, run_id, subject_kind, subject_key, kind)`, by `(schedule_id, run_id, subject_kind, subject_key, kind,
source)` (issue #542, ADR 0022 C7). The file of `5015` is unchanged.

- **Why.** ADR 0022 C7 keeps source-specific observations side by side. Without the source in the key, a second source's
  observation of the same subject and kind in one run was refused (`ErrASMObservationConflict`) and the run's first
  observation won silently, even when both agreed. Now each source has its own row. The same source's identical
  re-delivery is still a replay that writes nothing, and the same source with other content is still a conflict.
- **Rows.** Every stored row keeps its key: the old key was unique, so the new one is too. No row, column or other
  constraint changes; `TestMigrationASMObservationSourceKeyUpgradeKeepsRows` compares every row before and after.
- **Reads.** `ListASMRunObservations` returns every source's row and orders them by host, kind, endpoint key, then the
  source in byte order. For a single source this is the order it had. The `assets.json` projection takes the union of the
  sources for port presence. Conflict-sensitive fields (addresses, service, version, certificate fingerprint and
  expiry) whose sources disagree on one subject are not newest-wins: the asset carries the additive `conflicts` marker
  with every candidate and its provenance, and `asm.Diff` keeps the last verified value (#561). Display-only values
  (TLS protocols and suites, HTTP status) keep newest-wins, then the smallest endpoint key, then the smallest source in
  byte order; that last step is a determinism-only tie-break, not a preference among sources.
- **Downgrade-safe: yes.** A binary that does not ship `5023` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5023`. Its queries do not depend on the key, and its drift report lists the changed key.
  No producer of this or an earlier release writes two sources for one subject and kind, so an older binary reads
  the same rows it wrote.
- **Ledger.** Twenty-seven rows after a start, ending with `5023`. The reference catalog has the new key (the constraint
  and its index line; 98 tables, unchanged).
- **Build.** One `ALTER TABLE` inside the migration transaction drops and rebuilds the unique index. Writes to
  `asm_observations` are blocked while it runs, for a time bounded by the table size at the upgrade.
- **Drop recipe (refuses a second source).** `db/testdata/upgrade/rollback-drop-5023.sql` acts only when `5023` is
  the newest fork migration under its shipped name. In one transaction it deletes the ledger row and restores the key
  of `5015`. The old key holds one row per subject and kind of a run, so it cannot keep the rows of a run where more
  than one source observed one subject and kind. The recipe never deletes such evidence (#561): if any `(schedule_id,
  run_id, subject_kind, subject_key, kind)` has more than one source, it raises and changes nothing (not the ledger,
  not the key, not a row). Restore the pre-upgrade dump instead. Where no run has two sources for one subject and kind,
  it deletes no row.
  Run it right after `rollback-drop-5024.sql` (it refuses while `5024` is recorded) and before
  `rollback-drop-5022.sql` (see "Order of the recipes"); the others refuse while `5023` is recorded.
  Tested by `TestMigrationASMObservationSourceKeyDropRecipeIsGuardedAndReversible`, which runs up, down and up again
  on a populated table.
- **Number.** `5023` is the next free number after `5022` (ADR 0022 C10); it was provisional until it merged on main
  (#548) and is final.

### Migration 5024 (API response declarations)

`db/migrations/5024_asm_api_response_declarations.sql` (first line `-- downgrade-safe: yes: two new tables, ...`) adds
`asm_api_response_sets` and `asm_api_response_declarations` (issue #324, owner decision of 2026-12-19, option 3).

- **Why.** A response was stored only through its header and body parameters, so a response declared without content
  (a `204`, a description-only `404`) left no row, and no description was ever kept: the per-origin `openapi.json`
  silently lost it. A specification revision now stores, per operation, whether it declares responses (`declared`,
  `none`, `invalid`, or `capped` over 20000 declarations per revision) and, per declared response, its status selector,
  whether it declares content, and its description or the reason it was withheld.
- **Descriptions.** Inert, untrusted text: 1 to 1024 bytes after whitespace collapsing, no control or format
  character, and none of the forms a CommonMark, GFM or HTML viewer could turn into markup, a link or an image: `<`, `>`,
  `&` (entity references), a backtick, `](`, `//`, `www.`, and the `javascript:`, `vbscript:` and `data:` schemes
  (reason `markup`). The CHECK `description !~ '[[:cntrl:]<>]'` is only the floor of the database; the import applies the
  full rule (`asm.APIDescriptionVerdict`) with `asmAPIDescriptionPolicy`, a best-effort value filter (URL, e-mail
  address, long hex, digit or token run, UUID, JWT, credential assignment) whose known limits include a value stated in
  prose, which it does not recognise and retains; a URL is reported as `redacted`. One that fails is withheld whole,
  never truncated or edited. The same function is applied again when the description is exported, to records stored
  earlier too: a stored text that fails it is exported as withheld with the reason it fails with
  (`response_description_markup`, `_redacted`, `_too_long`, `_unsafe`), in `openapi.json` and `api_inventory.json` alike,
  and never fails the export. Only the offline import retains descriptions; declared-metadata discovery stores
  `source_policy`.
- **Operation-level omissions.** `openapi.json` lists `response_set_capped` or `response_set_invalid` (no status) for an
  operation whose merged declared set sits beside a capped or invalid set of another documenting source, whose
  responses are not in the document. A source that holds no set (a revision stored before `5024`) beside a declared one
  is not listed.
- **Rows.** No existing row changes. A revision stored before `5024` has no set: its operations read as unknown
  responses and nothing is reconstructed. Its digest keeps its version, so it still replays
  (`TestMigrationAPIResponseDeclarationsUpgradeKeepsRevisions`). A revision with sets is hashed as `api-revision/v5`.
- **Downgrade-safe: yes.** A binary that does not ship `5024` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5024`; it neither reads nor writes the two tables.
- **Ledger.** Twenty-eight rows after a start, ending with `5024`. The reference catalog has two more tables (100).
- **Drop recipe.** `db/testdata/upgrade/rollback-drop-5024.sql` acts only when `5024` is the newest fork migration under
  its shipped name, and drops both tables and the ledger row in one transaction. The loss is limited to the stored
  declarations. The revisions keep their ledger rows and digests, so re-importing the same document is a replay that
  restores nothing; their operations read as unknown until a new revision of the source is stored. Run it right after
  `rollback-drop-5025.sql` (it refuses while `5025` is recorded) and before `rollback-drop-5023.sql`; the others refuse
  while `5024` is recorded. Tested by `TestMigrationAPIResponseDeclarationsDropRecipeIsGuardedAndReversible` (up, down
  and up again).
- **Number.** `5024` is the next free number after `5023` (ADR 0022 C10); it was provisional until it merged on main
  (#569) and is final.

### Migration 5025 (unverified ASM candidates)

`db/migrations/5025_asm_candidates.sql` (first line `-- downgrade-safe: yes: three new tables, ...`) adds
`asm_candidate_assets`, `asm_candidate_observations` and `asm_candidate_runs` (issue #386, ADR 0022 section 2.4 "C7
bounds and non-retained values", owner decision of 2026-12-22).

- **Why.** A host the guard did not prove owned (a candidate, `ownership: "unverified"` in `assets.json`) had no
  durable row. It is now stored at finalize as unverified metadata only, apart from the verified inventory of `5015`:
  host, resolved addresses (at most 64), third-party and external-hosting classification, source, run and time.
  `ownership` `unverified` and `basis` `inferred` are fixed by CHECK, and a CHECK limits every address to a short
  string (2 to 45 characters) of lower-case hex digits, colons and dots. That CHECK does not prove an address
  (hex-only text passes it); address validity, and with it the exclusion of banners and digests, is enforced by the `netip`
  validation in `db.prepareASMCandidates`. No column is meant for a banner, an issuer, certificate text, a secret or a
  digest of one. A candidate row is never presence, coverage or evidence for a removal, a
  resolution or the scope, and never plans a probe.
- **Bounds.** At most 2,000 candidates per run, and 20,000 candidate observations and 20,000 candidate assets per
  schedule: fixed counts, independent of `retention_runs`. Selection is deterministic: the candidates the baseline
  references first, then the others by asset key. When the baseline's references alone exceed the per-run cap, nothing
  is stored and the record is refused.
- **Notice.** `asm_candidate_runs` holds, per finalized run, how many candidates were offered, recorded, truncated by
  the cap, unstorable, and whether the record was refused. A truncated, unstorable or refused record also sets the run
  counters `candidates_truncated`, `candidates_unstorable` or `candidates_refused` (with `candidates_recorded`) and a
  line in `summary.md`. A run whose `assets.json` exceeded 20,000 candidates (owner decision Q-C) sets the counter
  `candidates_dropped` and a `summary.md` line; the least recently seen candidates are left out of the artifact (not
  out of these tables). A run finalized against an unreadable baseline stores no notice. A truncated record keeps every
  baseline reference; a run without a notice (a run before `5025`, a recovered run), with a refused record or with
  unstorable candidates has unknown candidates. An error of the write fails the finalize: nothing of the run is
  stored.
- **Pruning.** In the finalize transaction: the oldest candidate observations first, never those of the run being
  written or of the newest complete run, then the candidate assets no observation links. No verified row is touched.
- **Rows.** No existing row changes. Runs before `5025` get no candidate row and no notice; nothing is reconstructed
  (`TestMigrationASMCandidatesUpgradeKeepsInventory`). `assets.json` lists the candidates as before; since the producer
  switch (#386, see "Migration 5026") it lists the run's stored selection.
- **Downgrade-safe: yes.** A binary that does not ship `5025` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5025`; it neither reads nor writes the three tables.
- **Ledger.** Twenty-nine rows after a start, ending with `5025`. The reference catalog has three more tables (103).
- **Drop recipe.** `db/testdata/upgrade/rollback-drop-5025.sql` acts only when `5025` is the newest fork migration under
  its shipped name, and drops the three tables and the ledger row in one transaction. The loss is limited to the stored
  candidates and the per-run notices: after the next start of a release that ships `5025`, the runs before it have
  unknown candidates. Run it right after `rollback-drop-5026.sql` (it refuses while `5026` is recorded) and before
  `rollback-drop-5024.sql`; the others refuse while `5025` is recorded. Tested by
  `TestMigrationASMCandidatesDropRecipeIsGuardedAndReversible` (up, down and up again).
- **Number.** `5025` is the next free number after `5024` (ADR 0022 C10); it was provisional until it merged on main
  (#599) and is final.

### Migration 5026 (listed owned IP literals)

`db/migrations/5026_asm_listed.sql` (first line `-- downgrade-safe: yes: one new table, ...`) adds
`asm_listed_addresses` (issue #386, ADR 0022 section 2.4 "C7 listed record for an owned IP literal", owner decisions of
2026-12-23, Q1 to Q5).

- **Why.** An owned IP address recorded with `asm_record_asset` is listed: it belongs to the defined scope, nothing
  more. The listing, with its time, is stored apart from every observation: schedule, run, the normalized address, the
  source and the listing time. A CHECK limits the address to a short string (2 to 45 characters) of lower-case hex
  digits, colons and dots and the source to a short identifier; address validity, and with it the exclusion of host
  names, banners and digests, is enforced by the `netip` validation in `db.prepareASMListed`. There is no column for a
  host name, a banner, certificate text, a secret or a digest. A listed row is never presence, coverage, a miss or
  evidence for a removal or a resolution, and no code plans a probe or decides scope from it.
- **Behaviour change.** With this release a port-less owned IP literal that no probe observed is no longer a present or
  new asset in `assets.json` and `changes.json`, and a baseline entry of it is carried unchanged; a literal that a probe
  observed has `first_seen` at its first stored observation, not at its listing (owner decision on #386, accepted as a
  deliberate semantic correction).
- **Bounds.** Written once per run, at finalize, in the run's finalize transaction (`db.ASMRunTx.RecordListed`), at most
  5,000 rows per run (the per-run asset cap). An error of the write fails the finalize: nothing of the run is stored.
  Deleting a run or a schedule deletes its rows.
- **Retention (owner decision R1 on #386, 2026-12-23).** The same finalize transaction prunes the schedule's listing to
  the retained runs: the run itself, the newest other runs that are not skipped, queued or running up to
  `retention_runs` runs in all, and the baseline (the newest complete run other than the current one), which with the
  current run is never pruned. At most (`retention_runs` + 1) × 5,000 rows per schedule, checked after the delete (the
  finalize fails over it). `retention_runs` is validated to [1, 1000] in `ASMScheduleInput.Validate` (the column's
  CHECK from 5007 is only `>= 1`; the prune clamps to the same range), so the largest bound is 5,005,000 rows, and
  55,000 at the default of 10. A failed or refused finalize prunes nothing (rollback). Tested by
  `TestASMListedPruneKeepsRetainedRunsAndBaseline`, `…RespectsThePerScheduleBound`, `…CountsTheCurrentRunInTheWindow`,
  `…RollsBackWithAFailedFinalize` (db and server) and `TestASMListedPruneAtFinalize`.
- **Storage per schedule.** Measured on `postgres:16-alpine` (table and its two indexes as in 5026, the primary key and
  `(schedule_id, address)`; foreign keys left out as they store nothing; rows bulk-inserted, then `VACUUM ANALYZE`;
  `pg_total_relation_size`): 5,000 IPv4 rows 1.11 MiB, 5,000 long-form IPv6 rows 1.77 MiB; 55,000 rows (the default
  bound) 8.59 MiB IPv4, 13.90 MiB IPv6, about 164 and 265 bytes a row with indexes. Estimate, extrapolated linearly
  from those per-row figures, for the largest bound of 5,005,000 rows: about 0.82 GB (IPv4) to 1.33 GB (IPv6) per
  schedule, more with index bloat from pruning.
- **Indexes (owner decision 6 on #386, 2026-12-24).** The primary key `(schedule_id, run_id, address)` and
  `asm_listed_addresses_address_idx (schedule_id, address)`. There is no separate `(run_id, schedule_id)` index: with
  EXPLAIN on PostgreSQL 16 over 1,200,000 rows (20 schedules, 12 listed runs of 5,000 each), the read by run
  (`ListASMRunListed`, `RunListed`) and the foreign-key cascade of a run delete use the primary key's leading columns
  with the same time as the dropped index (about 4 ms each for 5,000 rows), and the count, the prune and the cascade
  of a schedule delete use `(schedule_id, address)` either way.
- **Global inventory (owner decision R3).** An owned IP literal a run only listed creates no row in the global `assets`
  table and changes no existing row; a literal with a stored observation gets its row as before; `asmWriteRows` deletes
  no row (`TestASMListedLiteralStaysOutOfTheGlobalInventory`). The migration is DDL only (one table, one secondary index, no
  data statement), so it deletes no row of `assets` either.
- **Rows.** No existing row changes. Runs before `5026` get no listed row; nothing is reconstructed
  (`TestMigrationASMListedUpgradeKeepsInventory`, `TestUpgradeV089mListedLiteralKeepsHistory`).
- **Downgrade-safe: yes.** A binary that does not ship `5026` refuses the database unless it is started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5026`; it neither reads nor writes the table.
- **Producer switch (#386, no migration of its own).** In the same release, `assets.json` and `changes.json` of a
  finalized run are written from the projection of the run's durable rows (ADR 0022 section 2.4, "C7 producer
  switch"). Every complete run's `assets.json` then carries the asset field `not_retained` (an asset with a port or
  TLS), `http.requested_status` (an asset with HTTP, owner decision D1) and, when sources disagree, `conflicts`. The
  `http` observation's optional `final_status` is a validated jsonb field, no migration. A binary that does not know
  these fields (v0.8.9m and every release
  before it; its reader refuses unknown fields) reads such a file as an unreadable baseline: started with
  `ARTEX_SCHEMA_ALLOW_NEWER` or after the drop recipes, each of its runs ends failed `baseline_unreadable` for as long
  as the newest complete run is one written after the switch. Nothing is removed or resolved, but the schedule makes no
  progress on that binary. The drop recipes do not touch run artifacts, and nothing resets a baseline automatically.
  The way back is the pre-upgrade backup: see "Going back below the producer switch" below.
- **Ledger.** Thirty rows after a start, ending with `5026`. The reference catalog has one more table (104).
- **Drop recipe.** `db/testdata/upgrade/rollback-drop-5026.sql` acts only when `5026` is the newest fork migration under
  its shipped name, and drops the table and the ledger row in one transaction. The loss is limited to the stored
  listings; `assets.json` never carried them. Run it **first** of all the recipes (before `rollback-drop-5025.sql`);
  the others refuse while `5026` is recorded. Tested by `TestMigrationASMListedDropRecipeIsGuardedAndReversible` (up,
  down and up again).
- **Number.** `5026` is the next free number after `5025` (ADR 0022 C10), the last migration on main; it is final.

#### Going back below the producer switch

Owner decision 2 on #386 (2026-12-24). **A downgrade below this release is not claimed as supported.** The procedure
below is documented, but no automated test runs it (the release's rollback check of it is NOT_RUN); rehearse it on a
copy first (the setup of "Dry run on a restored copy of a real database"). Nothing in ARTEX resets a baseline
automatically, and no step below deletes an observation or a finding of the database you leave.

**The safe way back: the pre-upgrade backup.** Step 1 of "Before you start" took it with `scripts/backup.sh`. Use one
taken with `--with-data` if the instance keeps worker artifacts and evidence in `data/`; the ASM run artifacts
(`assets.json`, `changes.json`, `findings.json`, `summary.md`, `actions.log`) are rows of `asm_run_artifacts` and come
back with the database dump.

1. **Keep what the newer release recorded.** Stop every ARTEX instance, then take a full dump of the upgraded
   database, and of `data/`, with `scripts/backup.sh --with-data --output-dir <another directory>`, and keep both.
   The restore replaces the database: observations, findings, runs and artifacts recorded after the upgrade exist
   afterwards only in this dump. Do not delete it.
2. **Restore** the pre-upgrade dump into a **freshly created database** ("Restores" above: only a full dump, never a
   partial or data-only restore, never an edited ledger), and the matching `data/` archive into an empty `data/`
   directory. Both must come from the same `scripts/backup.sh` run.
3. **Start the older release** you upgraded from, without `ARTEX_SCHEMA_ALLOW_NEWER`. Its start must not refuse the
   ledger; if it does, the database is not the pre-upgrade one: stop and restore again.

**Verify after the restore**, before any schedule runs (prefix each `psql` as in "`psql` with the shipped Compose
file"):

- **Database.** `ARTEX_PG_DSN` (or `POSTGRES_DB`) names the database you restored into ("Check the database name
  after a restore"), and the console does not ask for first-run setup.
- **Migration ledger.** `SELECT version, name FROM schema_migrations ORDER BY version` lists exactly the ledger of the
  release you went back to; for v0.8.9m it ends with `5023` and has none of `5024`, `5025`, `5026`.
  `SELECT to_regclass('asm_listed_addresses'), to_regclass('asm_candidate_assets')` returns two NULLs.
- **Artifacts.** No `assets.json` of the restored database carries the newer fields:
  ```sql
  SELECT count(*) FROM asm_run_artifacts
   WHERE name = 'assets.json' AND (position('"not_retained"' in convert_from(content, 'UTF8')) > 0
                                   OR position('"conflicts"' in convert_from(content, 'UTF8')) > 0
                                   OR position('"requested_status"' in convert_from(content, 'UTF8')) > 0);
  ```
  returns `0`; the newest complete run of each schedule has an `assets.json` and a `findings.json` that are not
  truncated (`SELECT r.schedule_id, r.id, a.name, a.truncated FROM asm_runs r JOIN asm_run_artifacts a ON a.run_id =
  r.id WHERE r.status = 'complete' AND r.complete AND a.name IN ('assets.json', 'findings.json') AND r.id = (SELECT
  max(id) FROM asm_runs WHERE schedule_id = r.schedule_id AND status = 'complete' AND complete)`), and the `data/`
  tree matches the archive (`tar -tzf` against `find data -type f`).
- **Counts.** The row counts of `asm_runs`, `asm_run_artifacts`, `asm_observations` and `findings` equal the ones the
  dump holds (count them in the setup of "Dry run on a restored copy of a real database" before you switch).
- **First run.** The first run of each schedule on the older release ends without `baseline_unreadable`.

**Without a pre-upgrade backup** there is no supported way back. The older release on the upgraded database (with
`ARTEX_SCHEMA_ALLOW_NEWER`, or after the drop recipes) fails closed: each run ends failed `baseline_unreadable` and
removes, resolves and publishes nothing. The recommended course is to keep or return to the newer release. Getting a
schedule to progress on the older release needs a new baseline, and that is an **explicit operator decision**: no
binary, recipe or script of this release makes it, and it must not be made by deleting runs, artifacts, observations
or findings. No step of this procedure deletes an observation (`asm_observations`) or a finding. The drop recipes are
not part of it: those of `5025` and `5026` drop the stored candidates and listings (their sections state the loss), so
take the dump of step 1 before running any of them.

#### Schedules with `seed_ips`

The scope key `seed_ips` needs no migration, but a release without it refuses a stored scope that has it (unknown keys
are refused). Schedules without the key are not affected. Rehearsed with the v0.8.9m server built from its tag, with
`ARTEX_SCHEMA_ALLOW_NEWER=5026` and after the drop recipes of `5026`, `5025` and `5024`, on schedules without a
baseline. The baseline case (step 3 below) was tested in the v0.8.9m source with its own fixtures and a stored item, not
with two servers. This does not make a downgrade below the producer switch supported: the section above still applies.

On the older release such a schedule stays in the list with its scope, but it does not run. A manual start answers
`409 the scope or limits of the schedule cannot be read`. **A scheduled start leaves only a server log line**
(`[asm] schedule=N slot ...: not started: ...`), no run row, and its slot is used up. An edit that keeps the scope, also
switching the schedule off, is refused with `field seed_ips not found`. A run that was active at the switch stays
`running` until the schedule can start a run again, and then ends `partial` (`interrupted`). Nothing is probed, widened or deleted, and the newer release continues with the stored scope and history.

**Before a downgrade**, on the newer release:

1. List the schedules: `SELECT id, name FROM asm_schedules WHERE scope ? 'seed_ips'`.
2. Let their active runs end, note the addresses, and remove `seed_ips` from each scope. The history of the addresses
   stays.
3. Let one more run of each of them complete. The older release reads the work items of the last run that re-checked a
   baseline, and refuses a `dns_resolve` item that names an address: without this step every run of a schedule with a
   baseline ends `partial` (`discovery_error`) there.
4. Stop, and go back as described above.

If the older release already runs, save the scope there without `seed_ips`: the schedule loads again, but step 3 is
possible only on the newer release. After the next upgrade, add the key again: the addresses keep their identity.

### Migration 5004 (Signal sidecar)

`db/migrations/5004_signal_sidecar.sql` (first line `-- downgrade-safe: yes: additive (two tables, one view, four
functions); earlier releases never reference them`) creates the tables `signal_sidecar_config` and
`signal_sidecar_status` (one row each, inserted by the migration), the view `signal_sidecar_config_v` and four
functions: `signal_sidecar_heartbeat`, `signal_sidecar_set_link` and `signal_sidecar_set_groups`, which the sidecar's
database role calls, and the grant helper `signal_sidecar_grant`. The role itself is not created by the migration:
the server creates and checks it at start when `ARTEX_SIGNAL_DB_PASSWORD` is set.

- **Ledger.** After a start the ledger holds eight rows and ends with `5004`. The reference catalog has two more
  tables (65 tables) and one view.
- **Downgrade-safe: yes.** Older binaries never read these objects. A binary that does not ship `5004` refuses the
  database unless it is started with `ARTEX_SCHEMA_ALLOW_NEWER=5004`; set it in `.env`, restart, remove it when the
  right binary runs. Read the risk in "The override" above.
- **Drop recipe (destructive for the stored Signal state).** Stop every ARTEX instance and the sidecar, take a dump,
  and run `db/testdata/upgrade/rollback-drop-5004.sql` with `ON_ERROR_STOP` (change the role name in the file when
  `ARTEX_SIGNAL_DB_ROLE` named another one). It acts only when `5004` is the newest fork migration and its row has
  the shipped name, and raises, changing nothing, on any other ledger. In one transaction it:
  0. sets `lock_timeout` to 5 seconds, so a lock held by another session ends the run with SQLSTATE `55P03`
     instead of waiting for ever. That means a session is still connected (the sidecar, an ARTEX instance or a
     client): disconnect it and run the file again;
  1. reads `signal_sidecar_config.public_temp_revoked` first; when the configuration row is gone it raises a
     warning and does not grant `TEMPORARY` back, because it cannot know whether provisioning had taken it away;
  2. drops the role (only a role that carries the comment `artex signal sidecar`; any other role of that name makes
     the recipe raise) and everything it owns or was granted in this database;
  3. drops the view, the four functions and the two tables;
  4. runs `GRANT TEMPORARY ON DATABASE <database> TO PUBLIC` **only when the flag was true**: provisioning sets the
     flag when it took `TEMPORARY` away from `PUBLIC`, so a database where `PUBLIC` never held it, or where an
     operator removed it, ends as it was;
  5. deletes the ledger row last.
  The sidecar's own data volume is not touched.
- **Order.** Run this drop right after the drop of `5005` (see "Order of the recipes"). All the later ones refuse while
  `5004` is recorded, and this recipe refuses while `5005` is recorded.
- **Restore.** A dump taken after the upgrade holds `GRANT` lines for the role, but not the role (roles belong to the
  cluster). **Create the role first** (statements in the example deployment README, "Backup of the account"), then
  restore. Without the role, the grant lines fail with `role "artex_signal" does not exist`, and with `pg_restore`
  a function's `REVOKE ALL ... FROM PUBLIC` is sent in the same command as its `GRANT`, so it fails too: three
  SECURITY DEFINER functions stay executable by `PUBLIC`. ARTEX re-creates the role and its grants at the next start,
  but does not revoke `PUBLIC` again. After any restore without the role, and after a restore with `--no-acl` or of a
  dump made with `--no-acl` / `-x` (which drop the `REVOKE` lines; do not use them), run the four `REVOKE`
  statements and the check query from the same README section.

### Restores

Restore **only a full dump** (all of `scripts/backup.sh`'s output) into a **freshly created database**. Data and
ledger then come from the same moment, and the pending migrations run once. A partial restore, a data-only restore
and manual edits of `schema_migrations` are **unsupported**: the ledger would no longer describe the data, and a
migration could run twice or be skipped.

**Restore `data/` with the dump.** `scripts/backup.sh --with-data` writes the dump and `artex-data-<timestamp>.tar.gz`
in one run. Restore both from the same run, never into a running stack, as root: only root restores the modes and
numeric owners of the container-written files (root and the tool user, uid 30002) unchanged. Use the shipped script,
at the installation root, with the timestamp of the backup, and the procedure that fits the host (README, "Restoring
a backup"):

```bash
sudo scripts/restore.sh --existing 20260101T032000Z   # an installation that exists and holds data now
sudo scripts/restore.sh --new-host 20260101T032000Z   # a new host: .env and backups/ in place, images built, nothing started
```

It runs with `set -euo pipefail` and `psql -v ON_ERROR_STOP=1`: the first command that fails ends it, so nothing is
dropped or moved unless every check before it passed, and the services stay stopped after a failure. It deletes
nothing. With `--existing` it stops `artex`, `artex-runner` (and `artex-signal` with the Signal override) and this
installation's task containers (`scripts/task-containers.sh stop`: the containers labelled
`artex.managed_by=artex-runner` whose bind mounts come from this installation's `data/`, never those of another
installation on the host), backs up the current state into `backups/before-restore-<now>` and checks it, then
restores the database into a freshly created one (in one transaction, `psql -1`), extracts the archives into a
staging directory and only then moves `data/` (and `skills/`, when `backups/artex-skills-<timestamp>.tar.gz` exists)
aside with the timestamp, recreates the containers and fails unless the start logs `[schema] drift: none`. With
`--new-host` it starts only `postgres` and waits for its first initialisation (`artex` must not start before `data/`
is back, or it creates a new evidence key), requires the database to be empty or absent instead of backing it up,
restores `data/` before the database, and otherwise does the same. The earlier `artex-restore.sh` block of this section is
replaced by the script.

Without `restore complete`, read the first error, fix the cause and run the script again with the same timestamp: in
the same mode after a failure in stages 1 to 5, with `--existing` after a failure in stage 6. If it failed after
`dropdb`, the backup of the state before the restore is in the `before-restore` directory of the first run, not
of the repeat. A failing statement, such as a missing `artex_signal` role (see "Restore." of the `5004` recipe
above), stops the database restore. Extracting into the existing `data/` is not a restore: files created after the
backup stay next to the restored SQLite index and workspaces. Recreate the containers rather than start them: a
kept container keeps its `/app/jwt.key`, and with it the restored database undoes every session revocation made
after the dump. The archive is only consistent if `artex`, `artex-runner` and the task containers were stopped while
`--with-data` ran (`scripts/backup.sh --with-data --stop-services` does that), because
`data/traffic/_index/index.sqlite` is a live SQLite database in WAL mode. The backup contains neither `./skills`,
`.env` nor `jwt.key`.

**Restore under the same `POSTGRES_USER`.** `scripts/backup.sh` runs a plain `pg_dump`, which keeps object
ownership: the dump has an `ALTER ... OWNER TO <user>` line for every table, sequence, view and function (166 on a
database at `5026`), naming the `POSTGRES_USER` of the installation that made it. Restore it into a stack with the
**same** `POSTGRES_USER`, so keep the original `.env` with the backups. On a new host, put that `.env` in place before
the first `docker compose up`: the `postgres` image creates the `POSTGRES_USER` role only when it initializes an
empty volume, and changing `.env` afterwards does not rename the role. With another user, the restore stops at the
first `ALTER ... OWNER TO` with `ERROR:  role "<old user>" does not exist` (`ON_ERROR_STOP=1`), after `dropdb` and
`createdb`, with part of the dump restored; the services stay stopped. (Without `ON_ERROR_STOP`, `psql` would go
on, print that error once per object and leave every object owned by the new user.) To restore under the other
user anyway, give the old owner a role without login, run the script again, then hand every object to the current
user and remove the role:

```bash
set -a; . ./.env; set +a
gunzip -c "backups/artex-db-$TS.sql.gz" | grep -m1 -oE 'OWNER TO [^;]+'   # OWNER TO <old user>
PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c 'CREATE ROLE <old user> NOLOGIN'
sudo scripts/restore.sh --existing "$TS"                                   # prints restore complete
PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -c "REASSIGN OWNED BY <old user> TO \"$POSTGRES_USER\"" -c 'DROP ROLE <old user>'
```

Write `<old user>` exactly as the dump prints it after `OWNER TO`. `REASSIGN OWNED` acts on the database it runs in,
here the restored one. Do not delete the `OWNER TO` lines from the dump with `sed` instead: a data row of a `COPY`
block can match the same pattern. A dump in plain SQL cannot be restored with `pg_restore --no-owner` either.

**Check the database name after a restore.** If the DSN names a database that does not exist on the server, ARTEX
creates it and starts as a fresh installation: an empty schema, a new ledger, the first-run setup. It does not
refuse. This is older behaviour, not new in this release, but after a restore into a database with another name it
looks like data loss. If the console asks for first-run setup after an upgrade or a restore, stop and compare the
database name in `ARTEX_PG_DSN` (or `POSTGRES_DB` with Docker Compose) with the one you restored into.

With Docker Compose, `ARTEX_SCHEMA_ALLOW_NEWER` is read from `.env` and passed to the container by
`docker-compose.yml`; an empty value means it is not set.

## What the validation covers

Starting points ("shapes"), each loaded into a temporary PostgreSQL 16 database with a data
fixture of synthetic rows:

| Shape | What it is |
|---|---|
| `r0509` | `db/schema.sql` as released in 0.5.9m, 0.5.10m and 0.5.11m (identical bytes) |
| `r0512` | `db/schema.sql` as released in 0.5.12m (0.5.13m adds `findings.ticket_id` to it) |
| `r0513` | `db/schema.sql` as released in 0.5.13m: the schema that is now frozen, and the same bytes as in 0.5.14m (no ledger) |
| `s2a` | release 0.5.15m, the first release with the ledger: the frozen `schema.sql`, the four baseline migrations `0001`, `0002`, `0003`, `5001` and their ledger rows (the manifest records it as shape `s2a`, tag `v0.5.15m`, with a `migrations` list). Its data fixture is the `r0513` one |
| `s3a` | release 0.5.17m (`v0.5.17m`), the last release before `5003`: the same frozen `schema.sql` as `s2a` (fixture `schema-951f3d0c8859.sql`), the ledger `0001 0002 0003 0004 5001 5002` and the table `tool_rag_observations`. As the manifest names it: shape `s3a`, tag `v0.5.17m`, commit `024abf634efb`, with a `migrations` list of those six rows. Its data fixture is the `r0513` one; startup adds only the four detection tables and the ledger row `5003`. `db/testdata/upgrade/flags-v0.5.17m.txt` records the startup seeds it ran |
| `legacy` | **synthetic**: `r0509` plus `legacy-mutations.sql`, which puts back the old forms that the upgrade branches of `schema.sql` look for. It is not a recorded release |

Checks (test names are in `db/`, `db/dbtest/` and `server/`):

- **Fixtures are what they claim to be.** The sha256 of each recorded schema is a constant in
  test source and in `db/testdata/upgrade/manifest.json`; a test fails if a hashed file holds a
  CR byte, and `TestGitHistoryFixtures` compares each fixture with
  `git show <commit>:db/schema.sql` by commit id.
- **Fresh database** after startup (`Open` alone: it adopts the baseline migrations and creates the ledger table
  `schema_migrations`) has the catalog listed in `db/testdata/upgrade/reference-catalog-pg16.txt` (it now contains the index
  `idx_llm_usage_ts`, the table `tool_rag_observations` and the four detection tables, the function and the trigger of `5003`) and the ledger versions 0001, 0002, 0003, 0004, 5001, 5002 and 5003.
- **Upgrade keeps rows.** For each shape, startup removes no row and changes no value except
  what `expected-changes.json` lists exactly (see below). The fixture must have rows in every table or
  a stated exemption. Sequences do not go backwards.
- **Convergence.** After startup, each shape has the same catalog as a fresh database.
- **Repeated startup** changes no catalog object and no row, except `agents.updated_at` of the built-in agents.
- **Atomic schema apply.** A failing last statement, and a row that violates a re-added CHECK, leave the
  catalog, the table digests and the sequence values as they were.
- **Locking.** Four concurrent `Open` calls give the result of one; `Open` waits while a
  transaction holds the advisory lock; the key is `7337741001`.
- **Archives.** A format-3 task archive built on an `r0509` database restores after the upgrade (the restore
  path fills the new NOT NULL column `findings.ticket_id` with `''`); a
  column guard fails when an archived column is dropped, renamed, retyped, or made NOT NULL without a
  restore default.
- **Startup writers outside `schema.sql`** (`server/upgrade_seed_test.go`): the seeders that run
  at server start, run twice on an upgraded database.
- **Schema-change gate** (`TestUpgradeSchemaChangeGate`, no database needed): `db/schema.sql`,
  the reference catalog and the list of embedded migrations are pinned by hash. `TestMigrationPins` pins every
  migration file (name, sha256, downgrade-safe flag, and for upstream files the git blob id).
- **Runner** (`TestMigration*`, `TestLedger*`, `TestLoadMigrations*`, on temporary databases; the database tests of the tool RAG
  table, `TestToolRag*`, are in the gate's pattern too): the refusal order and
  each refusal, the override, the baseline adoption and its rollback on failure, lock timeout, deadlock retry,
  concurrent starts, the load-time lint, the transaction marker, and error and log text free of row content. Also in
  `db/` but outside the gate's name pattern: `TestEnsureWrappersRunEmbeddedMigrations` (the `EnsureLLM*Table` wrappers
  produce the shape of a full `Open`) and `TestBaselineSetIsFrozen`.
- **Rollback** (`TestUpgradeRollbackCleanupDropsABaselineLedger`, `TestUpgradeRollbackCleanupRefusesAnyOtherLedger`,
  `TestUpgradeRollbackToTheReleaseWithoutTheLedgerAndForward`): the guarded cleanup SQL, and the way back to a
  database without the ledger and forward again (the first and the third start from a database this release
  started and run the drop of `5002`, the `0004` recipe and the cleanup in that order, because each later recipe
  correctly refuses a ledger that still holds the earlier migration; the second one starts from the release before
  `0004`).
- **Migration `0004`** (`db/upgrade_migration0004_test.go`, `db/upgrade_rollback0004_test.go`): the file is
  byte-identical to upstream and not in the baseline set; from `s2a` it is applied after the fork migration `5001`
  (the order rule accepts it, as it works inside each range) and logs `[migrate] applied 0004_llm_usage_ts_index.sql in
  <ms>ms`; a binary without `0004` refuses the database unless `ARTEX_SCHEMA_ALLOW_NEWER=0004` (one warning per start,
  ledger row and index kept); a simulated 0.5.13m start works on a database that has it; the guarded `0004` recipe
  drops the index and the row, refuses six other ledgers (no `0004`, `5002` recorded, a later fork migration, no `0003`, no `5001`, empty) and
  a `0004` row under another name, and a second run raises and changes nothing.
- **Test safety.** A guard (`db/dbtest/guard.go`) runs before every create, load and drop. Fixture rows
  carry the marker `CANARY-D2-ROW`; tests check that neither it nor the server password reaches any output.

### What it does not cover

- Only linux/amd64 and PostgreSQL 16 were run. Other platforms and PostgreSQL versions are untested.
- Releases older than 0.5.9m are not recorded shapes. `legacy` approximates them and is reverse-engineered
  from the upgrade branches of `schema.sql`.
- The archive test uses the current snapshot code on old table shapes, not an old binary.
- The startup-writer test uses the current seeders on a state rewound to 0.5.10m, not an old binary.
- The catalog listing leaves out owners, grants, comments, views, user types, tablespaces, row-level security,
  rewrite rules, extended statistics, event triggers, storage parameters and sequence persistence
  (the full list is the comment above `catalogQueries` in `db/dbtest/catalog.go`).
- Atomicity covers the schema DDL only. `seedBuiltins` runs outside that transaction, and PostgreSQL does
  not roll sequences back.
- **The time of the index build was measured on one database only.** On a restored copy of a real database
  with 73 104 rows in `llm_usage` the build took 35 ms (2026-11-20; log line
  `[migrate] applied 0004_llm_usage_ts_index.sql in 35ms`). No test builds `idx_llm_usage_ts` on a large table; the
  lock behaviour above is PostgreSQL's, documented, not measured here, and the path with a failed concurrent
  pre-build (an INVALID index) was not exercised.
- **No drift report.** The runner detects a database it does not understand by its ledger (an unknown, changed,
  out-of-order, empty or foreign ledger). It does **not** detect an object that kept its name but has another
  definition (`IF NOT EXISTS` checks names only), a hand-made object or a missing trigger. A drift report against the
  reference catalog was deferred to the backlog (ADR 0004). Only the recorded-shape suite and the dry run on a copy
  show such differences.
- **Upstream `0005` is not ported.** The first non-baseline migration, `0004` (the index `idx_llm_usage_ts`), is in this
  release, and so is the first fork migration after the baseline, `5002` (the table `tool_rag_observations`). The
  `EnsureLLM*Table` wrappers re-run the baseline files only, so they do not create that index; only a full `Open` does.
- **The load-time lint is textual, not a SQL parser.** It does not catch transaction control inside a procedure that is
  called (`CALL p()` where `p` commits; PostgreSQL itself refuses that inside a transaction block), a statement
  built with `EXECUTE`, a file written for `standard_conforming_strings = off`, or `psql` meta-commands. The
  runtime marker (see "Changing the schema") is the second line and detects a file that ended the transaction after it
  ran; the file's effects up to that point then stay committed.
- Local gate evidence is on linux/amd64 with PostgreSQL 16; the last gate run (detection storage, pull request 1a, with
  migrations `0004`, `5002` and `5003`) printed `upgrade-gate: tests passed=166 skipped=0 failed=0 (minimum passed: 166)`
  and `upgrade-gate: OK`, and `go test -p 1 ./db` was green (raw output in the pull request). In the container runs the migration tag check was `NOT RUN` (no `.git`) unless
  `UPGRADE_GATE_REQUIRE_GIT=1` and a history were present; it was run separately on the host. The recorded shapes are
  `r0509`, `r0512`, `r0513`, `s2a`, `s3a` and the synthetic `legacy`.
- The dry run on a restored copy of a real database (below) was run once for stage 1, on 2026-11-19, on a copy of one
  database that predates 0.5.12m (51 tables). Startup created the six missing tables, changed no row count in any
  existing table, left no catalog difference to the reference, and a second startup changed nothing. It compares
  row counts and the catalog, not row values, and one database is not every database. The run for stage 2 (the
  ledger and a rollback rehearsal) is described in the dry-run section.
- The rollback test simulates the published 0.5.13m binary (the 0.5.13m schema plus the current seeding); the
  rehearsal with the real binary is part of the dry run below.
- The first hosted CI run on this change is still to come. The git-history comparison and the migration tag check need
  a `.git` directory and a full-depth checkout with tags.

## Running it

The tests read the database **only** from `ARTEX_PG_DSN`; the config file is never used by a test binary.

```bash
ARTEX_PG_DSN='postgres://USER:PASS@HOST:5432/DB?sslmode=disable' scripts/upgrade-gate.sh
```

- The DSN is a `postgres://` URL naming a base database `DB` made of `[a-z0-9_]` that does not contain `_upg_`.
  Use a throw-away PostgreSQL 16 server (for example the `postgres:16-alpine` image, as in
  `.github/workflows/ci.yml`), never the database of a real installation.
- The role needs `CREATEDB` and `CREATEROLE`: the tests create and drop temporary databases and a canary login role.
- Each package adds its suffix to `DB` (`_db`, `_dbtest`, `_server`). Temporary databases are named
  `<DB>_<package>_upg_<case>` and canary roles `<DB>_<package>_upgrole_<8 hex>`; the tests touch no other name.
- **One run per base database at a time.** The temporary names are stable and a test drops a database of its
  name before it creates it, so two runs on one server and one `DB` destroy each other's databases. Give a
  second run its own `DB`.
- With `ARTEX_PG_DSN` unset the existing database tests skip and the upgrade tests **fail**; nothing falls back
  to the config file.
- `scripts/upgrade-gate.sh` runs the upgrade tests and the migration runner tests (`TestUpgrade*`, `TestMigration*`,
  `TestLedger*`, `TestLoadMigrations*`, and `TestToolRag*`) with `go test -json`, and fails unless `go test` exits 0, at
  least `MIN_UPGRADE_TESTS` top-level tests passed and **none** skipped (a skipped test reads as passed
  in plain `go test`). It then runs `TestGitHistoryFixtures` and the migration tag check: every file of
  `db/migrations/` that a fork release tag (`v*m`) contains must exist byte-identical at `HEAD` (upstream's own
  tags, such as `v0.7.1`, are not fork releases and are not compared; the upstream files are checked against the pinned
  commit instead), and the upstream files
  (numbered below 5000) must equal the pinned upstream commit `278de8b2e09a3702f77bbbd065ef35e4b7fdb1d0` when
  that object is in the repository (it is never fetched). Without a `.git` directory these comparisons are
  reported `NOT RUN`; `UPGRADE_GATE_REQUIRE_GIT=1` turns that into a failure (hosted CI sets it). Raise
  `MIN_UPGRADE_TESTS` with the tests, never lower it to make the gate pass. `scripts/upgrade-gate.sh
  --migration-tags [REPO_DIR]` runs only the tag check, with no database; `TestUpgradeGateMigrationTagCheck`
  tries it on synthetic repositories.
- CI runs the gate as the step "Schema upgrade test gate" after `go test -p 1 ./...`.

The gate currently expects **166** passing top-level tests and zero skips (150 before migration `5003`; 110 of them in
`./db`, 51 in `./db/dbtest`, 1 in `./agent`, 4 in `./server`). It consists of 100 upgrade tests (`TestUpgrade*`,
`TestConfigFileDSNIsNotUsed*`), the 53 migration runner tests of `./db` (`TestMigration*`, `TestLedger*`,
`TestLoadMigrations*`; 14 of them are the tests of `5003`, `TestMigrationDetection*`, and 2 check that the drop recipes
of `5002` and `5003` refuse a ledger row recorded under another name) and the 13 database tests of the tool RAG table
and its report (`TestToolRag*`: 5 of the table, 8 of the report). The breakdown is the comment above `MIN_UPGRADE_TESTS` in `scripts/upgrade-gate.sh`.

Whole suite: `go test -p 1 ./...` with the same variable. Four `db` tests
(`TestCompanyScopeAttribution`, `TestPoolProfilesOrder`, `TestProfileRetryRoundTrip`,
`TestProfileRetryClampedOnSave`) fail on a second run against the same database. That is older than this change; use a
fresh database for each full run.

## Changing the schema

`db/schema.sql` is **frozen** at the bytes of release 0.5.13m (sha256 `951f3d0c...f963a`). Every later schema change is
a numbered migration in `db/migrations/`, recorded in the ledger table `schema_migrations` with its sha256 (see
`db/migrate.go` for the runner and its rules). A change to `db/schema.sql`, a migration or the reference catalog
fails `TestUpgradeSchemaChangeGate` or the migration pin tests until this procedure is done (it is the failure
message of the gate test):

1. Add `db/migrations/5NNN_<slug>.sql` with the next free number **on `main`** (never reserve numbers on a branch;
   a collision is resolved by renumbering the unmerged file). Upstream files keep their bytes in `0001`-`4999`; fork
   files use `5000`-`9999`. An **upstream file** is a port, not a new file: it keeps upstream's number and **bytes**
   (copy it, check the sha256, git blob id, size and that it has no CR; never add a header), so it carries no
   `downgrade-safe` line and the flag lives only in its pin (step 2). Choose `yes` only when an older binary can run on
   a database that has it, since only the runner's refusal, not a schema incompatibility, stops that binary (`0004`:
   `yes`; the override or the rollback recipe lifts the refusal). A file that sorts before a fork file shifts the
   positional indices that `TestMigrationPinsDetectChanges` uses. First line of a fork file: `-- downgrade-safe: yes|no: <reason>`. Idempotent where
   natural (only the baseline set must be). A migration that is on `main` is never edited: a new one corrects it. A
   migration must not change an object that `schema.sql` re-creates on every start (the CHECK pairs, the triggers,
   the four functions, the data statements) unless step 3 is done in the same commit. The loader checks every file
   when the program starts (`loadMigrations`) and rejects:
   - `CONCURRENTLY` and `VACUUM` anywhere outside comments (also inside a string or a `DO` block; a `VACUUM` in a `--`
     comment inside a dollar-quoted body is reported too). They cannot run in the migration transaction.
   - A transaction-control statement at statement level: `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`, `ABORT`,
     `BEGIN`, `END`, `START TRANSACTION`, `PREPARE TRANSACTION`. The check looks at the first word or two of each
     statement, split at `;`, outside comments, string literals, quoted identifiers and dollar-quoted bodies. A
     PL/pgSQL `BEGIN ... END` inside a `DO` block or a function body is fine, and so is the `BEGIN ATOMIC ... END` body of
     an SQL-standard function. The error reads `migration file <name>: COMMIT is not allowed (a migration runs inside
     the runner's transaction and must not control the transaction)` and stops the start before the database is touched.
   - Gaps of the check: transaction control inside a called procedure, a statement built by `EXECUTE`, a file that needs
     `standard_conforming_strings = off`, `psql` meta-commands, and a transaction statement that does not start a
     statement (for example after a label).
   - Second line, at run time: the runner sets `SET LOCAL artex.migration_tx = 'on'` before each file and checks it after.
     A file that ended the transaction anyway fails with "the file ended the migration transaction ... the ledger row
     was not written" and no ledger row, but what the file did before its `COMMIT` stays committed. A migration must not
     define a setting named `artex.migration_tx`.
2. Add the file to `migrationPins` (name, sha256, downgrade-safe flag) in `db/migrate_pins_test.go` and to
   `current.migrations` in `manifest.json`. Upstream files (`0001`-`4999`) also get their blob id.
3. Only for an object that `schema.sql` re-creates on every start: edit that statement in `schema.sql` in the **same
   commit** as the migration that changes it (the only allowed edit of `schema.sql`), update the `schema.sql` sha256
   (`db/schema_gate_test.go` and `manifest.json` `current`) and change `TestUpgradeFrozenSchemaIsTheNewestRecordedShape`,
   which holds the equality of `schema.sql` with the `r0513` fixture while the schema is frozen.
4. Record the previous release as a shape if its state is not recorded yet:
   `git show <commit>:db/schema.sql > db/testdata/upgrade/schema-<sha12>.sql` and, for a release that ran the runner,
   its applied migrations. A shape of a release without the runner also carries the historical Go DDL fixture
   (`goddl_*` in its `manifest.json` entry, never regenerated: the Go DDL constants and their pin are gone, the
   same DDL is now in `db/migrations/`). Add the shape to `recordedShapes` in
   `db/upgrade_fixture_test.go` and to `manifest.json`. Never edit a fixture. Skip this step when that release is
   already a recorded shape. For a release that ran the runner, the manifest entry has a `migrations` list (the ledger it
   left; `buildShape` loads the schema, the baseline files, the ledger table and its rows, then the data fixture), and
   the release needs a `flags-<tag>.txt` (the `const flag` keys at that tag; the tests read it). Then adapt the tests
   that assumed the previous newest shape or a database without a ledger:
   `TestUpgradeFrozenSchemaIsTheNewestRecordedShape`, `TestUpgradeLedgerAdoptsEveryShape` and the skip list of
   `TestUpgradeLegacyBranchesWereEntered`. A shape with a ledger has no `schema_migrations` exemption.
5. Extend the data fixtures and `expected-changes.json` for each shape, the added `schema_migrations` rows included (a
   migration that writes a ledger row adds one `added` entry per shape that did not have it; the cause is
   `db/migrate.go:681; db/migrate.go:715-733`, the ledger insert and `applyPending`).
   Run `go test ./db -run '^TestUpgradeRowsPreserved'`: it lists every difference that has no entry. A new column
   with a constant default needs one `value` entry (`"column_added": true`) per row of that table in the fixture of
   each older shape; a data fixture needs a change only when a table has no rows yet.
6. Regenerate the reference catalog in a PostgreSQL 16 container:
   `ARTEX_UPGRADE_REGENERATE=1 go test ./db -run TestRegenerateUpgradeReference`
   (with `ARTEX_PG_DSN` set as above; the test logs the new hash). The file is written into the working
   tree the test runs in: from a container, copy it back out (the container does not do it; encoding the file with
   `base64` and writing it in the work tree worked). For `0004` the diff was one line, `index idx_llm_usage_ts`. Review it as a diff: it is the new definition of "a
   correct database". Update the reference sha256 in `db/schema_gate_test.go` and the `current` entry of
   `manifest.json`. The same file is embedded in the server binary (`db/drift.go`) and is what the startup drift report
   compares with, so this step is also what keeps the report quiet: a migration PR that skips it makes every start of
   the new binary log `drift: missing ...` or `drift: changed ...` lines for its own objects. The gate's reference-hash
   check already fails until it is done, and `TestDriftReportIsNoneOnFreshAndOnEveryRecordedShape` (run by `go test ./db`,
   not by `scripts/upgrade-gate.sh`) fails when the reference and the migrations disagree.
7. Do what the schema change needs beyond the matrix, none of which the gate failure names:
   - A new NOT NULL column of a table in a task archive needs an entry in `archiveRestoreDefaults`
     (`db/upgrade_archive_test.go`) naming the normaliser of the restore path that fills it (`TestUpgradeArchiveColumnsSurviveUpgrade`
     fails otherwise), and the digest difference "column ... added" is listed in `archiveKnownUpgradeDiffs`.
   - A test that opens a database of its own must take it from `dbtest.TempDatabase` (name
     `<DB>_upg_<case>`), so that the guard covers it and the leftover check finds it.
   - Re-check the `file:line` causes in `expected-changes.json` that point into `db/schema.sql` or `db/migrate.go`
     below an edited line (the `schema_migrations` entries cite `db/migrate.go:681; db/migrate.go:690-701`, the ledger
     insert and `adoptBaseline`).
   - Tests that hard-code the ledger content break when a second ledger-writing migration exists: the helpers
     `requireBaselineLedger` (baseline only), `requireLedgerOf` and `requireEmbeddedLedger` (the embedded set), the log
     line `up to date (upstream=<v>, fork=<v>)`, tests that insert a version by hand, the synthetic migration of
     `TestMigrationOrderPerRange`, the rollback tests (they start from the previous release) and the comparison of the
     `EnsureLLM*Table` wrappers with a full `Open` (it excludes the index of `0004`).
   - Raise `MIN_UPGRADE_TESTS` in `scripts/upgrade-gate.sh` when tests were added (and the counts in its comments), and
     update the counts and shape descriptions in this file and in the CHANGELOG entry.
8. The CHANGELOG lists the migration with its downgrade-safe line.

Then run the gate.

**What the first fork migration after the baseline (`5002`) showed that the steps above do not say:**

- A table that task archiving must clear goes into the delete list in `db/task_archives_restore.go` (the one that holds
  `skill_usage` and `tool_usage`) when its rows hang on a task, because archiving keeps the `tasks` row and so a
  foreign-key cascade does not fire. Add a test that archives and restores.
- A new table raises the table count of the reference (`expectedTables` in `db/schema_fresh_test.go`: 58 to 59), and
  each recorded shape needs an exemption for a table that does not exist before startup.
- Ship a guarded drop recipe with the migration (`db/testdata/upgrade/rollback-drop-5002.sql`), test it, run it before
  the recipe for `0004` and the ledger cleanup, and list it in `.github/CODEOWNERS` next to the cleanup SQL.
- Tests that assumed a ledger of only the baseline rows must use the embedded set (`requireEmbeddedLedger`); the
  ledger cleanup refuses once a later migration is applied, so rollback tests run the drop first.
- Synthetic migrations in tests must stay clear of real fork numbers (they were renamed `5902` and `5903` because the
  real `5002` collided).
- The tests that a new migration adds are only counted by the gate when their names match its pattern (the `db`
  tests of `5002` are `TestToolRag*`, which the pattern lists); raise `MIN_UPGRADE_TESTS` to the new count.

**What the next fork migration (`5003`, four tables, one function, one trigger) added to those steps:**

- Record the release before it as a new shape (`s3a`, release 0.5.17m: fixture, manifest entry with its `migrations`
  list, `flags-v0.5.17m.txt`, a case in the matrix with exemptions for the four tables that do not exist before
  startup) and add the new ledger row as an `added` entry for every shape that lacks it (`5003` in all of them; `5002`
  is not added to `s3a`, which has it).
- Four tables raise `expectedTables` from 59 to 63 and the reference catalog; the function and the trigger are catalog
  objects too (`reference-catalog-pg16.txt`).
- The drop recipe has **two** guards: the newest fork version, and the row of the migration under its shipped name
  (`5002` got the second guard in the same pull request). The drops of `5002` and `5003`, the `0004` recipe and the
  cleanup run in that order, and each later recipe refuses while an earlier migration is recorded. Tests that assumed
  that `5002` is the newest migration (rollback tests) run the drop of `5003` first.
- The new recipe goes into `.github/CODEOWNERS` next to its siblings.
- A migration whose rows hang on `findings` needs no entry in the archive delete list, but archiving must not lose
  them silently: see "Migration 5003", "Archives". A test helper that builds an old archive fixture must create the
  tables the purge now reads (`finding_detections`).
- Test databases: the cleanup of a temporary database that a role owns waits for a server-user session to end before
  the drop (`db/dbtest/server.go`).
- Raise `MIN_UPGRADE_TESTS` (now 168) and the counts in its comment.

**What migration `5004` (Signal sidecar tables, one view, four functions) added to those steps:**

- **A new function is executable by `PUBLIC` the moment it is created.** PostgreSQL grants `EXECUTE` to `PUBLIC` by
  default, and the database role of the Signal sidecar must be able to run exactly three functions and nothing else.
  A migration that creates a function therefore ends the same statement list with
  `REVOKE ALL ON FUNCTION <name>(<types>) FROM PUBLIC` and grants only to the roles that need it, or it names the
  function on purpose in the pinned list of `PUBLIC`-executable functions of `db/signal_privilege_test.go` and in
  `signalRoleFunctions` (`db/signal_role.go`). The catalog-enumerating test
  `TestSignalRoleCatalogPublicExecutableFunctionsArePinned` fails for any other new function.
- The reference catalog now lists views (definition and columns) and allows exactly one, `signal_sidecar_config_v`
  (`db/schema_fresh_test.go`); a second view fails `TestUpgradeFreshDatabaseMatchesReference`. Two tables raise
  `expectedTables` from 63 to 65, and each of those two tables has one row after the migration (an `added` entry with
  a count in `expected-changes.json` per shape).
- A regular expression inside PostgreSQL repeats at most 255 times: a longer bound goes into a `char_length` check.
- The drop recipe is `db/testdata/upgrade/rollback-drop-5004.sql`. It acts only when `5004` is the newest fork
  migration, reads `signal_sidecar_config.public_temp_revoked` first, drops the sidecar role (only a role that carries
  the ownership comment), the view, the four functions and the two tables, grants `TEMPORARY` on the database to
  `PUBLIC` again only when that flag is true, and deletes the ledger row last. It runs before the recipe of `5003`.

Rollback of the first release with the ledger needs no step (see "Rollback" above). The `0004` recipe is
`db/testdata/upgrade/rollback-0004-index.sql`, run by `TestUpgradeRollback0004RecipeDropsTheIndexAndTheLedgerRow` and
`TestUpgradeRollback0004RecipeRefusesAnyOtherLedger`; the drop of `5002` runs before it (`TestMigrationToolRagDropRecipeIsGuardedAndReversible`); the drop of `5003` runs before that
(`db/detection_migration_test.go`, `db/upgrade_rollback_test.go`). The cleanup SQL is
`db/testdata/upgrade/rollback-cleanup-ledger.sql`, run by `TestUpgradeRollbackCleanupDropsABaselineLedger` and
`TestUpgradeRollbackCleanupRefusesAnyOtherLedger`, and rehearsed end to end by
`TestUpgradeRollbackToTheReleaseWithoutTheLedgerAndForward`.

The suite has been exercised by two real schema changes: `findings.ticket_id` (merged from `main` before 0.5.13m: no new
fixture, one regenerated reference line, three pinned hashes, six expected-changes entries, one archive restore default,
and moving the one test that opened its own database onto `dbtest.TempDatabase`) and the adoption of the migration
ledger itself (a new shape `r0513`, the table `schema_migrations` in the reference, four `added` entries per shape, 58
tables in the reference), and by the first real migration, `0004`: an upstream file (a shape `s2a` with a ledger, one
reference line, one more `added` entry per shape, seven more gate tests).

**Integrity controls for migration files.** A released file is checked by: the pins test (`TestMigrationPins`, no
database); `.gitattributes` (`db/migrations/*.sql -text`: no line-ending conversion, because the checksum is over
bytes); the gate's tag check (a file that a fork release tag `v*m` holds must be unchanged, undeleted and unrenamed at `HEAD`, and the
upstream files must equal the pinned upstream commit); and `.github/CODEOWNERS`, which names the owner for
`db/migrations/`, `db/migrate.go`, `db/db.go`, `db/schema.sql`, `db/migrate_pins_test.go`, `scripts/upgrade-gate.sh`,
`.github/workflows/`, `.gitattributes`, `.github/CODEOWNERS`, `db/upgrade_gatescript_test.go` and the rollback
recipes (`rollback-cleanup-ledger.sql`, `rollback-0004-index.sql`, `rollback-drop-5002.sql`, `rollback-drop-5003.sql`). One
pull request could still change a file, its pin and the gate together. **What the repository cannot enforce is the
owner's own setting:** required review by code owners on `main`, and protection of `v*` tags (a deleted or moved tag
weakens the tag check). Neither was verified from the repository.

## The expected-changes file

`db/testdata/upgrade/expected-changes.json` lists, per shape, **every** difference startup may make to the rows of an
existing database. The file is read strictly (unknown fields fail). There are no whole-table and no whole-column
entries.

| Kind | Fields | Meaning |
|---|---|---|
| `value` | `table`, `pk`, `column`, `before`, `after` | one column of one row changes. `before`/`after` are the text form of the value; JSON `null` is SQL NULL |
| `deleted` | `table`, `pk` | the row is removed |
| `added` | `table` and `pk` (one named row), or `table` and `count` (a number of rows that no `pk` entry names) | rows are added |

Every entry has:

- `cause`: `file:line` references (several separated by `; `).
- `class`: `intended`, `accepted` or `defect`.
- `note`: required for `accepted`: the decision and who took it.

Rows added to a table that does not exist before startup (the rows of `schema_migrations`) are `added` entries
with a `pk` each (`{"version": "1"}`, `{"version": "2"}`, `{"version": "3"}`, `{"version": "5001"}`), one more for
`{"version": "4"}` in every shape except `s2a` (which already holds the four baseline rows and gets only `4`), and one
more, `{"version": "5002"}`, in every shape except `s3a` (which has it); `{"version": "5003"}` is added in every shape.

Special forms: `"after": "@startup"` stands for a `timestamptz` not earlier than the start of startup (the `set_updated_at`
trigger); `"column_added": true` on a `value` entry means the column does not exist before startup, so there is no
`before`.

A **`defect` entry fails the gate** ("awaiting decision") until the owner decides: fix the code, accept the
difference (change the class to `accepted` and record the decision in `note`), or re-plan. The implementer never
picks `intended` or `accepted` alone. An unexpected difference is reported as a candidate defect, not added to the file.

## Accepted behaviours

Decided by the owner on 2026-11-19 and recorded as `accepted` entries.

1. **Startup restores the code's name and description of a built-in agent.** The product does not let a built-in agent be
   renamed (`db/config.go:610` updates custom agents only), so only an out-of-band SQL edit is reverted
   (`db/db.go:258`).
2. **Startup re-creates a missing `task_asset_links` row** when `assets.task_ids` lists a live task
   (`db/schema.sql:712-717`). It only inserts (source `legacy`) and never deletes; `task_ids` is the source of truth.
3. **Restoring a task archive sets `tasks.updated_at` and `explorations.updated_at` to the restore time.** The
   `set_updated_at` triggers override the archived value. All other archived columns round-trip.

Other facts that the runs established and that an operator may notice:

- Every start advances some sequences (`agents_id_seq`, `agent_prompt_vars_id_seq`, `mcp_servers_id_seq`) and rewrites
  `agents.updated_at` of the six built-in agents. Nothing else changes on a repeated start.
- Startup writes 25 one-time settings keys: the 19 `const flag` keys listed in `flags-v0.5.*.txt`, and six more listed
  in `flags-README.txt`.
- Session-level and transaction-level advisory locks share the key `7337741001`: `Open` waits while an archive
  transaction holds it.

## Dry run on a restored copy of a real database

`TestDryRunRestoredCopy` runs startup twice on a copy of a real database and prints a report with row counts per
table before and after, the state of the migration ledger before and after (versions only, never a name or a checksum)
and the catalog differences against the reference **by object name**. It prints no row value. On a copy of a database
that has no ledger the report contains these lines (taken from a run on a synthetic copy):

```
table schema_migrations: absent -> 4 rows
catalog: no difference to the reference
ledger schema_migrations: absent -> present, versions 0001 0002 0003 0004 5001
```

and on the second start `ledger schema_migrations: present, versions 0001 0002 0003 0004 5001 -> present, versions 0001 0002 0003 0004 5001`.
The test fails unless the ledger holds exactly the versions this release ships after the first start of a database
without a ledger (the baseline, adopted, plus every later migration, applied), holds at least the baseline
otherwise, and is unchanged by the second start.
It is not part of the gate: it needs its own server and does nothing unless `ARTEX_UPGRADECHECK_DSN` is set. It
fails if startup removes rows from a table or if the second start changes a row count. One removal is expected and
reported as such: the obsolete prompt variables (`EngagementTitle`, `CoverageGaps`, `Now`) that every start deletes
from `agent_prompt_vars`; exactly the rows present before startup may disappear.

The check refuses to run unless the server holds only `template0`, `template1`, `postgres` and databases named
`*_upgradecheck`, so it cannot be pointed at a shared server.

1. Take the dump. The dump holds `auth.password_hash`: `scripts/backup.sh` writes it with mode 0600 in a 0700
   directory whatever the caller's umask; a dump taken another way needs `umask 077` first, or `chmod 600`.
2. Start a dedicated container with its **own volume and port** (the names below are examples; use `podman` the same
   way if you prefer). Use the role name of the source database as `POSTGRES_USER`, so that ownership statements
   in the dump find their role:
   ```bash
   docker run -d --name artex-upgradecheck -e POSTGRES_USER=artex -e POSTGRES_PASSWORD='CHOOSE-A-PASSWORD' \
     -p 127.0.0.1:55432:5432 -v artex-upgradecheck-pg:/var/lib/postgresql/data postgres:16-alpine
   ```
3. Create the target database, drop the one the image made, and check the inventory. A stock postgres image also
   creates a database named after the user (`artex` here), and it must be dropped:
   ```bash
   docker exec artex-upgradecheck psql -U artex -d postgres -c 'CREATE DATABASE restored_upgradecheck'
   docker exec artex-upgradecheck psql -U artex -d postgres -c 'DROP DATABASE artex'
   docker exec artex-upgradecheck psql -U artex -d postgres -Atc 'SELECT datname FROM pg_database ORDER BY 1'
   ```
   The last command must list only `postgres`, `restored_upgradecheck`, `template0`, `template1`.
4. Restore the dump into it:
   ```bash
   gunzip -c backups/artex-db-<timestamp>.sql.gz | docker exec -i artex-upgradecheck \
     psql -U artex -d restored_upgradecheck -v ON_ERROR_STOP=1
   ```
5. Run the check from a checkout of the commit under test (Go installed; from a container instead, put it on the
   same Docker network and use the container name and port 5432 in the address):
   ```bash
   ARTEX_UPGRADECHECK_DSN='postgres://artex:CHOOSE-A-PASSWORD@127.0.0.1:55432/restored_upgradecheck?sslmode=disable' \
     go test ./db -run TestDryRunRestoredCopy -v -count=1
   ```
6. Read the report. Then **remove the container and the volume**, and the dump copy, because the dump holds the
   password hash:
   ```bash
   docker rm -f artex-upgradecheck && docker volume rm artex-upgradecheck-pg
   ```

### Rollback rehearsal

The dry run for stage 2 also rehearses the way back with the **published 0.5.13m binary** on the same copy (the test
`TestUpgradeRollbackToTheReleaseWithoutTheLedgerAndForward` only simulates that binary). Steps:

1. Run the dry run (above). The copy now holds the ledger.
2. Start the published 0.5.13m binary against the copy: the release archive, checked against its `SHA256SUMS`, in a
   container on an internal network where only the database container is reachable, with its own data directory.
   Stop it as soon as it logs that it is listening: its start-up writes to the database and it would resume tasks.
3. Run the dry run again. The log must show `[migrate] up to date` and the report no change.
4. Remove the containers, the volume, the network and the dump copy.

Result (2026-11-19, one database older than 0.5.12m, 51 tables, restored into a dedicated local container):

| Step | Ledger | Change in the database |
|---|---|---|
| after the restore | absent | |
| 1. dry run with this release | `0001 0002 0003 5001` | seven tables added: six missing tables with no rows, and `schema_migrations` with four rows; no row count changed in any existing table; catalog equal to the reference; adoption took about 0.1 s |
| 2. published 0.5.13m binary | unchanged | it started, loaded its tasks and listened; its own start-up added 3 rows to `server_logs`, 1 to `settings` and 4 to `tools` |
| 3. dry run with this release again | unchanged | `[migrate] up to date`; no row count changed |

So going back to 0.5.13m needs no step, and coming forward again is clean. Limits: row counts and the catalog were
compared, not row values; one database; the old binary ran for a few seconds only. The cleanup SQL was not part of
this rehearsal; it is covered by tests on recorded shapes.

## What is still missing

- **A drift report that refuses to start** on a difference. The startup report (see "Schema drift report") only
  logs; whether it should ever stop a start is not decided, and it has not run in the field yet.
- **Upstream `0005`** is not ported; it is planned for when the fork next ports an upstream migration numbered above it or
  the traffic-rewrite feature, whichever comes first.
- Platforms other than linux/amd64 and PostgreSQL versions other than 16, and Windows checkouts (a CRLF conversion
  would change a checksum; `.gitattributes` forbids it).

Design: [adr/0004-versioned-migrations-stage-2.md](adr/0004-versioned-migrations-stage-2.md).
