#!/usr/bin/env bash
# Release gate of v0.9.0m (#559 Gate 4): upgrade from the real release v0.8.9m with synthetic history, the documented
# rollback, the re-upgrade, and restart idempotency, against a throwaway PostgreSQL 16 container.
#
# scripts/upgrade-gate.sh runs the upgrade tests of this tree; their "v0.8.9m database" is this tree's migrations up to
# 5023 written by this tree's writers. This script instead builds the start of the release tag itself (its schema.sql,
# migration runner, migrations, seeding and legacy import), from `git archive` of the tag, and runs it against the same
# database as the start of the tree under test. Both sides are scripts/upgradeprobe (build tag upgradeprobe), compiled
# once in each tree, offline (GOPROXY=off: the tag's modules must be in the module cache; nothing is downloaded).
#
# Two databases, synthetic data only (example.com, example.net, 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32):
#   A  history the v0.8.9m start fully imported. Checks, each a PASS or FAIL line:
#        A1 the tag start leaves the ledger at the tag's newest migration
#        A2 the start of the tree applies exactly the migrations newer than the tag, and changes no row of an existing
#           table and no sequence (new tables may appear)
#        A3 a second start of the tree changes nothing
#        A4 the tag start refuses the upgraded database without ARTEX_SCHEMA_ALLOW_NEWER, and the refusal writes nothing
#        A5 the tag start with ARTEX_SCHEMA_ALLOW_NEWER=<newest> starts and changes nothing (needs downgrade-safe: yes on
#           every newer migration; a "no" is a FAIL of this gate)
#        A6 the guarded rollback recipes db/testdata/upgrade/rollback-drop-NNNN.sql, newest first, succeed and give back
#           the ledger and every table of the v0.8.9m database byte for byte
#        A7 the tag start on the rolled-back database succeeds and changes nothing
#        A8 the re-upgrade gives back the state of A2, and a further start changes nothing
#   B  history with legacy schedules no start imported yet (one complete, one truncated assets.json). Checks:
#        B1 the start of the tree imports the complete one and refuses the truncated one (#386 option B), which stays
#           pending; a second start refuses it again and changes nothing
#        B2 after the rollback and a tag start, what the tag does with that pending schedule is reported (INFO line),
#           then the re-upgrade start must succeed and a further start change nothing
#   C  restore drill (#393): the v0.8.9m database (history of A and B, after a v0.8.9m start) is dumped with scripts/backup.sh, the tree under test upgrades it and
#      writes to it, then the dump is restored with the command of the README ("Backups") into a freshly created
#      database. Both commands run unchanged; a shim on PATH turns their `docker compose exec ... postgres` into a
#      `docker exec` of the throwaway container (nothing else is shimmed). Checks:
#        C1 the backup is written and is a valid gzip
#        C2 the restore reports no error, and the restored database equals the v0.8.9m database (ledger, every table,
#           every sequence)
#        C3 the tag start on the restored database succeeds and changes nothing
#        C4 the start of the tree on the restored database upgrades it again, and a further start changes nothing
#
# What every start changes (both releases, db.(*DB).seedBuiltins in db/db.go): the upsert of the built-in agents sets
# agents.updated_at (trigger) and draws values of agents_id_seq, agent_prompt_vars_id_seq and mcp_servers_id_seq even when
# no row is inserted. The digest leaves out exactly that column and those sequences (STARTUP_NOISE_* below); every other
# column of agents and every other sequence is compared.
#
# Every database comparison is two-fold: the rows (digest, below) and the catalog (pg_dump --schema-only, normalized), so a
# rollback recipe that leaves an index, constraint, function or type behind fails as well as one that loses a row. Every
# start of the tree under test, and every start of the tag on a database of its own schema, must log "[schema] drift: none".
#
# The tree under test is a commit, never the working tree: it is exported with git archive like the tag, and its
# migrations, rollback recipes and scripts/backup.sh are taken from that export. The probe source and this script are
# those of the checkout that runs the gate; their sha256 is printed, so a run on the final candidate is reproducible with
# the gate of the same commit.
#
# Usage:
#   scripts/upgrade-gate-v089m.sh
# Environment:
#   UPGRADE_GATE_TARGET       the commit to upgrade to (default HEAD)
#   UPGRADE_GATE_FROM_TAG     the release to upgrade from (default v0.8.9m)
#   UPGRADE_GATE_FROM_COMMIT  the commit that tag must name (default 5f515ca41af5c6020ef0a7cb663b8b66b3e56e95)
#   UPGRADE_GATE_PG_PORT      loopback port of the container (default 55734)
#   UPGRADE_GATE_PG_IMAGE     default postgres:16-alpine
# Needs git with the tag, docker (and gzip), go. Output: check lines and counts, hashes, versions; never row content or a password.
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/.."

FROM_TAG="${UPGRADE_GATE_FROM_TAG:-v0.8.9m}"
FROM_COMMIT="${UPGRADE_GATE_FROM_COMMIT:-5f515ca41af5c6020ef0a7cb663b8b66b3e56e95}"
PG_PORT="${UPGRADE_GATE_PG_PORT:-55734}"
PG_IMAGE="${UPGRADE_GATE_PG_IMAGE:-postgres:16-alpine}"
PG_USER=artexgate
PG_PASS="gate-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
CONTAINER="artex-upgrade-gate-v089m-$$"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/upgrade-gate-v089m.XXXXXX")"
cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fails=0
pass() { echo "upgrade-gate-v089m: PASS $*"; }
fail() { echo "upgrade-gate-v089m: FAIL $*" >&2; fails=$((fails + 1)); }
info() { echo "upgrade-gate-v089m: INFO $*"; }
die() { echo "upgrade-gate-v089m: FAIL $*" >&2; exit 1; }

# --- the release tag and the two builds ---
got="$(git rev-parse --verify -q "${FROM_TAG}^{commit}" 2>/dev/null)" || die "tag $FROM_TAG is not in this repository (fetch tags)"
[ "$got" = "$FROM_COMMIT" ] || die "tag $FROM_TAG names $got, expected $FROM_COMMIT"
TARGET="${UPGRADE_GATE_TARGET:-HEAD}"
HEAD_SHA="$(git rev-parse --verify -q "${TARGET}^{commit}")" || die "target $TARGET is not a commit"
gate_sum="$(cat "$SELF" scripts/upgradeprobe/main.go | sha256sum | cut -c1-16)"
gate_commit="$(git rev-parse HEAD)"
gate_state="committed"; git diff --quiet HEAD -- "$SELF" scripts/upgradeprobe/main.go 2>/dev/null && git ls-files --error-unmatch "$SELF" scripts/upgradeprobe/main.go >/dev/null 2>&1 || gate_state="NOT COMMITTED"
info "target $HEAD_SHA (from $FROM_TAG $FROM_COMMIT)"
info "gate: script+probe sha256 $gate_sum, checkout ${gate_commit:0:12} ($gate_state)"

mkdir -p "$WORK/tag" "$WORK/head" "$WORK/bin"
export GOPROXY=off GOFLAGS=-mod=readonly
for side in tag head; do
  commit="$FROM_COMMIT"; [ "$side" = head ] && commit="$HEAD_SHA"
  git archive "$commit" | tar -x -C "$WORK/$side"
  mkdir -p "$WORK/$side/scripts/upgradeprobe"
  cp scripts/upgradeprobe/main.go "$WORK/$side/scripts/upgradeprobe/main.go"
  (cd "$WORK/$side" && go build -tags upgradeprobe -o "$WORK/bin/$side" ./scripts/upgradeprobe) || die "build of the probe in ${commit:0:12} (offline: are its modules in the module cache?)"
done

# The tag's newest migration, and the migrations of HEAD newer than it (each needs a rollback recipe).
tag_last="$(git ls-tree --name-only "$FROM_COMMIT" db/migrations/ | sed -n 's#^db/migrations/\([0-9]\{4\}\)_.*\.sql$#\1#p' | sort -n | tail -1)"
[ -n "$tag_last" ] || die "no migration in $FROM_TAG"
mapfile -t newer < <(ls "$WORK/head/db/migrations" | sed -n 's#^\([0-9]\{4\}\)_.*\.sql$#\1#p' | sort -n | awk -v t="$tag_last" '$1+0 > t+0')
head_last="${newer[-1]:-$tag_last}"
info "tag newest migration $tag_last; newer at the target: ${newer[*]:-none}"
for v in "${newer[@]}"; do
  f=$(ls "$WORK"/head/db/migrations/${v}_*.sql)
  [ -f "$WORK/head/db/testdata/upgrade/rollback-drop-$v.sql" ] || fail "migration $v has no rollback recipe db/testdata/upgrade/rollback-drop-$v.sql"
  head -1 "$f" | grep -q '^-- downgrade-safe: yes' || fail "migration $v is not downgrade-safe: yes (A5 and the rollback without the dump do not apply)"
done

# --- the database ---
docker run -d --rm --name "$CONTAINER" -e POSTGRES_USER="$PG_USER" -e POSTGRES_PASSWORD="$PG_PASS" -e POSTGRES_DB=postgres \
  -p "127.0.0.1:$PG_PORT:5432" "$PG_IMAGE" >/dev/null || die "cannot start $PG_IMAGE on 127.0.0.1:$PG_PORT"
for _ in $(seq 1 60); do
  # the entrypoint restarts the server once after init; wait for the TCP listener of the final one
  docker exec "$CONTAINER" pg_isready -h 127.0.0.1 -U "$PG_USER" >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$CONTAINER" pg_isready -h 127.0.0.1 -U "$PG_USER" >/dev/null 2>&1 || die "PostgreSQL did not become ready"
sleep 2
dsn() { echo "postgres://$PG_USER:$PG_PASS@127.0.0.1:$PG_PORT/$1?sslmode=disable"; }
psqlc() { local db="$1"; shift; docker exec -i "$CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -At -U "$PG_USER" -d "$db" "$@"; }

# run SIDE CMD DB [ENV...]: the probe of SIDE (tag|head); output to $WORK/log.<n>, status returned.
n=0
run() {
  local side="$1" cmd="$2" db="$3"; shift 3
  n=$((n + 1))
  local st=0
  env "$@" "$WORK/bin/$side" "$cmd" "$(dsn "$db")" >"$WORK/log.$n" 2>&1 || st=$?
  sed -e "s#$PG_PASS#<pw>#g" "$WORK/log.$n" | grep -E '^(upgradeprobe|import|start|seed|\[migrate\])' | sed "s#^#  [$side $cmd $db] #" || true
  DRIFT="$(grep -o '\[schema\] drift: [a-z]*' "$WORK/log.$n" | head -1 | sed 's/^\[schema\] drift: //')"
  return $st
}

# drift_none LABEL: the last start logged "[schema] drift: none".
drift_none() {
  case "$DRIFT" in
    none) pass "$1: the start reports schema drift: none" ;;
    "") fail "$1: the start logged no schema drift report" ;;
    *) fail "$1: the start reports schema drift ($DRIFT); see [schema] drift lines" ;;
  esac
}

# schema DB FILE: the catalog of DB (pg_dump --schema-only), without comments and session settings.
schema() {
  docker exec "$CONTAINER" pg_dump --schema-only --no-owner --no-privileges -U "$PG_USER" -d "$1" \
    | grep -vE '^(--|SET |SELECT pg_catalog\.set_config|\\(un)?restrict )' | sed '/^$/d' >"$2"
}

# same_schema A B WHAT: equal catalogs, else the differing statement lines (DDL, no data).
same_schema() {
  if cmp -s "$1" "$2"; then return 0; fi
  echo "  catalog differences ($3):" >&2
  diff "$1" "$2" | grep '^[<>]' | head -20 | sed 's/^/    /' >&2 || true
  return 1
}

# The start-time side effects of seedBuiltins (see the header), left out of the digest.
STARTUP_NOISE_COLUMNS="agents.updated_at"
STARTUP_NOISE_SEQUENCES="'agents_id_seq','agent_prompt_vars_id_seq','mcp_servers_id_seq'"

# digest DB FILE: per base table "table NAME rows=N md5=H", ledger rows by version/name/checksum (not applied_at),
# sequences by last value. Content-free.
digest() {
  local db="$1" out="$2"
  psqlc "$db" >"$out" <<SQL
SELECT format('SELECT %L || '' rows='' || count(*) || '' md5='' || coalesce(md5(string_agg(%s, E''\\n'' ORDER BY %s)), ''-'') FROM %I t',
              'table ' || c.table_name, c.expr, c.expr, c.table_name)
FROM (
  SELECT table_name,
         CASE
           WHEN table_name = 'schema_migrations' THEN 'concat_ws(''|'', version, name, checksum)'
           WHEN EXISTS (SELECT 1 FROM unnest(string_to_array('$STARTUP_NOISE_COLUMNS', ' ')) n WHERE split_part(n, '.', 1) = table_name)
             THEN '(to_jsonb(t) - ' || (SELECT string_agg(quote_literal(split_part(n, '.', 2)), ' - ') FROM unnest(string_to_array('$STARTUP_NOISE_COLUMNS', ' ')) n WHERE split_part(n, '.', 1) = table_name) || ')::text'
           ELSE 't::text'
         END AS expr
  FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
) c ORDER BY c.table_name
\\gexec
SELECT 'sequence ' || sequencename || ' last=' || coalesce(last_value::text, 'null') FROM pg_sequences
WHERE schemaname = 'public' AND sequencename NOT IN ($STARTUP_NOISE_SEQUENCES) ORDER BY 1;
SQL
}
ledger() { psqlc "$1" -c "SELECT string_agg(version::text, ' ' ORDER BY version) FROM schema_migrations"; }
pending() { psqlc "$1" -c "SELECT coalesce(string_agg(s.name, ',' ORDER BY s.id), '') FROM asm_schedules s WHERE NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = s.id)"; }

# same A B WHAT: the digests are equal; else FAIL with the differing names (never values).
same() {
  if cmp -s "$1" "$2"; then return 0; fi
  echo "  differences ($3):" >&2
  diff <(sed 's/ md5=.*//' "$1") <(sed 's/ md5=.*//' "$2") | sed 's/^/    /' >&2 || true
  diff "$1" "$2" | grep '^[<>] table' | sed 's/ md5=.*//' | sort -u -k3,3 | sed 's/^/    changed content: /' >&2 || true
  return 1
}

# restrict A B: the lines of B whose kind and name (first two fields) A has.
restrict() { awk 'NR==FNR{k[$1" "$2]=1;next} (($1" "$2) in k)' "$1" "$2"; }

# rollback DB: the guarded recipes of the newer migrations, newest first.
rollback() {
  local db="$1" i
  for ((i = ${#newer[@]} - 1; i >= 0; i--)); do
    psqlc "$db" <"$WORK/head/db/testdata/upgrade/rollback-drop-${newer[i]}.sql" >/dev/null 2>"$WORK/rb.err" || { sed 's#^#    #' "$WORK/rb.err" >&2; return 1; }
  done
}

# ================= database A =================
A=gate_a
run tag seed "$A" || die "seed with $FROM_TAG"
L0="$(ledger $A)"; digest $A "$WORK/A0"; schema $A "$WORK/S_A0"
[ "${L0##* }" = "$((10#$tag_last))" ] && pass "A1 the $FROM_TAG start leaves the ledger at $tag_last" || fail "A1 ledger after the $FROM_TAG start ends at ${L0##* }, want $tag_last"

if run head start "$A"; then
  drift_none "A2c the HEAD start on the $FROM_TAG database"
  L1="$(ledger $A)"; digest $A "$WORK/A1"; schema $A "$WORK/S_A1"
  want="$L0"; for v in "${newer[@]}"; do want="$want $((10#$v))"; done
  [ "$L1" = "$want" ] && pass "A2a the start of HEAD applies exactly ${newer[*]:-nothing}" || fail "A2a ledger after the HEAD start: [$L1], want [$want]"
  # existing tables and sequences: identical except the ledger, which gains the rows of the newer migrations
  if same <(grep -v '^table schema_migrations ' "$WORK/A0") <(restrict "$WORK/A0" "$WORK/A1" | grep -v '^table schema_migrations ') "existing tables"; then
    pass "A2b no row of an existing table and no sequence changed"
  else
    fail "A2b the HEAD start changed rows of existing tables (above)"
  fi
  awk 'NR==FNR{k[$1" "$2]=1;next} !(($1" "$2) in k)' "$WORK/A0" "$WORK/A1" | sed 's/ md5=.*//; s/^/  new: /'
else
  fail "A2 the start of HEAD on the $FROM_TAG database failed"
  cp "$WORK/A0" "$WORK/A1"
fi

run head start "$A" || fail "A3 second HEAD start failed"
digest $A "$WORK/A2"
same "$WORK/A1" "$WORK/A2" "second HEAD start" && pass "A3 a second HEAD start changes nothing" || fail "A3 a second HEAD start changed the database"

if [ "${#newer[@]}" -gt 0 ]; then
  if run tag start "$A"; then
    fail "A4 the $FROM_TAG start accepted a database with migrations it does not know, without ARTEX_SCHEMA_ALLOW_NEWER"
  else
    digest $A "$WORK/A3"
    same "$WORK/A2" "$WORK/A3" "refused start" && pass "A4 the $FROM_TAG start refuses the upgraded database and writes nothing" || fail "A4 the refused $FROM_TAG start changed the database"
  fi
  if run tag start "$A" ARTEX_SCHEMA_ALLOW_NEWER="$head_last"; then
    digest $A "$WORK/A4"
    same "$WORK/A2" "$WORK/A4" "override start" && pass "A5 the $FROM_TAG start with ARTEX_SCHEMA_ALLOW_NEWER=$head_last changes nothing" || fail "A5 the $FROM_TAG start with the override changed the database"
    run head start "$A" || fail "A5b HEAD start after the override start failed"
  else
    fail "A5 the $FROM_TAG start with ARTEX_SCHEMA_ALLOW_NEWER=$head_last failed"
  fi
fi

if rollback "$A"; then
  digest $A "$WORK/A5"; schema $A "$WORK/S_A5"
  same "$WORK/A0" "$WORK/A5" "rollback" && pass "A6a the rollback recipes give back the $FROM_TAG ledger and every row and sequence" || fail "A6a the rows after the rollback differ from the $FROM_TAG database"
  same_schema "$WORK/S_A0" "$WORK/S_A5" "rollback" && pass "A6b the rollback recipes give back the $FROM_TAG catalog exactly" || fail "A6b the catalog after the rollback differs from the $FROM_TAG catalog"
else
  fail "A6 a rollback recipe refused or failed"
fi
if run tag start "$A"; then
  drift_none "A7b the $FROM_TAG start on the rolled-back database"
  digest $A "$WORK/A6"
  same "$WORK/A5" "$WORK/A6" "$FROM_TAG start after rollback" && pass "A7 the $FROM_TAG start on the rolled-back database succeeds and changes nothing" || fail "A7 the $FROM_TAG start after the rollback changed the database"
else
  fail "A7 the $FROM_TAG start on the rolled-back database failed"
fi
if run head start "$A"; then
  digest $A "$WORK/A7"; schema $A "$WORK/S_A7"
  same "$WORK/A1" "$WORK/A7" "re-upgrade" && pass "A8a the re-upgrade gives back the upgraded rows" || fail "A8a the re-upgraded database differs from the first upgrade"
  same_schema "$WORK/S_A1" "$WORK/S_A7" "re-upgrade" && pass "A8c the re-upgrade gives back the upgraded catalog" || fail "A8c the re-upgraded catalog differs from the first upgrade"
  run head start "$A" || true
  digest $A "$WORK/A8"
  same "$WORK/A7" "$WORK/A8" "start after re-upgrade" && pass "A8b a further HEAD start changes nothing" || fail "A8b a further HEAD start changed the database"
else
  fail "A8 the re-upgrade start failed"
fi

# ================= database B =================
B=gate_b
run tag seed "$B" || die "seed of B with $FROM_TAG"
run tag seed-pending "$B" || die "seed-pending of B with $FROM_TAG"
info "B pending before the HEAD start: [$(pending $B)]"
if run head start "$B"; then
  P1="$(pending $B)"; digest $B "$WORK/B1"
  imp=$(grep -c 'import schedule=[0-9]* imported runs=[1-9]' "$WORK/log.$n" || true)
  ref=$(grep -c 'import schedule=[0-9]* refused' "$WORK/log.$n" || true)
  if [ "$P1" = "upg-truncated-pending" ] && [ "$imp" -eq 1 ] && [ "$ref" -eq 1 ]; then
    pass "B1a HEAD imports the complete pending schedule and refuses the truncated one, which stays pending"
  else
    fail "B1a HEAD start on B: pending [$P1], imported $imp, refused $ref; want pending [upg-truncated-pending], 1 and 1"
  fi
  run head start "$B" || true
  digest $B "$WORK/B2"
  ref2=$(grep -c 'import schedule=[0-9]* refused' "$WORK/log.$n" || true)
  { same "$WORK/B1" "$WORK/B2" "second start of B" && [ "$ref2" -eq 1 ]; } && pass "B1b a second HEAD start refuses it again and changes nothing" || fail "B1b second HEAD start on B (refused $ref2, want 1) or the database changed"
else
  fail "B1 the HEAD start on B failed"
fi
if rollback "$B" && run tag start "$B"; then
  info "B2 after the rollback, the $FROM_TAG start leaves pending [$(pending $B)] (HEAD left [upg-truncated-pending])"
  if run head start "$B"; then
    digest $B "$WORK/B3"; run head start "$B" || true; digest $B "$WORK/B4"
    info "B2 after the re-upgrade: pending [$(pending $B)]"
    same "$WORK/B3" "$WORK/B4" "start after re-upgrade of B" && pass "B2 the re-upgrade of B starts and a further start changes nothing" || fail "B2 a further HEAD start on B changed the database"
  else
    fail "B2 the re-upgrade start of B failed"
  fi
else
  fail "B2 rollback of B or the $FROM_TAG start after it failed"
fi

# ================= database C: restore drill =================
C=gate_c
REAL_DOCKER="$(command -v docker)"
mkdir -p "$WORK/shim" "$WORK/backups"
cat >"$WORK/shim/docker" <<SHIM
#!/usr/bin/env bash
# docker compose exec [-T] [-e NAME]... postgres CMD... -> docker exec -i [-e NAME]... $CONTAINER CMD...
if [ "\${1:-}" = compose ] && [ "\${2:-}" = exec ]; then
  shift 2; envs=()
  while [ \$# -gt 0 ]; do
    case "\$1" in
      -T) shift ;;
      -e) envs+=(-e "\$2"); shift 2 ;;
      postgres) shift; break ;;
      *) echo "shim: unexpected argument \$1" >&2; exit 2 ;;
    esac
  done
  exec "$REAL_DOCKER" exec -i "\${envs[@]}" "$CONTAINER" "\$@"
fi
exec "$REAL_DOCKER" "\$@"
SHIM
chmod +x "$WORK/shim/docker"
run tag seed "$C" || die "seed of C with $FROM_TAG"
run tag seed-pending "$C" || die "seed-pending of C with $FROM_TAG"
run tag start "$C" || die "the $FROM_TAG start of C"   # a running v0.8.9m installation has imported what it can
digest $C "$WORK/C0"; schema $C "$WORK/S_C0"
if PATH="$WORK/shim:$PATH" POSTGRES_USER="$PG_USER" POSTGRES_DB="$C" POSTGRES_PASSWORD="$PG_PASS" \
     bash "$WORK/head/scripts/backup.sh" --keep 1 --output-dir "$WORK/backups" >"$WORK/backup.log" 2>&1 \
   && dump="$(ls "$WORK"/backups/artex-db-*.sql.gz 2>/dev/null | head -1)" && [ -n "$dump" ] && gzip -t "$dump"; then
  pass "C1 scripts/backup.sh wrote a valid dump of the $FROM_TAG database ($(stat -c %s "$dump") bytes)"
  run head start "$C" || fail "C upgrade of C failed"
  run head start "$C" || true
  psqlc postgres -c "CREATE DATABASE ${C}_restored" >/dev/null
  # the restore command of the README, unchanged
  if gunzip -c "$dump" | PATH="$WORK/shim:$PATH" POSTGRES_USER="$PG_USER" POSTGRES_DB="${C}_restored" PGPASSWORD="$PG_PASS" POSTGRES_PASSWORD="$PG_PASS" \
       bash -c 'PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
       >"$WORK/restore.log" 2>&1 && ! grep -q 'ERROR' "$WORK/restore.log"; then
    digest "${C}_restored" "$WORK/C1"; schema "${C}_restored" "$WORK/S_C1"
    same_schema "$WORK/S_C0" "$WORK/S_C1" "restored vs $FROM_TAG" && pass "C2b the restored catalog equals the $FROM_TAG catalog" || fail "C2b the restored catalog differs from the $FROM_TAG catalog"
    same "$WORK/C0" "$WORK/C1" "restored vs $FROM_TAG" && pass "C2 the restored database equals the $FROM_TAG database (ledger $(ledger "${C}_restored" | awk '{print $NF}'))" || fail "C2 the restored database differs from the $FROM_TAG database"
    if run tag start "${C}_restored"; then
      drift_none "C3b the $FROM_TAG start on the restored database"
      digest "${C}_restored" "$WORK/C2"
      same "$WORK/C1" "$WORK/C2" "$FROM_TAG start on restored" && pass "C3 the $FROM_TAG start on the restored database succeeds and changes nothing" || fail "C3 the $FROM_TAG start changed the restored database"
    else
      fail "C3 the $FROM_TAG start on the restored database failed"
    fi
    if run head start "${C}_restored"; then
      digest "${C}_restored" "$WORK/C3"; run head start "${C}_restored" || true; digest "${C}_restored" "$WORK/C4"
      same "$WORK/C3" "$WORK/C4" "start after re-upgrade of restored" && pass "C4 the restored database upgrades again and a further start changes nothing" || fail "C4 a further start changed the re-upgraded restored database"
    else
      fail "C4 the start of HEAD on the restored database failed"
    fi
  else
    grep -c ERROR "$WORK/restore.log" | sed 's/^/  restore errors: /' >&2 || true
    fail "C2 the restore reported errors"
  fi
else
  sed 's/^/  /' "$WORK/backup.log" >&2
  fail "C1 scripts/backup.sh did not write a valid dump"
fi

if [ "$fails" -ne 0 ]; then
  echo "upgrade-gate-v089m: FAIL ($fails check(s)) from $FROM_TAG $FROM_COMMIT to $HEAD_SHA (gate $gate_sum, $gate_state)" >&2
  exit 1
fi
echo "upgrade-gate-v089m: OK from $FROM_TAG $FROM_COMMIT to $HEAD_SHA (gate $gate_sum, $gate_state)"
