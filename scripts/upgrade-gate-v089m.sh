#!/usr/bin/env bash
# Release gate of v0.9.0m (#559 Gate 4): upgrade from the real release v0.8.9m with synthetic history, the documented
# rollback, the re-upgrade, restart idempotency and the restore drill (#393), against throwaway PostgreSQL 16 containers.
#
# Scope: this is a SOURCE-LEVEL gate. Both releases are built here from `git archive` of their commits (the tag and the
# target commit) with the Dockerfile's Go flags; the gate does not run the released container images and makes no claim
# about their digests. With UPGRADE_GATE_FROM_SERVER_BIN the real v0.8.9m server is the official release binary instead
# of the rebuild (see below); the probe stays a rebuild. The tie between the target commit and the published image digests is covered by the release
# workflow and the image gates of #559, not here.
#
# scripts/upgrade-gate.sh runs the upgrade tests of this tree; their "v0.8.9m database" is this tree's migrations up to
# 5023 written by this tree's writers. This script instead builds the start of the release tag itself (its schema.sql,
# migration runner, migrations, seeding and legacy import), from `git archive` of the tag, and runs it against the same
# database as the start of the tree under test. Both sides are scripts/upgradeprobe (build tag upgradeprobe), compiled
# once in each tree, offline (GOPROXY=off: the tag's modules must be in the module cache; nothing is downloaded), and
# the real servers (cmd/artex of the tag and of the target, built from the same exports).
#
# Synthetic data only (example.com, example.net, 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32). Every check has a fixed
# ID (EXPECTED below) and ends as PASS, FAIL or NOT_RUN. The run is OK only if every expected ID has a result, none is
# FAIL, and every NOT_RUN is listed in UPGRADE_GATE_ALLOW_NOT_RUN. A missing ID is a FAIL.
#
#   P  preconditions
#        P1 the gate checkout is clean (UPGRADE_GATE_ALLOW_DIRTY=1 runs a dirty one, and P1 is then a FAIL: never evidence)
#        P2 this script and the probe equal the target's copies (NOT_RUN when the target has no copy of the gate: the
#           result then binds the target commit to the gate commit printed in the header; a target copy that differs
#           is refused before anything runs)
#        P3 every migration newer than the tag has a rollback recipe and is downgrade-safe: yes
#        P4 the restore command of the target's README ("Backups"; with PR #722 also "Restoring a backup") is one this
#           gate knows, and all its occurrences agree; the gate runs it as written (with the README's dropdb/createdb
#           and set -o pipefail when the README has them)
#   A  history the v0.8.9m start fully imported (database gate_a)
#        A0 the seeded history holds rows in every table the checks rely on
#        A1 the tag start leaves the ledger at the tag's newest migration
#        A2a/A2b/A2c the start of the tree applies exactly the newer migrations, changes no row of an existing table and
#           no sequence (new tables may appear), and logs drift: none
#        A3 (and A3.drift) a second start of the tree changes nothing and logs drift: none
#        A4 the tag start refuses the upgraded database without ARTEX_SCHEMA_ALLOW_NEWER with the documented "missing from
#           this binary" message, and the refusal writes nothing
#        A5 the tag start with ARTEX_SCHEMA_ALLOW_NEWER=<newest> starts and changes nothing (docs/schema-upgrade.md:
#           every newer migration is downgrade-safe: yes, "start it with ARTEX_SCHEMA_ALLOW_NEWER")
#        A5b the start of the tree after that succeeds and logs drift: none
#        A5c the real v0.8.9m server (cmd/artex) with the override, on a copy of the upgraded database: serves
#           /api/health, logs the override warning, and keeps the ledger and every row of the history tables
#        A6a/A6b the guarded rollback recipes, newest first, give back the ledger, every row, sequence and the catalog
#        A7 (and A7b drift) the tag start on the rolled-back database succeeds and changes nothing
#        A7c the real v0.8.9m server on a copy of the rolled-back database: drift: none, ledger and history rows kept
#        A8a/A8c (and A8.drift) the re-upgrade gives back the rows and catalog of A2; A8b a further start changes nothing
#   B  legacy schedules no start imported yet (database gate_b)
#        B0 before the start of the tree, exactly the two seeded schedules are pending
#        B1a the start of the tree imports the complete one and refuses the truncated one (#386 option B), which stays
#            pending; B1b a second start refuses it again and changes nothing; B1.drift both starts log drift: none
#        B2 after the rollback and a tag start (what the tag does with the pending schedule is an INFO line), the
#           re-upgrade starts and a further start changes nothing; B2.drift both log drift: none
#   C  restore drill (#393), database gate_c: scripts/backup.sh of the target dumps the v0.8.9m database; the target
#      upgrades and writes to it; the dump is restored with the README's command into a SECOND, isolated PostgreSQL
#      container (own volume, port and password; same POSTGRES_USER, because the dump keeps ownership, see C5)
#        C0 the database to back up holds rows in every table the checks rely on
#        C1 the backup is written and is a valid gzip; C1b the target upgrades the source database (two starts, drift none)
#        C2/C2b the restore succeeds, and the restored database equals the v0.8.9m database (rows, sequences, catalog)
#        C3 (and C3b drift) the tag start on the restored database succeeds and changes nothing
#        C4 (and C4.drift) the target upgrades the restored database again, and a further start changes nothing
#        C5 INFO only: the same restore into a third container whose POSTGRES_USER differs (a new host with another .env)
#   D  data-volume restore drill (#393): the real servers run against one installation {scripts/backup.sh, data/} and
#      database gate_d. v0.8.9m starts on the history of A and B, its recording proxy records two synthetic exchanges of
#      a loopback origin (one inline, one blob) sent with a synthetic Proxy-Authorization (what v0.8.9m stored before
#      #656), and synthetic task, evidence and transcript files are added. Every start uses a fresh binary directory
#      (jwt.key lives there, not in data/; a fresh directory is a recreated container, #715). The restores go into the
#      second container of C.
#        D0 the loopback origin serves, the seeded database holds rows in every table the checks rely on
#        D0b before any seeding, the real v0.8.9m server (the official binary with UPGRADE_GATE_FROM_SERVER_BIN) creates
#            the schema of the empty database: its ledger ends at the tag's newest migration, drift: none
#        D1a/D1b the v0.8.9m server start logs drift: none, and its proxy recorded the exchanges
#        D2a/D2b/D2c backup.sh --with-data of the running, idle v0.8.9m writes a valid dump and data archive; database and
#           data/ do not change while it runs; the archive holds no jwt.key
#        D3a/D3b/D3c/D3d the target start logs drift: none; with #670 in the target (else NOT_RUN), the stored proxy
#           credential is gone from the request heads and the full-text index (FAIL unless the pre-upgrade store held it
#           in both), every exchange is kept, data/secrets/evidence-id.key (0600) exists; the post-upgrade backup is
#           consistent
#        D3e (#772) the findings without a graph node that v0.8.9m's ASM run end wrote for its task (probe seed-findings:
#           205 through the tag's db.AddFinding, 6 triaged) are in the target's task view after the upgrade: the running
#           target server, logged in through POST /api/auth/init with the setup token of its log, pages
#           GET /api/exploration/findings?task=<id>&paged=1 (90 a page) and lists each exactly once with vulnclass, name,
#           severity, status, summary, evidence and ticket ID as in the database before the upgrade; the totals say 205,
#           the snapshot version is one for every page; afterwards those rows are unchanged, no finding and no ASM run
#           was added, no run that had ended before the upgrade changed in any column (no rescan, also not into an
#           existing run), and no migration newer than D3E_MAX_MIGRATION was applied (the fix needs none).
#           NOT_RUN only on a target without the task view of #783 (no db.TaskFindingsWithoutNode); a target that
#           contains #783 (D3E_FIX_COMMIT) and lacks it FAILs
#        D4a-D4d the restore (data/ moved aside, the archive extracted at the installation root; the database restored with
#           the README command) gives back data/ exactly, the database (rows, ledger, sequences, catalog) and the
#           pre-upgrade traffic store
#        D5a-D5c v0.8.9m starts on the restored installation (drift: none), records into the restored store, and writes a
#           new jwt.key in its fresh binary directory
#        D6a/D6b the re-upgrade logs drift: none and (with #670) remediates again (FAIL unless the store held the
#           credential right before it)
#        D7a-D7c the restore of the post-upgrade backup gives back the upgraded installation, the target start on it logs
#           drift: none, and (with #670) the backed-up evidence public-ID key is used unchanged
#        D.stop every server stops on SIGTERM within 60 s
#
# What every start changes (both releases, db.(*DB).seedBuiltins in db/db.go): the upsert of the built-in agents sets
# agents.updated_at (trigger) and draws values of agents_id_seq, agent_prompt_vars_id_seq and mcp_servers_id_seq even when
# no row is inserted. The digest leaves out exactly that column and those sequences (STARTUP_NOISE_* below); every other
# column of agents and every other sequence is compared. The real server (A5c, A7c) also seeds settings, tools, agents and
# writes activity and server logs at every start; for it the gate compares the ledger and the history tables
# (HISTORY_TABLES: every asm_* table, tasks, explorations, exploration_nodes, and their sequences) and runs it on a copy.
#
# Every database comparison is two-fold where the catalog can change: the rows (digest) and the catalog (pg_dump
# --schema-only, normalized). Empty digests, catalogs or manifests never compare equal.
#
# Usage:
#   scripts/upgrade-gate-v089m.sh
# Environment:
#   UPGRADE_GATE_TARGET         the commit to upgrade to (default HEAD)
#   UPGRADE_GATE_ALLOW_NOT_RUN  comma-separated check IDs whose NOT_RUN is accepted (echoed in the summary), e.g.
#                               D3b,D3c,D6b,D7c on a target without #670
#   UPGRADE_GATE_ALLOW_DIRTY    1: run from a dirty checkout (P1 FAILs: the result is never OK)
#   UPGRADE_GATE_FROM_TAG       the release to upgrade from (default v0.8.9m)
#   UPGRADE_GATE_FROM_COMMIT    the commit that tag must name (default 5f515ca41af5c6020ef0a7cb663b8b66b3e56e95)
#   UPGRADE_GATE_FROM_SERVER_BIN  a prebuilt cmd/artex of the release to upgrade from (the OFFICIAL linux-amd64 binary
#                               of the v0.8.9m release, verified by the caller against the release's SHA256SUMS). Every
#                               start of the real release server (A5c, A7c, D0b, D1, D5) then runs it; the server is
#                               still rebuilt from the tag, its sha256 compared with the official one (IDENTICAL or NOT
#                               IDENTICAL, expected NOT: the release adds -tags embedui and -X main.version), and the
#                               rebuild is not used. Unset: the servers run the rebuild (REBUILD in the output). The probe
#                               (seed, seed-pending, seed-findings, start) is a test tool and is always a rebuild.
#   UPGRADE_GATE_PG_IMAGE       default postgres:16-alpine; must be present locally (it is pinned to its RepoDigest)
#   UPGRADE_GATE_PG_PORT, UPGRADE_GATE_PG_PORT_RESTORE, UPGRADE_GATE_PG_PORT_ALT
#                               loopback ports of the source, restore and C5 containers (default 55734, 55738, 55739)
#   UPGRADE_GATE_HTTP_PORT, UPGRADE_GATE_PROXY_PORT, UPGRADE_GATE_ORIGIN_PORT
#                               loopback ports of the servers, the recording proxy and the origin (default 55735-55737)
#   Ports 55439 and 55497 are refused; every port must be free.
# Needs git with the tag, docker (and gzip, tar), go, curl, python3 (http.server and sqlite3 with FTS5). Output: check
# lines and counts, hashes, versions; never row content or a password.
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/.."
REPO="$(pwd)"
PROBE_SRC="$REPO/scripts/upgradeprobe/main.go"

FROM_TAG="${UPGRADE_GATE_FROM_TAG:-v0.8.9m}"
FROM_COMMIT="${UPGRADE_GATE_FROM_COMMIT:-5f515ca41af5c6020ef0a7cb663b8b66b3e56e95}"
PG_PORT="${UPGRADE_GATE_PG_PORT:-55734}"
PG_PORT_R="${UPGRADE_GATE_PG_PORT_RESTORE:-55738}"
PG_PORT_X="${UPGRADE_GATE_PG_PORT_ALT:-55739}"
HTTP_PORT="${UPGRADE_GATE_HTTP_PORT:-55735}"
PROXY_PORT="${UPGRADE_GATE_PROXY_PORT:-55736}"
ORIGIN_PORT="${UPGRADE_GATE_ORIGIN_PORT:-55737}"
PG_IMAGE_IN="${UPGRADE_GATE_PG_IMAGE:-postgres:16-alpine}"
rnd() { od -An -N8 -tx1 /dev/urandom | tr -d ' \n'; }
PG_USER=artexgate
PG_USER_X=artexalt
PG_PASS="gate-$(rnd)"; PG_PASS_R="gate-$(rnd)"; PG_PASS_X="gate-$(rnd)"
CONTAINER="artex-upgrade-gate-v089m-$$"
CONTAINER_R="artex-upgrade-gate-v089m-restore-$$"
CONTAINER_X="artex-upgrade-gate-v089m-alt-$$"
SRV_PID=""; ORIGIN_PID=""
CONTAINERS=(); VOLUMES=()

# ================= check registry =================
EXPECTED=(P1 P2 P3 P4
  A0 A1 A2a A2b A2c A3 A3.drift A4 A5 A5b A5c A6a A6b A7 A7b A7c A8a A8b A8c A8.drift
  B0 B1a B1b B1.drift B2 B2.drift
  C0 C1 C1b C2 C2b C3 C3b C4 C4.drift
  D0 D0b D1a D1b D2a D2b D2c D3a D3b D3c D3d D3e D4a D4b D4c D4d D5a D5b D5c D6a D6b D7a D7b D7c D.stop)
declare -A RES=()
UNKNOWN=()
COMPLETED=0
is_expected() { local e; for e in "${EXPECTED[@]}"; do [ "$e" = "$1" ] && return 0; done; return 1; }
rank() { case "$1" in PASS) echo 0 ;; NOT_RUN) echo 1 ;; *) echo 2 ;; esac; }
record() {
  local id="$1" st="$2"; shift 2
  if ! is_expected "$id"; then
    echo "upgrade-gate-v089m: FAIL [$id] is not an expected check ID (gate defect): $st $*" >&2; UNKNOWN+=("$id"); return 0
  fi
  if [ "$st" = FAIL ]; then echo "upgrade-gate-v089m: FAIL $id $*" >&2; else echo "upgrade-gate-v089m: $st $id $*"; fi
  local prev="${RES[$id]:-}"
  if [ -z "$prev" ] || [ "$(rank "$st")" -gt "$(rank "$prev")" ]; then RES[$id]="$st"; fi
}
pass() { record "$1" PASS "${@:2}"; }
fail() { record "$1" FAIL "${@:2}"; }
notrun() { record "$1" NOT_RUN "${@:2}"; }
info() { echo "upgrade-gate-v089m: INFO $*"; }
die() { echo "upgrade-gate-v089m: FAIL (aborted) $*" >&2; exit 1; }
trap 'echo "upgrade-gate-v089m: FAIL (aborted) line $LINENO: command failed: ${BASH_COMMAND:0:160}" >&2' ERR

ALLOW=()
if [ -n "${UPGRADE_GATE_ALLOW_NOT_RUN:-}" ]; then
  IFS=, read -r -a ALLOW <<<"$UPGRADE_GATE_ALLOW_NOT_RUN"
  for a in "${ALLOW[@]}"; do is_expected "$a" || die "UPGRADE_GATE_ALLOW_NOT_RUN names $a, which is not a check ID of this gate"; done
fi
in_allow() { local a; for a in "${ALLOW[@]}"; do [ "$a" = "$1" ] && return 0; done; return 1; }

summary() {
  local id st npass=0 nfail=0 nnot=0 nmiss=0 fails=() nots=() bad=() miss=()
  for id in "${EXPECTED[@]}"; do
    st="${RES[$id]:-MISSING}"
    case "$st" in
      PASS) npass=$((npass + 1)) ;;
      FAIL) nfail=$((nfail + 1)); fails+=("$id") ;;
      NOT_RUN) nnot=$((nnot + 1)); nots+=("$id"); in_allow "$id" || bad+=("$id") ;;
      *) nmiss=$((nmiss + 1)); miss+=("$id") ;;
    esac
  done
  local result=OK
  if [ "$COMPLETED" -ne 1 ] || [ "$nfail" -gt 0 ] || [ "$nmiss" -gt 0 ] || [ "${#UNKNOWN[@]}" -gt 0 ]; then result=FAIL
  elif [ "${#bad[@]}" -gt 0 ]; then result="NOT OK"; fi
  echo "upgrade-gate-v089m: checks: ${#EXPECTED[@]} expected; FAIL [${fails[*]:-}] NOT_RUN [${nots[*]:-}] MISSING [${miss[*]:-}] unknown IDs [${UNKNOWN[*]:-}]"
  echo "upgrade-gate-v089m: NOT_RUN allowed by UPGRADE_GATE_ALLOW_NOT_RUN: [${ALLOW[*]:-}]; NOT_RUN not allowed: [${bad[*]:-}]"
  [ "$COMPLETED" -eq 1 ] || echo "upgrade-gate-v089m: the run did not complete (aborted); every check without a result is MISSING" >&2
  echo "upgrade-gate-v089m: RESULT $result: PASS=$npass FAIL=$nfail NOT_RUN=$nnot MISSING=$nmiss allowed_not_run=[${ALLOW[*]:-}] from ${FROM_TAG} ${FROM_COMMIT:0:12} to ${HEAD_SHA:-?} (gate ${gate_sum:-?}, checkout ${gate_commit:-?} ${gate_state:-?})"
  [ "$result" = OK ]
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/upgrade-gate-v089m.XXXXXX")"
cleanup() {
  local code=$? v c
  trap - ERR
  set +e
  if [ -n "$SRV_PID" ]; then kill -KILL "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null; fi
  if [ -n "$ORIGIN_PID" ]; then kill "$ORIGIN_PID" 2>/dev/null; wait "$ORIGIN_PID" 2>/dev/null; fi
  for c in "${CONTAINERS[@]}"; do docker rm -f -v "$c" >/dev/null 2>&1; done
  for v in "${VOLUMES[@]}"; do docker volume rm "$v" >/dev/null 2>&1; done
  for v in "${VOLUMES[@]}"; do
    if docker volume inspect "$v" >/dev/null 2>&1; then echo "upgrade-gate-v089m: INFO volume $v could not be removed" >&2; fi
  done
  info "removed containers [${CONTAINERS[*]:-}] and their volumes [${VOLUMES[*]:-}]"
  rm -rf "$WORK"
  if summary; then exit "$code"; else exit 1; fi
}
trap cleanup EXIT

# ================= preconditions =================
for p in "$PG_PORT" "$PG_PORT_R" "$PG_PORT_X" "$HTTP_PORT" "$PROXY_PORT" "$ORIGIN_PORT"; do
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1024 ] && [ "$p" -le 65535 ] || die "port $p is not a number in 1024..65535"
  case "$p" in 55439|55497) die "port $p is reserved (another stack's database); choose another" ;; esac
done
[ "$(printf '%s\n' "$PG_PORT" "$PG_PORT_R" "$PG_PORT_X" "$HTTP_PORT" "$PROXY_PORT" "$ORIGIN_PORT" | sort -u | wc -l)" -eq 6 ] || die "the six ports must be distinct"
port_free() {
  python3 -I -c 'import socket, sys
s = socket.socket()
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)' "$1"
}
for p in "$PG_PORT" "$PG_PORT_R" "$PG_PORT_X" "$HTTP_PORT" "$PROXY_PORT" "$ORIGIN_PORT"; do
  port_free "$p" || die "port 127.0.0.1:$p is in use"
done

got="$(git rev-parse --verify -q "${FROM_TAG}^{commit}" 2>/dev/null)" || die "tag $FROM_TAG is not in this repository (fetch tags)"
[ "$got" = "$FROM_COMMIT" ] || die "tag $FROM_TAG names $got, expected $FROM_COMMIT"
TARGET="${UPGRADE_GATE_TARGET:-HEAD}"
HEAD_SHA="$(git rev-parse --verify -q "${TARGET}^{commit}")" || die "target $TARGET is not a commit"
gate_sum="$(cat "$SELF" "$PROBE_SRC" | sha256sum | cut -c1-16)"
gate_commit="$(git rev-parse HEAD)"
dirty="$(git status --porcelain 2>/dev/null | head -20)"
if [ -z "$dirty" ]; then
  gate_state="clean"
else
  gate_state="DIRTY"
  [ "${UPGRADE_GATE_ALLOW_DIRTY:-}" = 1 ] || die "the gate checkout is dirty (commit, or UPGRADE_GATE_ALLOW_DIRTY=1 for a run that is never evidence):
$dirty"
fi
info "target $HEAD_SHA (from $FROM_TAG $FROM_COMMIT)"
info "gate: script+probe sha256 $gate_sum, checkout $gate_commit ($gate_state)"
info "scope: source-level gate; both releases are built here from git archive of their commits. It does not run the release images and makes no claim about their digests (covered by the release workflow and the image gates of #559)."
if [ "$gate_state" = clean ]; then pass P1 "the gate checkout is clean"; else fail P1 "the gate checkout is dirty (UPGRADE_GATE_ALLOW_DIRTY=1): this run is not evidence"; fi

# P2: the gate of the target, when it has one, must be this gate.
if git cat-file -e "$HEAD_SHA:scripts/upgrade-gate-v089m.sh" 2>/dev/null; then
  cmp -s <(git show "$HEAD_SHA:scripts/upgrade-gate-v089m.sh") "$SELF" \
    || die "this script differs from the target's scripts/upgrade-gate-v089m.sh: run the gate of the target (git checkout $HEAD_SHA)"
  git cat-file -e "$HEAD_SHA:scripts/upgradeprobe/main.go" 2>/dev/null && cmp -s <(git show "$HEAD_SHA:scripts/upgradeprobe/main.go") "$PROBE_SRC" \
    || die "the probe differs from (or is missing in) the target's scripts/upgradeprobe/main.go: run the gate of the target"
  pass P2 "this script and the probe equal the target's copies"
else
  notrun P2 "the target has no scripts/upgrade-gate-v089m.sh: the result binds the target ${HEAD_SHA:0:12} to gate checkout ${gate_commit:0:12} (sha256 $gate_sum)"
fi

# the postgres image, pinned to its digest
case "$PG_IMAGE_IN" in
  *@sha256:*) PG_IMAGE="$PG_IMAGE_IN" ;;
  *) PG_IMAGE="$(docker image inspect --format '{{index .RepoDigests 0}}' "$PG_IMAGE_IN" 2>/dev/null)" \
       || die "image $PG_IMAGE_IN is not present locally (pull it, or pass UPGRADE_GATE_PG_IMAGE=<repo>@sha256:<digest>)"
     [[ "$PG_IMAGE" == *@sha256:* ]] || die "image $PG_IMAGE_IN has no RepoDigest; pass UPGRADE_GATE_PG_IMAGE=<repo>@sha256:<digest>" ;;
esac
PG_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$PG_IMAGE" 2>/dev/null)" || die "image $PG_IMAGE is not present locally"
info "postgres image: $PG_IMAGE_IN pinned to $PG_IMAGE (image id $PG_IMAGE_ID)"

# ================= the two builds =================
mkdir -p "$WORK/tag" "$WORK/head" "$WORK/bin" "$WORK/home" "$WORK/tmp"
export GOPROXY=off GOFLAGS=-mod=readonly CGO_ENABLED=0
LDFLAGS="-s -w -buildid="
info "build: $(go version); GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) CGO_ENABLED=$CGO_ENABLED GOFLAGS=$GOFLAGS GOPROXY=$GOPROXY GOEXPERIMENT=$(go env GOEXPERIMENT); go build -trimpath -ldflags '$LDFLAGS' (the flags of build.sh, which the Dockerfile runs; -tags embedui and -X main.version are left out: no frontend is built, no check needs the UI)"
for side in tag head; do
  commit="$FROM_COMMIT"; [ "$side" = head ] && commit="$HEAD_SHA"
  git archive "$commit" | tar -x -C "$WORK/$side"
  mkdir -p "$WORK/$side/scripts/upgradeprobe"
  cp "$PROBE_SRC" "$WORK/$side/scripts/upgradeprobe/main.go"
  (cd "$WORK/$side" && go build -trimpath -ldflags "$LDFLAGS" -tags upgradeprobe -o "$WORK/bin/$side" ./scripts/upgradeprobe) \
    || die "build of the probe in ${commit:0:12} (offline: are its modules in the module cache?)"
  (cd "$WORK/$side" && go build -trimpath -ldflags "$LDFLAGS" -o "$WORK/bin/artex-$side" ./cmd/artex) || die "build of cmd/artex in ${commit:0:12}"
  info "build $side ${commit:0:12}: Dockerfile toolchain $(grep -m1 -oE 'golang:[^ ]+' "$WORK/$side/Dockerfile" 2>/dev/null || echo unknown); sha256 probe $(sha256sum <"$WORK/bin/$side" | cut -d' ' -f1), cmd/artex $(sha256sum <"$WORK/bin/artex-$side" | cut -d' ' -f1)"
done

# The real server of the release to upgrade from: the official prebuilt binary when given, else the rebuild.
TAG_SERVER_KIND=REBUILD
reb_sum="$(sha256sum <"$WORK/bin/artex-tag" | cut -d' ' -f1)"
if [ -n "${UPGRADE_GATE_FROM_SERVER_BIN:-}" ]; then
  [ -f "$UPGRADE_GATE_FROM_SERVER_BIN" ] && [ -x "$UPGRADE_GATE_FROM_SERVER_BIN" ] || die "UPGRADE_GATE_FROM_SERVER_BIN is not an executable file"
  [ "$(head -c4 "$UPGRADE_GATE_FROM_SERVER_BIN" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || die "UPGRADE_GATE_FROM_SERVER_BIN is not an ELF binary"
  off_sum="$(sha256sum <"$UPGRADE_GATE_FROM_SERVER_BIN" | cut -d' ' -f1)"
  mv "$WORK/bin/artex-tag" "$WORK/bin/artex-tag-rebuild"
  cp "$UPGRADE_GATE_FROM_SERVER_BIN" "$WORK/bin/artex-tag"
  [ "$(sha256sum <"$WORK/bin/artex-tag" | cut -d' ' -f1)" = "$off_sum" ] || die "copy of the official $FROM_TAG binary differs"
  TAG_SERVER_KIND=OFFICIAL
  info "server $FROM_TAG: OFFICIAL prebuilt binary sha256 $off_sum; every real $FROM_TAG server start (A5c, A7c, D0b, D1, D5) runs it"
  info "server $FROM_TAG: rebuild from tag source sha256 $reb_sum is $([ "$off_sum" = "$reb_sum" ] && echo IDENTICAL || echo NOT IDENTICAL) to the official binary (expected NOT IDENTICAL: the release build adds -tags embedui and -X main.version); the rebuild is not used"
else
  info "server $FROM_TAG: REBUILD from tag source sha256 $reb_sum (no UPGRADE_GATE_FROM_SERVER_BIN): not the published release binary"
fi
info "probe $FROM_TAG: REBUILD from tag source (a test tool: its seed and start run the tag's db code compiled here)"

# P3: the migrations of the target newer than the tag (each needs a guarded rollback recipe and downgrade-safe: yes).
tag_last="$(git ls-tree --name-only "$FROM_COMMIT" db/migrations/ | sed -n 's#^db/migrations/\([0-9]\{4\}\)_.*\.sql$#\1#p' | sort -n | tail -1)"
[ -n "$tag_last" ] || die "no migration in $FROM_TAG"
mapfile -t newer < <(ls "$WORK/head/db/migrations" | sed -n 's#^\([0-9]\{4\}\)_.*\.sql$#\1#p' | sort -n | awk -v t="$tag_last" '$1+0 > t+0')
head_last="${newer[-1]:-$tag_last}"
info "tag newest migration $tag_last; newer at the target: ${newer[*]:-none}"
p3=0
for v in "${newer[@]}"; do
  f=$(ls "$WORK"/head/db/migrations/${v}_*.sql)
  [ -f "$WORK/head/db/testdata/upgrade/rollback-drop-$v.sql" ] || { fail P3 "migration $v has no rollback recipe db/testdata/upgrade/rollback-drop-$v.sql"; p3=1; }
  head -1 "$f" | grep -q '^-- downgrade-safe: yes' || { fail P3 "migration $v is not downgrade-safe: yes (A5 and the rollback without the dump do not apply)"; p3=1; }
done
if [ "${#newer[@]}" -eq 0 ]; then notrun P3 "the target has no migration newer than $tag_last"
elif [ "$p3" -eq 0 ]; then pass P3 "every newer migration (${newer[*]}) has a rollback recipe and is downgrade-safe: yes"; fi

# P4: the restore command of the target's README. Continuation lines are joined, indentation dropped. A form this gate
# does not know fails P4 (and with it C2 and D4): review the new form, then add it here.
KNOWN_RESTORE=(
  'gunzip -c backups/artex-db-<timestamp>.sql.gz | PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
  'gunzip -c backups/artex-db-<timestamp>.sql.gz | PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
)
KNOWN_DROPDB='PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres dropdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
KNOWN_CREATEDB='PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
# The README may give dropdb, createdb and the restore as three lines, or chained with && on one line (PR #722).
KNOWN_CHAIN="$KNOWN_DROPDB && $KNOWN_CREATEDB && "
README_RESTORE=""; README_DROPCREATE=0; README_PIPEFAIL=0
sed -e ':a' -e '/\\$/{N;s/\\\n[[:space:]]*//;ba}' "$WORK/head/README.md" | sed 's/^[[:space:]]*//' >"$WORK/readme.joined"
mapfile -t rcands < <({ grep -E '^gunzip -c backups/artex-db-' "$WORK/readme.joined" || true
  # A chained line must be exactly KNOWN_CHAIN + restore (+ " && echo restore ok"): text before the chain is kept whole,
  # so it can match no KNOWN_RESTORE form and fails P4 (an "rm -rf ./data && <chain>" README line must not pass).
  grep -F -- "$KNOWN_CHAIN" "$WORK/readme.joined" | while IFS= read -r l; do
    if [[ "$l" == "$KNOWN_CHAIN"* ]]; then printf '%s\n' "${l#"$KNOWN_CHAIN"}"; else printf '%s\n' "$l"; fi
  done; } \
  | sed 's/[[:space:]]*&& echo restore ok$//' | sort -u)
if [ "${#rcands[@]}" -ne 1 ]; then
  fail P4 "the target README has ${#rcands[@]} distinct restore commands (want 1):"; printf '    %s\n' "${rcands[@]}" >&2
else
  for k in "${KNOWN_RESTORE[@]}"; do grep -qxF -- "$k" <<<"${rcands[0]}" && README_RESTORE="${rcands[0]}"; done
  if [ -z "$README_RESTORE" ]; then
    fail P4 "the restore command of the target README is not one this gate knows; update KNOWN_RESTORE after review. README: ${rcands[0]}"
  else
    if grep -q 'dropdb\|createdb' "$WORK/readme.joined"; then
      if { grep -qxF -- "$KNOWN_DROPDB" "$WORK/readme.joined" && grep -qxF -- "$KNOWN_CREATEDB" "$WORK/readme.joined"; } \
         || grep -q -- "^$(printf '%s' "$KNOWN_CHAIN" | sed 's/[][\.*^$/]/\\&/g')" "$WORK/readme.joined"; then README_DROPCREATE=1
      else fail P4 "the target README names dropdb/createdb, but not in the form this gate knows"; README_RESTORE=""; fi
    fi
    grep -qxF 'set -o pipefail' "$WORK/readme.joined" && README_PIPEFAIL=1
    [ -n "$README_RESTORE" ] && pass P4 "the target README's restore command is known (form $([ "$README_RESTORE" = "${KNOWN_RESTORE[1]}" ] && echo ON_ERROR_STOP || echo plain); dropdb/createdb: $README_DROPCREATE; set -o pipefail: $README_PIPEFAIL)"
  fi
fi

# ================= the databases =================
# start_pg NAME PORT USER PASS DB: a throwaway container on loopback; its anonymous volumes are removed at exit.
start_pg() {
  local name="$1" port="$2" user="$3" pass="$4" db="$5" i
  docker run -d --name "$name" -e POSTGRES_USER="$user" -e POSTGRES_PASSWORD="$pass" -e POSTGRES_DB="$db" \
    -p "127.0.0.1:$port:5432" "$PG_IMAGE" >/dev/null || return 1
  CONTAINERS+=("$name")
  mapfile -t -O "${#VOLUMES[@]}" VOLUMES < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\n"}}{{end}}{{end}}' "$name" | sed '/^$/d')
  [ "$(docker inspect -f '{{.Image}}' "$name")" = "$PG_IMAGE_ID" ] || return 1
  for i in $(seq 1 60); do
    # the entrypoint restarts the server once after init; wait for the TCP listener of the final one
    docker exec "$name" pg_isready -h 127.0.0.1 -U "$user" >/dev/null 2>&1 && break
    sleep 1
  done
  docker exec "$name" pg_isready -h 127.0.0.1 -U "$user" >/dev/null 2>&1 || return 1
  # the init server listens on the socket only; ready on TCP is the final server, but give its startup a moment
  for i in $(seq 1 10); do docker exec "$name" psql -U "$user" -d "$db" -Atc 'SELECT 1' >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
start_pg "$CONTAINER" "$PG_PORT" "$PG_USER" "$PG_PASS" postgres || die "cannot start $PG_IMAGE on 127.0.0.1:$PG_PORT"
start_pg "$CONTAINER_R" "$PG_PORT_R" "$PG_USER" "$PG_PASS_R" postgres || die "cannot start the restore container on 127.0.0.1:$PG_PORT_R"
info "containers: source $CONTAINER (127.0.0.1:$PG_PORT), restore $CONTAINER_R (127.0.0.1:$PG_PORT_R, own volume and password)"

# A database is named "NAME" (source container), "NAME@r" (restore container) or "NAME@x" (C5 container).
pgc() {
  local spec="$1" cl=s
  C_DB="${spec%@*}"; [[ "$spec" == *@* ]] && cl="${spec##*@}"
  case "$cl" in
    s) C_CTR="$CONTAINER"; C_PORT="$PG_PORT"; C_USER="$PG_USER"; C_PASS="$PG_PASS" ;;
    r) C_CTR="$CONTAINER_R"; C_PORT="$PG_PORT_R"; C_USER="$PG_USER"; C_PASS="$PG_PASS_R" ;;
    x) C_CTR="$CONTAINER_X"; C_PORT="$PG_PORT_X"; C_USER="$PG_USER_X"; C_PASS="$PG_PASS_X" ;;
    *) return 1 ;;
  esac
}
dsn() { pgc "$1" || return 1; echo "postgres://$C_USER:$C_PASS@127.0.0.1:$C_PORT/$C_DB?sslmode=disable"; }
psqlc() { local spec="$1"; shift; pgc "$spec" || return 1; docker exec -i "$C_CTR" psql -X -q -v ON_ERROR_STOP=1 -At -U "$C_USER" -d "$C_DB" "$@"; }
redact() { sed -e "s#$PG_PASS#<pw>#g" -e "s#$PG_PASS_R#<pw>#g" -e "s#$PG_PASS_X#<pw>#g" -e "s#$WORK#<work>#g"; }

# run SIDE CMD DB [ENV...]: the probe of SIDE (tag|head) under env -i; output to $RUN_LOG, the drift report to $DRIFT.
n=0
run() {
  local side="$1" cmd="$2" spec="$3" d st=0; shift 3
  n=$((n + 1)); RUN_LOG="$WORK/log.$n"; DRIFT=""
  d="$(dsn "$spec")" || return 1
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$WORK/home" TMPDIR="$WORK/tmp" "$@" "$WORK/bin/$side" "$cmd" "$d" >"$RUN_LOG" 2>&1 || st=$?
  redact <"$RUN_LOG" | grep -E '^(upgradeprobe|import|start|seed|\[migrate\])' | sed "s#^#  [$side $cmd $spec] #" || true
  DRIFT="$(grep -o '\[schema\] drift: [a-z0-9]*' "$RUN_LOG" | head -1 | sed 's/^\[schema\] drift: //' || true)"
  return $st
}

# drift_none ID LABEL: the last start logged "[schema] drift: none".
drift_none() {
  case "$DRIFT" in
    none) pass "$1" "$2: the start reports schema drift: none" ;;
    "") fail "$1" "$2: the start logged no schema drift report" ;;
    *) fail "$1" "$2: the start reports schema drift ($DRIFT); see [schema] drift lines" ;;
  esac
}

# schema DB FILE: the catalog of DB (pg_dump --schema-only), without comments and session settings.
schema() {
  pgc "$1" || return 1
  docker exec "$C_CTR" pg_dump --schema-only --no-owner --no-privileges -U "$C_USER" -d "$C_DB" >"$2.raw" || return 1
  grep -vE '^(--|SET |SELECT pg_catalog\.set_config|\\(un)?restrict )' "$2.raw" | sed '/^$/d' >"$2" || return 1
  rm -f "$2.raw"
  grep -q '^CREATE TABLE public\.schema_migrations' "$2" || { echo "  catalog of $1 has no schema_migrations" >&2; return 1; }
}

# nonempty FILE...: equal inputs only if both are non-empty files.
nonempty() { local f; for f in "$@"; do [ -s "$f" ] || { echo "  empty comparison input: ${f/#$WORK/<work>}" >&2; return 1; }; done; }

# same_schema A B WHAT: equal non-empty catalogs, else the differing statement lines (DDL, no data).
same_schema() {
  nonempty "$1" "$2" || return 1
  if cmp -s "$1" "$2"; then return 0; fi
  echo "  catalog differences ($3):" >&2
  diff "$1" "$2" | grep '^[<>]' | head -20 | sed 's/^/    /' >&2 || true
  return 1
}

# The start-time side effects of seedBuiltins (see the header), left out of the digest.
STARTUP_NOISE_COLUMNS="agents.updated_at"
STARTUP_NOISE_SEQUENCES="'agents_id_seq','agent_prompt_vars_id_seq','mcp_servers_id_seq'"
# The history tables (scope "history" of digest): what the probe wrote, compared around starts of the real server.
HISTORY_TABLES="'schema_migrations','tasks','explorations','exploration_nodes'"
HISTORY_SEQUENCES="'tasks_id_seq','explorations_id_seq','exploration_nodes_id_seq'"
# The tables the checks rely on: each must hold rows in a seeded database.
EXPECTED_TABLES="schema_migrations tasks agents asm_schedules asm_runs asm_run_artifacts asm_observations asm_assets asm_endpoints asm_legacy_imports asm_legacy_import_runs asm_run_coverage"

# digest DB FILE [history]: per base table "table NAME rows=N md5=H", ledger rows by version/name/checksum (not
# applied_at), sequences by last value. Content-free.
digest() {
  local spec="$1" out="$2" tf="true" sf="true"
  if [ "${3:-}" = history ]; then
    tf="(table_name LIKE 'asm\_%' OR table_name IN ($HISTORY_TABLES))"; sf="(sequencename LIKE 'asm\_%' OR sequencename IN ($HISTORY_SEQUENCES))"
  fi
  psqlc "$spec" >"$out" <<SQL || return 1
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
  FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND $tf
) c ORDER BY c.table_name
\\gexec
SELECT 'sequence ' || sequencename || ' last=' || coalesce(last_value::text, 'null') FROM pg_sequences
WHERE schemaname = 'public' AND sequencename NOT IN ($STARTUP_NOISE_SEQUENCES) AND $sf ORDER BY 1;
SQL
  grep -q '^table schema_migrations rows=[1-9]' "$out" || { echo "  digest of $spec has no ledger rows" >&2; return 1; }
}
# missing_rows FILE: the expected tables without rows in digest FILE (empty output: all present).
missing_rows() { local t; for t in $EXPECTED_TABLES; do grep -q "^table $t rows=[1-9]" "$1" || printf '%s ' "$t"; done; }
ledger() { psqlc "$1" -c "SELECT string_agg(version::text, ' ' ORDER BY version) FROM schema_migrations"; }
pending() { psqlc "$1" -c "SELECT coalesce(string_agg(s.name, ',' ORDER BY s.id), '') FROM asm_schedules s WHERE NOT EXISTS (SELECT 1 FROM asm_legacy_imports i WHERE i.schedule_id = s.id)"; }

# same A B WHAT: the non-empty digests are equal; else the differing names (never values).
same() {
  nonempty "$1" "$2" || return 1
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
  local spec="$1" i
  [ "${#newer[@]}" -gt 0 ] || return 1
  for ((i = ${#newer[@]} - 1; i >= 0; i--)); do
    psqlc "$spec" <"$WORK/head/db/testdata/upgrade/rollback-drop-${newer[i]}.sql" >/dev/null 2>"$WORK/rb.err" || { sed 's#^#    #' "$WORK/rb.err" >&2; return 1; }
  done
}

# ================= the real server =================
# srv_start SIDE BINDIR DB DATADIR [ENV...]: start cmd/artex of SIDE (tag|head) under env -i, with its binary in BINDIR
# (jwt.key lives there), on DATADIR and DB; wait for /api/health of this process. Log $SRV_LOG; drift report $DRIFT.
srv_start() {
  local side="$1" bindir="$2" spec="$3" datadir="$4" d ok=0; shift 4
  n=$((n + 1)); SRV_LOG="$WORK/log.$n"; DRIFT=""
  d="$(dsn "$spec")" || return 1
  mkdir -p "$bindir" "$datadir" || return 1
  [ -x "$bindir/artex" ] || cp "$WORK/bin/artex-$side" "$bindir/artex" || return 1
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$WORK/home" TMPDIR="$WORK/tmp" ARTEX_PG_DSN="$d" "$@" \
    "$bindir/artex" -addr "127.0.0.1:$HTTP_PORT" -proxy "127.0.0.1:$PROXY_PORT" -egress "" -data "$datadir" >"$SRV_LOG" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 1 240); do
    kill -0 "$SRV_PID" 2>/dev/null || break
    if curl -fsS --noproxy '*' -o /dev/null "http://127.0.0.1:$HTTP_PORT/api/health" 2>/dev/null; then ok=1; break; fi
    sleep 1
  done
  # the answer must come from this process, not from a listener that took the port meanwhile
  [ "$ok" -eq 1 ] && ! kill -0 "$SRV_PID" 2>/dev/null && ok=0
  redact <"$SRV_LOG" | grep -E '\[schema\] drift|\[migrate\] (applied|WARNING)|\[traffic\]|\[evidence\]|\[auth\] new JWT|panic|FATAL' \
    | sed -e "s#^#  [$side server $spec] #" || true
  DRIFT="$(grep -o '\[schema\] drift: [a-z0-9]*' "$SRV_LOG" | head -1 | sed 's/^\[schema\] drift: //' || true)"
  if [ "$ok" -ne 1 ]; then
    redact <"$SRV_LOG" | tail -5 | sed 's/^/  last log line: /' >&2
    srv_stop >/dev/null 2>&1 || true; return 1
  fi
}

# srv_stop: SIGTERM, wait at most 60 s; a server that does not exit is killed and the stop fails.
srv_stop() {
  [ -n "${SRV_PID:-}" ] || return 0
  local st=0
  kill -TERM "$SRV_PID" 2>/dev/null || true
  for _ in $(seq 1 60); do kill -0 "$SRV_PID" 2>/dev/null || break; sleep 1; done
  if kill -0 "$SRV_PID" 2>/dev/null; then kill -KILL "$SRV_PID" 2>/dev/null || true; st=1; fi
  wait "$SRV_PID" 2>/dev/null || true
  SRV_PID=""
  return $st
}
# stop_check ID WHAT: srv_stop, recorded under ID.
stop_check() { if srv_stop; then pass "$1" "$2 stopped on SIGTERM"; else fail "$1" "$2 did not stop within 60 s"; fi; }

# real_tag_server ID SRC LABEL [ENV...]: the real tag server on a copy of SRC (it seeds and logs into its database at
# every start), then the ledger and the history tables of the copy are compared with SRC. Sets RT_OK, RT_DIFF.
real_tag_server() {
  local id="$1" src="$2" copy="gate_srv_$((n + 1))"; shift 2
  RT_OK=0; RT_DRIFT=""; RT_LOG=/dev/null
  psqlc postgres -c "CREATE DATABASE $copy TEMPLATE $src" >/dev/null || return 1
  digest "$src" "$WORK/$copy.h0" history || return 1
  srv_start tag "$WORK/bin-$copy" "$copy" "$WORK/data-$copy" "$@" || return 1
  RT_LOG="$SRV_LOG"; RT_DRIFT="$DRIFT"
  srv_stop || return 1
  digest "$copy" "$WORK/$copy.h1" history || return 1
  info "  $id history tables compared: $(grep -c '^table ' "$WORK/$copy.h0") tables, $(grep -c '^sequence ' "$WORK/$copy.h0") sequences"
  same "$WORK/$copy.h0" "$WORK/$copy.h1" "$id real $FROM_TAG server" && RT_OK=1
  psqlc postgres -c "DROP DATABASE $copy" >/dev/null || return 1
}

# ================= database A =================
A=gate_a
run tag seed "$A" || die "seed with $FROM_TAG"
L0="$(ledger $A)"; digest $A "$WORK/A0"; schema $A "$WORK/S_A0"
m="$(missing_rows "$WORK/A0")"; [ -z "$m" ] && pass A0 "the seeded $FROM_TAG history holds rows in: $EXPECTED_TABLES" || fail A0 "the seeded history has no rows in: $m"
[ "${L0##* }" = "$((10#$tag_last))" ] && pass A1 "the $FROM_TAG start leaves the ledger at $tag_last" || fail A1 "ledger after the $FROM_TAG start ends at ${L0##* }, want $tag_last"

if run head start "$A"; then
  drift_none A2c "the HEAD start on the $FROM_TAG database"
  L1="$(ledger $A)"; digest $A "$WORK/A1"; schema $A "$WORK/S_A1"
  want="$L0"; for v in "${newer[@]}"; do want="$want $((10#$v))"; done
  [ "$L1" = "$want" ] && pass A2a "the start of HEAD applies exactly ${newer[*]:-nothing}" || fail A2a "ledger after the HEAD start: [$L1], want [$want]"
  # existing tables and sequences: identical except the ledger, which gains the rows of the newer migrations
  grep -v '^table schema_migrations ' "$WORK/A0" >"$WORK/A0.ex"
  restrict "$WORK/A0" "$WORK/A1" | grep -v '^table schema_migrations ' >"$WORK/A1.ex" || true
  if same "$WORK/A0.ex" "$WORK/A1.ex" "existing tables"; then
    pass A2b "no row of an existing table and no sequence changed"
  else
    fail A2b "the HEAD start changed rows of existing tables (above)"
  fi
  awk 'NR==FNR{k[$1" "$2]=1;next} !(($1" "$2) in k)' "$WORK/A0" "$WORK/A1" | sed 's/ md5=.*//; s/^/  new: /'
else
  fail A2a "the start of HEAD on the $FROM_TAG database failed"; fail A2b "no upgrade"; fail A2c "no upgrade"
  : >"$WORK/A1"
fi

if run head start "$A"; then
  drift_none A3.drift "the second HEAD start"
  digest $A "$WORK/A2"
  same "$WORK/A1" "$WORK/A2" "second HEAD start" && pass A3 "a second HEAD start changes nothing" || fail A3 "a second HEAD start changed the database"
else
  fail A3 "the second HEAD start failed"; digest $A "$WORK/A2"
fi

if [ "${#newer[@]}" -gt 0 ]; then
  if run tag start "$A"; then
    fail A4 "the $FROM_TAG start accepted a database with migrations it does not know, without ARTEX_SCHEMA_ALLOW_NEWER"
  else
    digest $A "$WORK/A3"
    if ! grep -qF 'is applied in the database but missing from this binary' "$RUN_LOG"; then
      fail A4 "the $FROM_TAG start failed, but not with the documented refusal (\"... missing from this binary\")"
    elif same "$WORK/A2" "$WORK/A3" "refused start"; then
      pass A4 "the $FROM_TAG start refuses the upgraded database (\"missing from this binary\") and writes nothing"
    else
      fail A4 "the refused $FROM_TAG start changed the database"
    fi
  fi
  if run tag start "$A" ARTEX_SCHEMA_ALLOW_NEWER="$head_last"; then
    digest $A "$WORK/A4"
    same "$WORK/A2" "$WORK/A4" "override start" && pass A5 "the $FROM_TAG start with ARTEX_SCHEMA_ALLOW_NEWER=$head_last changes nothing" || fail A5 "the $FROM_TAG start with the override changed the database"
  else
    fail A5 "the $FROM_TAG start with ARTEX_SCHEMA_ALLOW_NEWER=$head_last failed"
  fi
  if run head start "$A"; then drift_none A5b "the HEAD start after the override start"; else fail A5b "the HEAD start after the override start failed"; fi
  if real_tag_server A5c "$A" ARTEX_SCHEMA_ALLOW_NEWER="$head_last"; then
    if [ "$RT_OK" -eq 1 ] && grep -qF "[migrate] WARNING: ARTEX_SCHEMA_ALLOW_NEWER=$head_last" "$RT_LOG"; then
      pass A5c "the real $FROM_TAG server with ARTEX_SCHEMA_ALLOW_NEWER=$head_last serves, warns, and keeps the ledger and every history row (drift report: $RT_DRIFT, the newer objects are extra)"
    else
      fail A5c "the real $FROM_TAG server with the override changed the history tables or logged no override warning"
    fi
  else
    fail A5c "the real $FROM_TAG server with ARTEX_SCHEMA_ALLOW_NEWER=$head_last did not start, serve or stop on the upgraded database"
  fi
else
  for id in A4 A5 A5b A5c; do notrun "$id" "the target has no migration newer than $tag_last"; done
fi

if rollback "$A"; then
  digest $A "$WORK/A5"; schema $A "$WORK/S_A5"
  same "$WORK/A0" "$WORK/A5" "rollback" && pass A6a "the rollback recipes give back the $FROM_TAG ledger and every row and sequence" || fail A6a "the rows after the rollback differ from the $FROM_TAG database"
  same_schema "$WORK/S_A0" "$WORK/S_A5" "rollback" && pass A6b "the rollback recipes give back the $FROM_TAG catalog exactly" || fail A6b "the catalog after the rollback differs from the $FROM_TAG catalog"
else
  fail A6a "a rollback recipe refused or failed"; fail A6b "no rollback"
  digest $A "$WORK/A5" || true
fi
if run tag start "$A"; then
  drift_none A7b "the $FROM_TAG start on the rolled-back database"
  digest $A "$WORK/A6"
  same "$WORK/A5" "$WORK/A6" "$FROM_TAG start after rollback" && pass A7 "the $FROM_TAG start on the rolled-back database succeeds and changes nothing" || fail A7 "the $FROM_TAG start after the rollback changed the database"
else
  fail A7 "the $FROM_TAG start on the rolled-back database failed"; fail A7b "no start"
fi
if real_tag_server A7c "$A"; then
  if [ "$RT_OK" -eq 1 ] && [ "$RT_DRIFT" = none ]; then
    pass A7c "the real $FROM_TAG server on the rolled-back database serves, reports drift: none, and keeps the ledger and every history row"
  else
    fail A7c "the real $FROM_TAG server on the rolled-back database: drift [$RT_DRIFT], history unchanged: $RT_OK"
  fi
else
  fail A7c "the real $FROM_TAG server did not start, serve or stop on the rolled-back database"
fi
if run head start "$A"; then
  drift_none A8.drift "the re-upgrade start"
  digest $A "$WORK/A7"; schema $A "$WORK/S_A7"
  same "$WORK/A1" "$WORK/A7" "re-upgrade" && pass A8a "the re-upgrade gives back the upgraded rows" || fail A8a "the re-upgraded database differs from the first upgrade"
  same_schema "$WORK/S_A1" "$WORK/S_A7" "re-upgrade" && pass A8c "the re-upgrade gives back the upgraded catalog" || fail A8c "the re-upgraded catalog differs from the first upgrade"
  if run head start "$A"; then
    drift_none A8.drift "the start after the re-upgrade"
    digest $A "$WORK/A8"
    same "$WORK/A7" "$WORK/A8" "start after re-upgrade" && pass A8b "a further HEAD start changes nothing" || fail A8b "a further HEAD start changed the database"
  else
    fail A8b "the further HEAD start after the re-upgrade failed"
  fi
else
  fail A8a "the re-upgrade start failed"; fail A8b "no re-upgrade"; fail A8c "no re-upgrade"
fi

# ================= database B =================
B=gate_b
run tag seed "$B" || die "seed of B with $FROM_TAG"
run tag seed-pending "$B" || die "seed-pending of B with $FROM_TAG"
P0="$(pending $B)"
[ "$P0" = "upg-pending,upg-truncated-pending" ] && pass B0 "before the HEAD start, pending [$P0]" || fail B0 "before the HEAD start, pending [$P0], want [upg-pending,upg-truncated-pending]"
if run head start "$B"; then
  drift_none B1.drift "the HEAD start on B"
  P1="$(pending $B)"; digest $B "$WORK/B1"
  imp=$(grep -c 'import schedule=[0-9]* imported runs=[1-9]' "$RUN_LOG" || true)
  ref=$(grep -c 'import schedule=[0-9]* refused' "$RUN_LOG" || true)
  if [ "$P1" = "upg-truncated-pending" ] && [ "$imp" -eq 1 ] && [ "$ref" -eq 1 ]; then
    pass B1a "HEAD imports the complete pending schedule and refuses the truncated one, which stays pending"
  else
    fail B1a "HEAD start on B: pending [$P1], imported $imp, refused $ref; want pending [upg-truncated-pending], 1 and 1"
  fi
  if run head start "$B"; then
    drift_none B1.drift "the second HEAD start on B"
    digest $B "$WORK/B2"
    ref2=$(grep -c 'import schedule=[0-9]* refused' "$RUN_LOG" || true)
    { same "$WORK/B1" "$WORK/B2" "second start of B" && [ "$ref2" -eq 1 ]; } && pass B1b "a second HEAD start refuses it again and changes nothing" || fail B1b "second HEAD start on B (refused $ref2, want 1) or the database changed"
  else
    fail B1b "the second HEAD start on B failed (an import that fails other than by a refusal fails the start)"
  fi
else
  fail B1a "the HEAD start on B failed (an import that fails other than by a refusal fails the start)"; fail B1b "no first start"
fi
if rollback "$B" && run tag start "$B"; then
  info "B2 after the rollback, the $FROM_TAG start leaves pending [$(pending $B)] (HEAD left [upg-truncated-pending])"
  if run head start "$B"; then
    drift_none B2.drift "the re-upgrade start of B"
    digest $B "$WORK/B3"
    if run head start "$B"; then
      drift_none B2.drift "the start after the re-upgrade of B"
      digest $B "$WORK/B4"
      info "B2 after the re-upgrade: pending [$(pending $B)]"
      same "$WORK/B3" "$WORK/B4" "start after re-upgrade of B" && pass B2 "the re-upgrade of B starts and a further start changes nothing" || fail B2 "a further HEAD start on B changed the database"
    else
      fail B2 "the further HEAD start on B failed"
    fi
  else
    fail B2 "the re-upgrade start of B failed"
  fi
else
  fail B2 "rollback of B or the $FROM_TAG start after it failed"
fi

# ================= database C: restore drill into a second container =================
C=gate_c
mkdir -p "$WORK/shim" "$WORK/backups"
REAL_DOCKER="$(command -v docker)"
# docker compose exec [-T] [-e NAME]... postgres CMD... -> docker exec -i [-e NAME]... $GATE_PG_CONTAINER CMD...
cat >"$WORK/shim/docker" <<SHIM
#!/usr/bin/env bash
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
  [ -n "\${GATE_PG_CONTAINER:-}" ] || { echo "shim: GATE_PG_CONTAINER is not set" >&2; exit 2; }
  exec "$REAL_DOCKER" exec -i "\${envs[@]}" "\$GATE_PG_CONTAINER" "\$@"
fi
echo "shim: only 'docker compose exec ... postgres' is mapped: \$*" >&2; exit 2
SHIM
chmod +x "$WORK/shim/docker"
# opsenv DB CMD...: CMD under env -i with an operator's environment for DB's container (.env variables, the shim).
opsenv() {
  local spec="$1"; shift; pgc "$spec" || return 1
  env -i PATH="$WORK/shim:/usr/local/bin:/usr/bin:/bin" HOME="$HOME" ${DOCKER_HOST:+DOCKER_HOST="$DOCKER_HOST"} \
    ${DOCKER_CONTEXT:+DOCKER_CONTEXT="$DOCKER_CONTEXT"} ${DOCKER_CONFIG:+DOCKER_CONFIG="$DOCKER_CONFIG"} \
    GATE_PG_CONTAINER="$C_CTR" POSTGRES_USER="$C_USER" POSTGRES_DB="$C_DB" POSTGRES_PASSWORD="$C_PASS" "$@"
}
# backup SCRIPT DB OUTDIR LOG [ARGS...]: scripts/backup.sh as the operator runs it.
backup() {
  local script="$1" spec="$2" out="$3" log="$4"; shift 4
  if ! opsenv "$spec" bash "$script" "$@" --keep 1 --output-dir "$out" >"$log" 2>&1; then
    redact <"$log" | sed 's/^/  backup: /' >&2; return 1
  fi
}

# readme_restore DUMP DB LOG: the restore of the target README into DB: DB exists empty first (what the init of a fresh
# container creates from POSTGRES_DB), then the README's dropdb/createdb (or, without them in the README, a drop and
# create of the same name: docs/schema-upgrade.md "Restores"), then the README's restore command, as written, run in an
# installation directory whose backups/ holds DUMP.
readme_restore() {
  local dump="$1" spec="$2" log="$3" ts rdir st=0 pf="" db cl
  : >"$log"
  [ -n "$README_RESTORE" ] || { echo "  no known README restore command (P4)" >"$log"; return 1; }
  [[ "$spec" == *@* ]] || return 1   # never restore into the source container
  pgc "$spec" || return 1
  db="$C_DB"; cl="${spec##*@}"
  ts="$(basename "$dump" | sed -n 's/^artex-db-\(.*\)\.sql\.gz$/\1/p')"; [ -n "$ts" ] || return 1
  n=$((n + 1)); rdir="$WORK/restore.$n"; mkdir -p "$rdir/backups" || return 1
  ln -s "$dump" "$rdir/backups/$(basename "$dump")" || return 1
  if [ "$(psqlc "postgres@$cl" -c "SELECT count(*) FROM pg_database WHERE datname = '$db'")" = 0 ]; then
    psqlc "postgres@$cl" -c "CREATE DATABASE $db" >/dev/null || return 1
  fi
  if [ "$README_DROPCREATE" = 1 ]; then
    (cd "$rdir" && opsenv "$spec" bash -c "$KNOWN_DROPDB && $KNOWN_CREATEDB") >"$log" 2>&1 || return 1
  else
    psqlc "postgres@$cl" -c "DROP DATABASE $db" -c "CREATE DATABASE $db" >/dev/null || return 1
  fi
  [ "$README_PIPEFAIL" = 1 ] && pf="set -o pipefail; "
  (cd "$rdir" && opsenv "$spec" bash -c "$pf${README_RESTORE//<timestamp>/$ts}") >>"$log" 2>&1 || st=$?
  if [ "$st" -ne 0 ] || grep -q 'ERROR' "$log"; then
    echo "  restore of $(basename "$dump") into $spec: exit $st, $(grep -c 'ERROR' "$log" || true) ERROR line(s); first: $(grep -m1 'ERROR' "$log" | redact | cut -c1-160)" >&2
    return 1
  fi
}

run tag seed "$C" || die "seed of C with $FROM_TAG"
run tag seed-pending "$C" || die "seed-pending of C with $FROM_TAG"
run tag start "$C" || die "the $FROM_TAG start of C"   # a running v0.8.9m installation has imported what it can
digest $C "$WORK/C0"; schema $C "$WORK/S_C0"
m="$(missing_rows "$WORK/C0")"; [ -z "$m" ] && pass C0 "the $FROM_TAG database to back up holds rows in every expected table" || fail C0 "the database to back up has no rows in: $m"
dump=""
if backup "$WORK/head/scripts/backup.sh" "$C" "$WORK/backups" "$WORK/backup-c.log" \
   && dump="$(ls "$WORK"/backups/artex-db-*.sql.gz 2>/dev/null | head -1)" && [ -n "$dump" ] && gzip -t "$dump"; then
  pass C1 "the target's scripts/backup.sh wrote a valid dump of the $FROM_TAG database ($(stat -c %s "$dump") bytes; $(gunzip -c "$dump" | grep -c ' OWNER TO ' || true) OWNER TO statements)"
  c1b=0
  if run head start "$C"; then drift_none C1b "the target upgrades the source database"; else fail C1b "the target start on the source database failed"; c1b=1; fi
  if run head start "$C"; then drift_none C1b "the second target start on the source database"; else fail C1b "the second target start on the source database failed"; c1b=1; fi
  [ "$c1b" -eq 0 ] && info "C the source database is now upgraded (ledger ends $(ledger "$C" | awk '{print $NF}'))"
  CR="$C@r"
  if readme_restore "$dump" "$CR" "$WORK/restore-c.log"; then
    digest "$CR" "$WORK/C1"; schema "$CR" "$WORK/S_C1"
    same_schema "$WORK/S_C0" "$WORK/S_C1" "restored vs $FROM_TAG" && pass C2b "the restored catalog (second container) equals the $FROM_TAG catalog" || fail C2b "the restored catalog differs from the $FROM_TAG catalog"
    same "$WORK/C0" "$WORK/C1" "restored vs $FROM_TAG" && pass C2 "the restored database (second container) equals the $FROM_TAG database (ledger $(ledger "$CR" | awk '{print $NF}'))" || fail C2 "the restored database differs from the $FROM_TAG database"
    if run tag start "$CR"; then
      drift_none C3b "the $FROM_TAG start on the restored database"
      digest "$CR" "$WORK/C2"
      same "$WORK/C1" "$WORK/C2" "$FROM_TAG start on restored" && pass C3 "the $FROM_TAG start on the restored database succeeds and changes nothing" || fail C3 "the $FROM_TAG start changed the restored database"
    else
      fail C3 "the $FROM_TAG start on the restored database failed"; fail C3b "no start"
    fi
    if run head start "$CR"; then
      drift_none C4.drift "the re-upgrade of the restored database"
      digest "$CR" "$WORK/C3"
      if run head start "$CR"; then
        drift_none C4.drift "the start after the re-upgrade of the restored database"
        digest "$CR" "$WORK/C4"
        same "$WORK/C3" "$WORK/C4" "start after re-upgrade of restored" && pass C4 "the restored database upgrades again and a further start changes nothing" || fail C4 "a further start changed the re-upgraded restored database"
      else
        fail C4 "the further start on the re-upgraded restored database failed"
      fi
    else
      fail C4 "the start of HEAD on the restored database failed"
    fi
  else
    fail C2 "the README restore into the second container failed"; fail C2b "no restore"
  fi
  # C5 (INFO): the same restore on a cluster whose superuser has another name (a new host with another .env).
  if [ -z "$README_RESTORE" ]; then
    info "C5 NOT_RUN: no known README restore command (P4)"
  elif start_pg "$CONTAINER_X" "$PG_PORT_X" "$PG_USER_X" "$PG_PASS_X" "$C"; then
    if readme_restore "$dump" "$C@x" "$WORK/restore-x.log" 2>/dev/null; then
      info "C5 the restore into a container whose POSTGRES_USER differs ($PG_USER_X) succeeds"
    else
      info "C5 FINDING: the restore into a container whose POSTGRES_USER differs ($PG_USER_X, not $PG_USER) fails: $(grep -c 'ERROR' "$WORK/restore-x.log" || true) ERROR line(s), first: $(grep -m1 'ERROR' "$WORK/restore-x.log" | redact | sed 's/^.*ERROR/ERROR/' | cut -c1-120). The dump of scripts/backup.sh keeps ownership (OWNER TO $PG_USER); restoring it needs a role of that name"
    fi
    docker rm -f -v "$CONTAINER_X" >/dev/null 2>&1 || true
  else
    info "C5 NOT_RUN: the third container did not start"
  fi
else
  [ -f "$WORK/backup-c.log" ] && redact <"$WORK/backup-c.log" | sed 's/^/  /' >&2
  fail C1 "the target's scripts/backup.sh did not write a valid dump"
fi

# ================= scenario D: data-volume restore drill =================
# The real servers run against one installation directory $INST = {scripts/backup.sh, data/}, the layout
# scripts/backup.sh archives (it cds to its parent and tars "data"). Each start uses a fresh binary directory: jwt.key
# lives there (config.BaseDir()), not in data/, so a fresh directory is what a recreated container is. The servers
# listen on loopback only; the only HTTP they carry is the gate's own synthetic requests to a loopback origin.
D=gate_d
DR="$D@r"
INST="$WORK/inst"
SENT_USER="gate-sentinel-user"
SENT_PASS="synthetic-proxy-credential-not-a-secret"
GATE_SENTINEL_B64="$(printf '%s:%s' "$SENT_USER" "$SENT_PASS" | base64 -w0)"
export GATE_SENTINEL_B64

# proxied PATH: one GET of the loopback origin through the recording proxy, with the synthetic proxy credential (the
# Proxy-Authorization header a client of the proxy sends; v0.8.9m stored it, #656). Prints the HTTP status.
proxied() {
  curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -x "http://127.0.0.1:$PROXY_PORT" --proxy-user "$SENT_USER:$SENT_PASS" \
    "http://127.0.0.1:$ORIGIN_PORT/$1" 2>/dev/null || echo 000
}

# trafficstat: the traffic index of $INST/data, read from a copy (index.sqlite and its WAL) so the tree is not touched.
# Counts only: integrity, user_version, exchanges, blob refs, request heads holding the sentinel and full-text index hits
# on a substring of it. Never content. Fails unless the output has the expected form.
cat >"$WORK/trafficstat.py" <<'PY'
import os, shutil, sqlite3, sys
src, tmp = sys.argv[1], sys.argv[2]
os.makedirs(tmp, exist_ok=True)
for suf in ("", "-wal"):
    if os.path.exists(src + suf):
        shutil.copyfile(src + suf, os.path.join(tmp, "index.sqlite" + suf))
c = sqlite3.connect(os.path.join(tmp, "index.sqlite"))
s = os.environ["GATE_SENTINEL_B64"]
one = lambda q, *a: c.execute(q, a).fetchone()[0]
try:
    fts = one("SELECT count(*) FROM ex_fts WHERE ex_fts MATCH ?", '"' + s[4:20] + '"')
except sqlite3.Error:
    fts = "n/a"
print("integrity=%s user_version=%s exchanges=%s blob_refs=%s sentinel_heads=%s sentinel_fts=%s" % (
    one("PRAGMA integrity_check"), one("PRAGMA user_version"), one("SELECT count(*) FROM exchanges"),
    one("SELECT count(*) FROM blob_refs"), one("SELECT count(*) FROM exchange_bodies WHERE instr(req_head, ?) > 0", s), fts))
PY
trafficstat() {
  local out st=0
  n=$((n + 1))
  out="$(python3 -I "$WORK/trafficstat.py" "$INST/data/traffic/_index/index.sqlite" "$WORK/sq.$n" 2>"$WORK/sq.$n.err")" || st=$?
  rm -rf "$WORK/sq.$n"
  if [ "$st" -ne 0 ] || ! [[ "$out" =~ ^integrity=[a-z]+\ user_version=[0-9]+\ exchanges=[0-9]+\ blob_refs=[0-9]+\ sentinel_heads=[0-9]+\ sentinel_fts=([0-9]+|n/a)$ ]]; then
    echo "trafficstat-failed exit=$st $(tail -1 "$WORK/sq.$n.err" | redact | cut -c1-120)"; return 1
  fi
  echo "$out"
}
field() { sed -n "s/.*\b$1=\([^ ]*\).*/\1/p" <<<"$2"; }
ge1() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ]; }
eqn() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" = "$2" ]; }

# manifest DIR FILE: every entry of DIR with type, mode, size, path (symlink target), and the sha256 of every file.
manifest() {
  [ -d "$1" ] || return 1
  (cd "$1" && find . -mindepth 1 \( -type f -printf 'f %m %s %p\n' -o -type d -printf 'd %m - %p\n' -o -printf '%y %m - %p -> %l\n' \)) >"$2.l" || return 1
  (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum) >"$2.s" || return 1
  { LC_ALL=C sort -k4 "$2.l" && sed 's/^/sha256 /' "$2.s"; } >"$2" || return 1
  rm -f "$2.l" "$2.s"
  grep -q '^sha256 .* \./traffic/_index/index\.sqlite$' "$2" || { echo "  manifest of ${1/#$WORK/<work>} has no traffic index" >&2; return 1; }
}
# same_tree A B WHAT: equal non-empty manifests; else the paths that differ (never content).
same_tree() {
  nonempty "$1" "$2" || return 1
  if cmp -s "$1" "$2"; then return 0; fi
  echo "  data directory differences ($3):" >&2
  diff "$1" "$2" | grep '^[<>]' | awk '{print $1, $NF}' | sort -u -k2 | head -30 | sed 's/^/    /' >&2 || true
  return 1
}
# tree_changes A B: INFO lines with the paths added, removed or changed from manifest A to B.
tree_changes() {
  local a b
  a="$(awk '$1=="sha256"{print $3}' "$1" | sort)"; b="$(awk '$1=="sha256"{print $3}' "$2" | sort)"
  info "  data/ files added: $(comm -13 <(echo "$a") <(echo "$b") | grep -c . || true), removed: $(comm -23 <(echo "$a") <(echo "$b") | grep -c . || true), changed: $(join -1 1 -2 1 <(awk '$1=="sha256"{print $3, $2}' "$1" | sort) <(awk '$1=="sha256"{print $3, $2}' "$2" | sort) | awk '$2!=$3' | grep -c . || true)"
  { comm -13 <(echo "$a") <(echo "$b") | sed 's/^/added /'; comm -23 <(echo "$a") <(echo "$b") | sed 's/^/removed /'
    join -1 1 -2 1 <(awk '$1=="sha256"{print $3, $2}' "$1" | sort) <(awk '$1=="sha256"{print $3, $2}' "$2" | sort) | awk '$2!=$3{print "changed", $1}'; } \
    | grep -v '/\.skills-snapshot/' | head -20 | sed 's/^/  /' || true
}

# backup_running OUTDIR PREFIX: scripts/backup.sh --with-data of $INST while the server runs idle; digests and
# manifests before and after (PREFIX.db0/.db1/.m0/.m1) show that nothing changed during it.
backup_running() {
  digest "$D" "$WORK/$2.db0" || return 1
  manifest "$INST/data" "$WORK/$2.m0" || return 1
  backup "$INST/scripts/backup.sh" "$D" "$1" "$WORK/$2.log" --with-data || return 1
  digest "$D" "$WORK/$2.db1" || return 1
  manifest "$INST/data" "$WORK/$2.m1" || return 1
}

# restore_data ARCHIVE: the data/ restore: the current data/ is moved aside (the archive is extracted into an empty
# place, so nothing the upgrade wrote survives), then the archive is extracted at the installation root.
restore_data() {
  local aside="$WORK/data.aside.$((++n))"
  [ -s "$1" ] || return 1
  mv "$INST/data" "$aside" || return 1
  (cd "$INST" && tar -xzf "$1") || return 1
  [ -d "$INST/data" ] || return 1
}

# ---- D3e: the #772 findings without a graph node in the target's task view ----
# The task view of #783 (db.TaskFindingsWithoutNode) is what lists them; D3E_FIX_COMMIT is its merge on main. A target
# that contains that commit must have it (D3e never NOT_RUN there). The fix needs no migration: D3e fails if the upgrade
# applied one newer than D3E_MAX_MIGRATION.
D3E_FIX_COMMIT=f3ba1b395e67e35fa2d1fa68bfc78e380832be03
D3E_MAX_MIGRATION=5026
D3E_FINDINGS=205
D3E_TRIAGED=6
F_TASK=""

# d3e_snapshot DB PREFIX: the findings of $F_TASK (PREFIX.json, the fields the task view shows, by id), the ids of every
# asm_runs row (PREFIX.runs), the count and newest id of findings (PREFIX.fmax), and the full rows (every column a rescan
# or a reused run would change, as v0.8.9m has them) of the runs that were not running before the upgrade
# (PREFIX.runrows; their ids are fixed by the pre-upgrade snapshot in F0.ended). A run still running before the upgrade
# may be finished by the target's start (asmRecoverInterrupted); an ended run must not change. Content stays in $WORK.
d3e_snapshot() {
  [ -n "$F_TASK" ] || return 1
  if [ ! -e "$WORK/F0.ended" ]; then
    psqlc "$1" -c "SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM asm_runs WHERE status <> 'running'" >"$WORK/F0.ended" || return 1
  fi
  psqlc "$1" -c "SELECT coalesce(json_agg(json_build_object('id', r.id, 'schedule_id', r.schedule_id, 'task_id', r.task_id,
      'conversation_id', r.conversation_id, 'status', r.status, 'started_at', r.started_at, 'finished_at', r.finished_at,
      'window_end', r.window_end, 'complete', r.complete, 'owned_prefixes', r.owned_prefixes, 'counters', r.counters,
      'stop_reason', r.stop_reason, 'out_of_window', r.out_of_window, 'out_of_window_by', r.out_of_window_by) ORDER BY r.id), '[]')
      FROM asm_runs r WHERE r.id = ANY (string_to_array(nullif('$(cat "$WORK/F0.ended")', ''), ',')::bigint[])" >"$2.runrows" || return 1
  psqlc "$1" -c "SELECT coalesce(json_agg(json_build_object('id', f.id, 'task_id', f.task_id, 'node_id', f.node_id,
      'vulnclass', f.vulnclass, 'name', f.name, 'severity', f.severity, 'status', f.status, 'summary', f.summary,
      'evidence', f.evidence, 'ticket_id', f.ticket_id) ORDER BY f.id), '[]') FROM findings f WHERE f.task_id = $F_TASK" >"$2.json" || return 1
  psqlc "$1" -c "SELECT coalesce(string_agg(id::text, ',' ORDER BY id), '') FROM asm_runs" >"$2.runs" || return 1
  psqlc "$1" -c "SELECT count(*) || ' ' || coalesce(max(id), 0) FROM findings" >"$2.fmax" || return 1
}

# The client of D3e: logs in with the setup token of the server log (POST /api/auth/init, a random password), then pages
# the task view. argv: port task snapshot.json server.log; nothing secret on argv or stdout, no row content printed.
# Exit 0 PASS, 1 FAIL, 3 the target answered the bare array of a task view before #783.
D3E_CLIENT='import json, re, secrets, sys, time, urllib.error, urllib.parse, urllib.request
port, task, snap_path, log_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
want_total, want_triaged, limit = int(sys.argv[5]), int(sys.argv[6]), 90
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
base = "http://127.0.0.1:%s" % port
def call(method, path, body=None, token=None):
    req = urllib.request.Request(base + path, method=method, data=None if body is None else json.dumps(body).encode())
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with op.open(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
def fail(msg, code=1):
    print("D3e: " + msg)
    sys.exit(code)
snap = json.load(open(snap_path))
if len(snap) != want_total or sum(1 for f in snap if f["status"] != "pending") != want_triaged or any(f["node_id"] is not None for f in snap):
    fail("precondition: the pre-upgrade database holds %d findings of task %s (%d triaged), want %d node-less (%d triaged)"
         % (len(snap), task, sum(1 for f in snap if f["status"] != "pending"), want_total, want_triaged))
m = re.findall(r"Setup token for the /setup page: ([0-9a-f]+)", open(log_path, errors="replace").read())
if not m:
    fail("the target server logged no setup token (an administrator exists?)")
st, body = call("POST", "/api/auth/init", {"password": "gate-" + secrets.token_hex(16), "setup_token": m[-1]})
if st != 200:
    fail("POST /api/auth/init answered %d" % st)
token = json.loads(body).get("token") or fail("POST /api/auth/init returned no token")
q = "/api/exploration/findings?" + urllib.parse.urlencode({"task": task, "paged": "1", "limit": str(limit)})
first = None
for _ in range(30):  # the server loads its tasks at start; an unknown task answers an empty page without a version
    st, body = call("GET", q, token=token)
    if st != 200:
        fail("GET the task view answered %d" % st)
    first = json.loads(body)
    if isinstance(first, list):
        fail("the task view answered a bare array (no paged response: a target without #783)", 3)
    if first.get("nodeless_version"):
        break
    time.sleep(1)
pages, seen, bad, cursor, page = 0, {}, [], None, first
snapmap = {str(f["id"]): f for f in snap}
version = page.get("nodeless_version") or fail("no nodeless_version in the paged response (task not resolved?)")
while True:
    pages += 1
    if page.get("nodeless_version") != version:
        bad.append("the snapshot version changed between pages %d and %d" % (pages - 1, pages))
    if page.get("nodeless_total") != want_total or page.get("own_nodeless_total") != want_total:
        bad.append("page %d: nodeless_total=%s own_nodeless_total=%s, want %d" % (pages, page.get("nodeless_total"), page.get("own_nodeless_total"), want_total))
    for it in page.get("items") or []:
        fid = str(it.get("finding_id", ""))
        if it.get("id") != "f" + fid or fid not in snapmap:
            bad.append("item %s (finding %s) is not one of the seeded findings without a node" % (it.get("id"), fid)); continue
        seen[fid] = seen.get(fid, 0) + 1
        f = snapmap[fid]
        if it.get("task_id") != str(task) or it.get("inherited") or it.get("source_task_id"):
            bad.append("finding %s: task_id/inherited/source_task_id" % fid)
        for k in ("vulnclass", "name", "severity", "status", "summary", "evidence", "ticket_id"):
            want = f[k] or ("pending" if k == "status" else "")  # findingFromDB shows an empty status as pending
            if (it.get(k) or "") != want:
                bad.append("finding %s: field %s differs" % (fid, k))
    cursor = page.get("next_cursor")
    if not cursor:
        break
    if pages > want_total // limit + 2:
        bad.append("more pages than %d findings need" % want_total); break
    st, body = call("GET", q + "&" + urllib.parse.urlencode({"cursor": cursor}), token=token)
    if st != 200:
        fail("GET page %d answered %d" % (pages + 1, st))
    page = json.loads(body)
dups = sorted(k for k, v in seen.items() if v > 1)
missing = sorted(set(snapmap) - set(seen), key=int)
if dups:
    bad.append("listed more than once: %s" % ",".join(dups[:20]))
if missing:
    bad.append("%d finding(s) not listed, e.g. %s" % (len(missing), ",".join(missing[:20])))
if bad:
    for b in bad[:30]:
        print("D3e: " + b)
    sys.exit(1)
triaged = sum(1 for f in snap if f["status"] != "pending")
print("D3e: %d pages (limit %d), %d findings each listed once, %d triaged, version %s" % (pages, limit, len(seen), triaged, version))
'

# check_d3e: run while the target server of D3a serves the upgraded installation.
check_d3e() {
  local has=0 anc=0 out rc=0 mx
  grep -q '^func (d \*DB) TaskFindingsWithoutNode(' "$WORK/head/db/findings.go" 2>/dev/null && has=1
  git merge-base --is-ancestor "$D3E_FIX_COMMIT" "$HEAD_SHA" 2>/dev/null && anc=1
  if [ "$has" -eq 0 ]; then
    if [ "$anc" -eq 1 ]; then fail D3e "the target contains ${D3E_FIX_COMMIT:0:12} (#783) but has no db.TaskFindingsWithoutNode"
    else notrun D3e "the target has no task view of findings without a node (db.TaskFindingsWithoutNode, #783)"; fi
    return
  fi
  [ -s "$WORK/F0.json" ] && [ -s "$WORK/F0.runs" ] && [ -s "$WORK/F0.fmax" ] && [ -s "$WORK/F0.runrows" ] || { fail D3e "no pre-upgrade snapshot of the seeded findings"; return; }
  printf '%s' "$D3E_CLIENT" >"$WORK/d3e.py"
  out="$(python3 -I "$WORK/d3e.py" "$HTTP_PORT" "$F_TASK" "$WORK/F0.json" "$SRV_LOG" "$D3E_FINDINGS" "$D3E_TRIAGED" 2>&1)" || rc=$?
  sed 's/^/  /' <<<"$out"
  [ "$rc" -eq 0 ] || { fail D3e "the task view of the upgraded installation does not list the v0.8.9m findings without a node as they were (exit $rc, above)"; return; }
  d3e_snapshot "$D" "$WORK/F1" || { fail D3e "no post-upgrade snapshot"; return; }
  cmp -s "$WORK/F0.json" "$WORK/F1.json" || { fail D3e "the findings rows of task $F_TASK in the database differ from the pre-upgrade snapshot"; return; }
  cmp -s "$WORK/F0.fmax" "$WORK/F1.fmax" || { fail D3e "findings were added after the upgrade (count/newest id $(cat "$WORK/F0.fmax") -> $(cat "$WORK/F1.fmax"))"; return; }
  cmp -s "$WORK/F0.runs" "$WORK/F1.runs" || { fail D3e "the set of ASM runs changed after the upgrade (a rescan or a new run)"; return; }
  cmp -s "$WORK/F0.runrows" "$WORK/F1.runrows" || { fail D3e "an ASM run that had ended before the upgrade changed (status, times, counters, task or stop reason: a rescan into an existing run)"; return; }
  grep -q '"task_id" : '"$F_TASK"'[,}]' "$WORK/F0.runrows" || { fail D3e "precondition: the run of task $F_TASK is not among the ended runs compared"; return; }
  mx="$(psqlc "$D" -c "SELECT max(version) FROM schema_migrations")"
  [[ "$mx" =~ ^[0-9]+$ ]] && [ "$mx" -le "$D3E_MAX_MIGRATION" ] || { fail D3e "the upgrade applied migration $mx, newer than $D3E_MAX_MIGRATION (the #772 fix needs none)"; return; }
  pass D3e "the target's task view lists the $D3E_FINDINGS findings without a node of the v0.8.9m ASM run task once each, unchanged ($D3E_TRIAGED triaged); no finding, ASM run or migration after $D3E_MAX_MIGRATION was added, and no ended run changed"
}

scenario_d() {
  mkdir -p "$INST/scripts" "$INST/data" "$WORK/origin" "$WORK/backups-d" "$WORK/backups-d2"
  cp "$WORK/tag/scripts/backup.sh" "$INST/scripts/backup.sh"
  local bs_tag bs_head
  bs_tag="$(sha256sum <"$WORK/tag/scripts/backup.sh" | cut -c1-16)"; bs_head="$(sha256sum <"$WORK/head/scripts/backup.sh" | cut -c1-16)"
  info "D backup.sh: $FROM_TAG $bs_tag, target $bs_head ($([ "$bs_tag" = "$bs_head" ] && echo identical || echo differs)); the pre-upgrade backup uses the $FROM_TAG one"

  # the loopback origin: synthetic files only
  printf 'synthetic origin page for the upgrade gate\n' >"$WORK/origin/page.txt"
  head -c 307200 /dev/zero | tr '\0' 'S' >"$WORK/origin/large.txt"   # above maxInlineBody (256 KiB): a blob
  python3 -I -m http.server --bind 127.0.0.1 --directory "$WORK/origin" "$ORIGIN_PORT" >/dev/null 2>&1 &
  ORIGIN_PID=$!
  local up=0
  for _ in $(seq 1 30); do curl -fsS --noproxy '*' -o /dev/null "http://127.0.0.1:$ORIGIN_PORT/page.txt" 2>/dev/null && { up=1; break; }; sleep 1; done
  { [ "$up" -eq 1 ] && kill -0 "$ORIGIN_PID" 2>/dev/null; } || { fail D0 "the loopback origin did not serve on 127.0.0.1:$ORIGIN_PORT within 30 s"; return; }

  # D0b: the real v0.8.9m server, not the probe, creates the database the history is then written into
  if srv_start tag "$WORK/bin-tag0" "$D" "$WORK/data-d0b"; then
    local d0b_drift="$DRIFT" d0b_ledger
    d0b_ledger="$(ledger "$D")" || d0b_ledger=""
    stop_check D.stop "the $FROM_TAG server on the empty database"
    if [ "$d0b_drift" = none ] && [ "${d0b_ledger##* }" = "$((10#$tag_last))" ]; then
      pass D0b "the $FROM_TAG server ($TAG_SERVER_KIND) created the schema of the empty database up to $tag_last (drift: none)"
    else
      fail D0b "the $FROM_TAG server ($TAG_SERVER_KIND) on the empty database: drift ${d0b_drift:-not logged}, ledger ends at ${d0b_ledger##* } (want $tag_last)"
    fi
  else
    fail D0b "the $FROM_TAG server ($TAG_SERVER_KIND) did not start on the empty database"
  fi
  run tag seed "$D" || { fail D0 "D seed with $FROM_TAG"; return; }
  run tag seed-pending "$D" || { fail D0 "D seed-pending with $FROM_TAG"; return; }
  run tag seed-findings "$D" || { fail D0 "D seed-findings with $FROM_TAG"; return; }
  F_TASK="$(sed -n 's/^seed-findings ok task=\([0-9][0-9]*\) .*/\1/p' "$RUN_LOG")"
  [ -n "$F_TASK" ] || { fail D0 "seed-findings did not report its task"; return; }
  digest "$D" "$WORK/D_seed" || { fail D0 "no digest of the seeded database"; return; }
  local m; m="$(missing_rows "$WORK/D_seed")"
  [ -z "$m" ] && pass D0 "the loopback origin serves; the seeded database holds rows in every expected table" || fail D0 "the seeded database has no rows in: $m"

  # --- v0.8.9m in production: start, traffic, files ---
  srv_start tag "$WORK/bin-tag1" "$D" "$INST/data" || { fail D1a "the $FROM_TAG server did not start on its database and data/"; return; }
  drift_none D1a "the $FROM_TAG server start"
  local c1 c2 st0=""
  c1="$(proxied page.txt)"; c2="$(proxied large.txt)"
  st0="$(trafficstat)" || true; info "D $FROM_TAG traffic store: $st0"
  if [ "$c1" = 200 ] && [ "$c2" = 200 ] && [ "$(field exchanges "$st0")" -ge 2 ] 2>/dev/null && ge1 "$(field blob_refs "$st0")"; then
    pass D1b "the $FROM_TAG proxy recorded the synthetic exchanges (one inline, one blob)"
  else
    fail D1b "the $FROM_TAG proxy did not record the synthetic exchanges (status $c1 $c2; $st0)"; stop_check D.stop "the $FROM_TAG server"; return
  fi
  info "D $FROM_TAG stored the synthetic proxy credential in $(field sentinel_heads "$st0") request head(s) and $(field sentinel_fts "$st0") full-text hit(s) (the #656 residue the drill carries)"
  local task
  task="$(psqlc "$D" -c "SELECT id FROM tasks ORDER BY created_at, id LIMIT 1")"
  [ -n "$task" ] || { fail D2a "no task row to attach workspace files to"; return; }
  mkdir -p "$INST/data/tasks/$task/notes" "$INST/data/evidence" "$INST/data/transcripts"
  printf 'synthetic workspace note: www.example.com 192.0.2.10\n' >"$INST/data/tasks/$task/notes/scan.md"
  head -c 70000 /dev/zero | tr '\0' 'w' >"$INST/data/tasks/$task/output.bin"; chmod 600 "$INST/data/tasks/$task/output.bin"
  printf 'synthetic evidence file 198.51.100.7\n' >"$INST/data/evidence/gate-synthetic.txt"
  printf '{"synthetic":true}\n' >"$INST/data/transcripts/gate-synthetic.jsonl"

  # --- the documented backup, with v0.8.9m running (idle) ---
  local dump="" arch=""
  if backup_running "$WORK/backups-d" pre && dump="$(ls "$WORK"/backups-d/artex-db-*.sql.gz 2>/dev/null | head -1)" && [ -n "$dump" ] \
     && arch="$(ls "$WORK"/backups-d/artex-data-*.tar.gz 2>/dev/null | head -1)" && [ -n "$arch" ] && gzip -t "$dump" && gzip -t "$arch"; then
    pass D2a "scripts/backup.sh --with-data wrote a valid dump ($(stat -c %s "$dump") bytes) and data archive ($(stat -c %s "$arch") bytes, $(tar -tzf "$arch" | grep -c .) entries)"
  else
    fail D2a "scripts/backup.sh --with-data did not write a valid dump and data archive"; stop_check D.stop "the $FROM_TAG server"; return
  fi
  { same "$WORK/pre.db0" "$WORK/pre.db1" "database during the backup" && same_tree "$WORK/pre.m0" "$WORK/pre.m1" "data/ during the backup"; } \
    && pass D2b "the database and data/ did not change while the backup ran (the backup is one consistent point)" \
    || fail D2b "the database or data/ changed while the backup ran (or a digest/manifest was empty)"
  if tar -tzf "$arch" | grep -qE '(^|/)jwt\.key$'; then
    fail D2c "the data archive holds a jwt.key"
  else
    [ -s "$WORK/bin-tag1/jwt.key" ] && pass D2c "jwt.key is not in the data archive; it lives next to the binary (#715)" || fail D2c "no jwt.key next to the $FROM_TAG binary"
  fi
  local jwt1; jwt1="$(sha256sum <"$WORK/bin-tag1/jwt.key" 2>/dev/null | cut -c1-16 || true)"
  schema "$D" "$WORK/S_D0" || true
  stop_check D.stop "the $FROM_TAG server"

  # the #772 findings as the database holds them right before the upgrade (D3e compares the task view with these)
  d3e_snapshot "$D" "$WORK/F0" || true
  # --- the upgrade (a recreated container: a new binary directory) ---
  srv_start head "$WORK/bin-head1" "$D" "$INST/data" || { fail D3a "the target server did not start on the upgraded installation"; return; }
  drift_none D3a "the target server start on the $FROM_TAG database and data/"
  local st1=""; st1="$(trafficstat)" || true; info "D target traffic store after the upgrade: $st1"
  if [ -f "$WORK/head/traffic/remediate.go" ]; then
    if ! { ge1 "$(field sentinel_heads "$st0")" && ge1 "$(field sentinel_fts "$st0")"; }; then
      fail D3b "precondition: the pre-upgrade store held the synthetic credential in $(field sentinel_heads "$st0") head(s) and $(field sentinel_fts "$st0") index hit(s); the remediation has nothing to remove, so this check proves nothing"
    elif eqn "$(field sentinel_heads "$st1")" 0 && eqn "$(field sentinel_fts "$st1")" 0 && [ "$(field integrity "$st1")" = ok ] \
      && eqn "$(field exchanges "$st1")" "$(field exchanges "$st0")"; then
      pass D3b "the target remediated the stored proxy credential ($(field sentinel_heads "$st0") head(s), $(field sentinel_fts "$st0") index hit(s) before) and kept every exchange"
    else
      fail D3b "after the upgrade: $st1 (want sentinel_heads=0 sentinel_fts=0 integrity=ok exchanges=$(field exchanges "$st0"))"
    fi
  else
    notrun D3b "the target has no traffic remediation (traffic/remediate.go, #670)"
  fi
  if [ -d "$WORK/head/evidenceid" ]; then
    local km; km="$(stat -c %a "$INST/data/secrets/evidence-id.key" 2>/dev/null || echo none)"
    [ "$km" = 600 ] && pass D3c "the target wrote data/secrets/evidence-id.key (0600)" || fail D3c "data/secrets/evidence-id.key after the upgrade: mode $km, want 600"
  else
    notrun D3c "the target has no evidence public-ID key (evidenceid/, #670)"
  fi
  info "D post-upgrade request through the target proxy: status $(proxied page.txt)"
  cp "$WORK/head/scripts/backup.sh" "$INST/scripts/backup.sh"   # the installation's checkout is now the target's
  local dump2="" arch2=""
  if backup_running "$WORK/backups-d2" up && dump2="$(ls "$WORK"/backups-d2/artex-db-*.sql.gz | head -1)" && [ -n "$dump2" ] \
     && arch2="$(ls "$WORK"/backups-d2/artex-data-*.tar.gz | head -1)" && [ -n "$arch2" ] && gzip -t "$dump2" && gzip -t "$arch2"; then
    { same "$WORK/up.db0" "$WORK/up.db1" "database during the backup" && same_tree "$WORK/up.m0" "$WORK/up.m1" "data/ during the backup"; } \
      && pass D3d "the target's backup.sh --with-data backed up the upgraded installation at one consistent point" \
      || fail D3d "the database or data/ changed while the post-upgrade backup ran"
  else
    fail D3d "the post-upgrade backup failed"; arch2=""
  fi
  check_d3e
  stop_check D.stop "the target server"
  manifest "$INST/data" "$WORK/M_up" || true
  info "D what the upgrade and the target's run changed in data/ (paths, .skills-snapshot left out):"
  tree_changes "$WORK/pre.m0" "$WORK/M_up"

  # --- the restore of the pre-upgrade backup into the second container, then v0.8.9m again ---
  restore_data "$arch" || { fail D4a "the data archive could not be extracted"; return; }
  if readme_restore "$dump" "$DR" "$WORK/restore-d.log"; then
    if manifest "$INST/data" "$WORK/M_res" && same_tree "$WORK/pre.m0" "$WORK/M_res" "restored vs at backup"; then
      pass D4a "the restored data/ equals data/ at the backup (every path, type, mode, size, sha256)"
    else
      fail D4a "the restored data/ differs from data/ at the backup"
    fi
    digest "$DR" "$WORK/D_res" || true; schema "$DR" "$WORK/S_Dres" || true
    same "$WORK/pre.db0" "$WORK/D_res" "restored vs at backup" && pass D4b "the restored database (second container) equals the database at the backup (ledger $(ledger "$DR" | awk '{print $NF}'))" || fail D4b "the restored database differs from the database at the backup"
    same_schema "$WORK/S_D0" "$WORK/S_Dres" "restored vs at backup" && pass D4c "the restored catalog equals the $FROM_TAG catalog" || fail D4c "the restored catalog differs"
  else
    fail D4b "the README restore of the pre-upgrade dump into the second container failed"; return
  fi
  local st2=""; st2="$(trafficstat)" || true; info "D restored traffic store: $st2"
  { [ "$(field integrity "$st2")" = ok ] && eqn "$(field user_version "$st2")" "$(field user_version "$st0")" && eqn "$(field exchanges "$st2")" "$(field exchanges "$st0")" \
    && eqn "$(field sentinel_heads "$st2")" "$(field sentinel_heads "$st0")"; } \
    && pass D4d "the restored traffic store is the pre-upgrade one (integrity ok, same exchanges, user_version and stored heads)" \
    || fail D4d "restored traffic store: $st2, want the pre-upgrade $st0"
  [ -e "$INST/data/secrets" ] && info "D data/secrets exists after the restore" || info "D data/secrets is absent after the restore (the pre-upgrade backup has none)"

  srv_start tag "$WORK/bin-tag2" "$DR" "$INST/data" || { fail D5a "the $FROM_TAG server did not start on the restored installation"; return; }
  drift_none D5a "the $FROM_TAG server start on the restored installation"
  local st3="" jwt2 c3; c3="$(proxied page.txt)"; st3="$(trafficstat)" || true
  { [ "$c3" = 200 ] && eqn "$(field exchanges "$st3")" "$(( $(field exchanges "$st0" || echo 0) + 1 ))" && [ "$(field integrity "$st3")" = ok ]; } \
    && pass D5b "the restored $FROM_TAG records into its restored traffic store (integrity ok, $(field exchanges "$st0") restored + 1 new exchange)" \
    || fail D5b "after the $FROM_TAG start on the restore: status $c3, $st3 (want the pre-upgrade exchanges + 1)"
  jwt2="$(sha256sum <"$WORK/bin-tag2/jwt.key" 2>/dev/null | cut -c1-16 || true)"
  { grep -q '\[auth\] new JWT key written' "$SRV_LOG" && [ -n "$jwt2" ] && [ "$jwt2" != "$jwt1" ]; } \
    && pass D5c "the $FROM_TAG start from a fresh binary directory (a recreated container) writes a new jwt.key, unlike the pre-upgrade one (by #715, sessions signed before end)" \
    || fail D5c "the restored $FROM_TAG start did not write a new jwt.key"
  stop_check D.stop "the restored $FROM_TAG server"

  # --- the re-upgrade of the restored installation ---
  srv_start head "$WORK/bin-head2" "$DR" "$INST/data" || { fail D6a "the target server did not start on the restored installation"; return; }
  drift_none D6a "the re-upgrade start of the restored installation"
  local st4=""; st4="$(trafficstat)" || true; info "D traffic store after the re-upgrade: $st4"
  if [ -f "$WORK/head/traffic/remediate.go" ]; then
    if ! { ge1 "$(field sentinel_heads "$st3")" && ge1 "$(field sentinel_fts "$st3")"; }; then
      fail D6b "precondition: before the re-upgrade the store held the synthetic credential in $(field sentinel_heads "$st3") head(s) and $(field sentinel_fts "$st3") index hit(s); the re-remediation has nothing to remove"
    elif eqn "$(field sentinel_heads "$st4")" 0 && eqn "$(field sentinel_fts "$st4")" 0 && eqn "$(field exchanges "$st4")" "$(field exchanges "$st3")"; then
      pass D6b "the re-upgrade remediates the restored proxy credential again ($(field sentinel_heads "$st3") head(s), $(field sentinel_fts "$st3") index hit(s) before)"
    else
      fail D6b "after the re-upgrade: $st4"
    fi
  else
    notrun D6b "the target has no traffic remediation (traffic/remediate.go, #670)"
  fi
  grep -h '\[evidence\]' "$SRV_LOG" | redact | sed -e 's/^[0-9/ :]*/  /' | head -3 | sed 's/^/  re-upgrade: /' || true
  stop_check D.stop "the re-upgraded target server"

  # --- the restore of the post-upgrade backup into the target ---
  if [ -n "$arch2" ] && restore_data "$arch2" && readme_restore "$dump2" "$DR" "$WORK/restore-d2.log"; then
    if manifest "$INST/data" "$WORK/M_res2" && digest "$DR" "$WORK/D_res2" \
       && same_tree "$WORK/up.m0" "$WORK/M_res2" "restored vs at the post-upgrade backup" && same "$WORK/up.db0" "$WORK/D_res2" "restored vs at the post-upgrade backup"; then
      pass D7a "the restored post-upgrade backup equals the upgraded installation at its backup (data/ and database)"
    else
      fail D7a "the restored post-upgrade backup differs"
    fi
    local key0 key1
    key0="$(grep ' ./secrets/evidence-id.key$' "$WORK/up.m0" | awk '$1=="sha256"{print $2}' || true)"
    if srv_start head "$WORK/bin-head3" "$DR" "$INST/data"; then
      drift_none D7b "the target start on its restored backup"
      key1=""; [ -f "$INST/data/secrets/evidence-id.key" ] && key1="$(sha256sum <"$INST/data/secrets/evidence-id.key" | cut -d' ' -f1)"
      if [ -d "$WORK/head/evidenceid" ]; then
        { [ -n "$key0" ] && [ "$key0" = "$key1" ] && ! grep -q '\[evidence\] WARNING' "$SRV_LOG"; } \
          && pass D7c "the evidence public-ID key comes back from the backup and is used unchanged (no warning)" \
          || fail D7c "the evidence public-ID key after the restore of the post-upgrade backup is not the backed-up one, or a warning was logged"
      else
        notrun D7c "the target has no evidence public-ID key (evidenceid/, #670)"
      fi
      stop_check D.stop "the target server on its restored backup"
    else
      fail D7b "the target server did not start on its restored backup"
    fi
  else
    fail D7a "the restore of the post-upgrade backup failed"
  fi
}
scenario_d
srv_stop || true
if [ -n "${ORIGIN_PID:-}" ]; then kill "$ORIGIN_PID" 2>/dev/null || true; wait "$ORIGIN_PID" 2>/dev/null || true; ORIGIN_PID=""; fi
COMPLETED=1
