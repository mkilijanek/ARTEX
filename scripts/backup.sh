#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--stop-services] [--keep N] [--output-dir DIR]
#
#   --with-data      also archive the bind-mounted data/ directory (worker
#                    artifacts, evidence, skills state) as a tar.gz
#   --stop-services  for a consistent data/ archive (the cron job): stop artex,
#                    artex-runner and this installation's task containers
#                    (scripts/task-containers.sh) first, and start again the
#                    services that were running, also when the backup fails
#   --keep N         number of db dumps to keep (default 14; data archives rotate
#                    to the same count)
#   --output-dir     where to write (default backups/, relative to the repo root)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. The bundled database listens on a Unix socket only and
# needs the password even there: it is read from POSTGRES_PASSWORD (.env) and
# handed over as an environment variable, never on a command line.
# Restore with scripts/restore.sh (README, "Restoring a backup"); the database
# part alone, into a freshly created database, stopping at the first error:
#   set -euo pipefail; set -a; . ./.env; set +a
#   gunzip -c backups/artex-db-<ts>.sql.gz | PGPASSWORD="$POSTGRES_PASSWORD" \
#     docker compose exec -T -e PGPASSWORD postgres psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"
set -euo pipefail
cd "$(dirname "$0")/.."
# The dump holds password hashes and secrets and the data archive holds data/secrets/: whatever the caller's umask,
# everything this script creates is readable by its owner only (GHSA-wc3q-x4pj-qp5r). Each file it writes is also
# made 0600 below, and the output directory 0700 (see there for an existing --output-dir).
umask 077

usage() { sed -n '2,25p' "$0" | sed 's/^# \?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
STOP_SERVICES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    --stop-services) STOP_SERVICES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Compose reads .env for credentials; source it for the dump command too.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi
PGUSER_NAME="${POSTGRES_USER:-artex}"
PGDATABASE_NAME="${POSTGRES_DB:-artex}"
# The bundled database requires the password on every connection (scram on a new
# volume; an old volume accepts and ignores it). Without it pg_dump fails.
[ -n "${POSTGRES_PASSWORD:-}" ] || { echo "POSTGRES_PASSWORD is not set (.env): pg_dump cannot authenticate" >&2; exit 1; }

# --stop-services: nothing that writes to data/ runs while the archive is taken. The services that were running
# are started again when this script ends, whatever its exit status; the task containers are not (the runner
# adopts or replaces them at its start, and their tasks were interrupted when artex stopped).
if [ "$STOP_SERVICES" -eq 1 ]; then
  WAS_RUNNING=$(docker compose ps --status running --services artex artex-runner)
  restart_services() {
    local st=$?
    if [ -n "$WAS_RUNNING" ]; then
      # shellcheck disable=SC2086 # one service name per word
      docker compose start $WAS_RUNNING || { echo "could not start again: $WAS_RUNNING" >&2; st=1; }
    fi
    exit "$st"
  }
  trap restart_services EXIT
  docker compose stop artex artex-runner
  scripts/task-containers.sh stop
fi

# A directory this run creates, and the default backups/ (an older release made it 0755), become 0700. An existing
# directory the operator named is left as it is (it may be shared, sticky or owned by someone else): the 0600 mode of
# each file written into it is what protects the backup there.
if [ ! -d "$OUTPUT_DIR" ] || [ "$OUTPUT_DIR" = backups ]; then
  mkdir -p "$OUTPUT_DIR"
  chmod 700 "$OUTPUT_DIR"
fi
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
if [ -e "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi

# -e with a name only: docker reads the value from this process, so it stays off
# every command line (docker and ps) and out of the logs.
if ! PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip > "$DB_OUT"; then
  rm -f "$DB_OUT"
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
chmod 600 "$DB_OUT"
gzip -t "$DB_OUT"
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"

# The JWT signing key is not in data/: the server keeps it next to its executable
# (/app/jwt.key in the container's writable layer), so it is in neither archive. A
# recreated container generates a new key and every user logs in again (README, "Backups").
# The session key also depends on a random secret in the database (settings key
# auth.signing_secret_v1, Q-WVW6): the dump above contains that half, so protect it like the database.
if [ "$WITH_DATA" -eq 1 ]; then
  DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"
  # data/ contains files written by the container (root); unreadable ones make
  # tar exit 2. Fail loudly rather than ship a partial archive.
  if ! tar -czf "$DATA_OUT" data 2>"$OUTPUT_DIR/.tar.err"; then
    rm -f "$DATA_OUT"
    echo "data archive failed (run as root so container-written files are readable):" >&2
    head -5 "$OUTPUT_DIR/.tar.err" >&2
    rm -f "$OUTPUT_DIR/.tar.err"
    exit 1
  fi
  rm -f "$OUTPUT_DIR/.tar.err"
  chmod 600 "$DATA_OUT"
  echo "wrote $DATA_OUT ($(du -h "$DATA_OUT" | cut -f1))"
fi

prune() {
  ls -1t "$OUTPUT_DIR"/$1 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
prune 'artex-db-*.sql.gz'
[ "$WITH_DATA" -eq 1 ] && prune 'artex-data-*.tar.gz'
echo "backup complete ($KEEP newest kept)"
