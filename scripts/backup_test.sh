#!/usr/bin/env bash
# Tests for scripts/backup.sh file modes (GHSA-wc3q-x4pj-qp5r): the database dump and the data archive hold
# password hashes and data/secrets/, so the script must write them owner-only whatever the caller's umask.
# Every case copies the script into its own fixture root (it changes to its parent directory) with a synthetic
# .env and data/, and puts a fake `docker` first on PATH: `docker compose exec ... pg_dump` prints synthetic SQL,
# nothing reaches a real Docker daemon or database.
# Usage: bash scripts/backup_test.sh            (BACKUP_SCRIPT=<path> tests another copy of the script)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${BACKUP_SCRIPT:-$HERE/backup.sh}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
n=0
OUT=""
RC=0
SQL='-- synthetic dump for backup_test.sh
CREATE TABLE t (id int);'

mkdir -p "$WORK/bin"
cat >"$WORK/bin/docker" <<'EOF'
#!/usr/bin/env bash
# Fake docker for backup_test.sh: only the pg_dump of `docker compose exec` produces output.
for a in "$@"; do
	if [ "$a" = pg_dump ]; then
		[ -z "${FAKE_PGDUMP_FAIL:-}" ] || exit 1
		printf '%s\n' "$FAKE_SQL"
		exit 0
	fi
done
exit 0
EOF
chmod 755 "$WORK/bin/docker"
export PATH="$WORK/bin:$PATH" FAKE_SQL="$SQL"
unset POSTGRES_PASSWORD POSTGRES_USER POSTGRES_DB

# new_case: fresh fixture root with the script, a synthetic .env and data/ (one public, one secret file).
new_case() {
	n=$((n + 1))
	ROOT="$WORK/case$n"
	mkdir -p "$ROOT/scripts" "$ROOT/data/secrets"
	cp "$SCRIPT" "$ROOT/scripts/backup.sh"
	chmod 755 "$ROOT/scripts/backup.sh"
	printf 'POSTGRES_PASSWORD=synthetic-test-password\n' >"$ROOT/.env"
	printf 'public\n' >"$ROOT/data/notes.txt"
	chmod 644 "$ROOT/data/notes.txt"
	printf 'synthetic-key\n' >"$ROOT/data/secrets/evidence-id.key"
	chmod 600 "$ROOT/data/secrets/evidence-id.key"
}

# run_backup UMASK ARGS...: run the fixture's script with the caller's umask UMASK.
run_backup() {
	local um=$1
	shift
	RC=0
	OUT="$(cd "$ROOT" && umask "$um" && bash scripts/backup.sh "$@" 2>&1)" || RC=$?
}

ok() {
	pass=$((pass + 1))
	echo "PASS $1"
}
bad() {
	fail=$((fail + 1))
	echo "FAIL $1"
	printf '%s\n' "$OUT" | sed 's/^/    /'
}
mode() { stat -c %a "$1"; }

# expect_modes NAME DIR WANT_DATA: DIR is 0700, its dump 0600 and, when WANT_DATA=1, its data archive 0600.
expect_modes() {
	local name=$1 dir=$2 want_data=$3 f
	if [ "$RC" -ne 0 ]; then
		bad "$name: exit $RC"
		return
	fi
	if [ "$(mode "$dir")" != 700 ]; then
		bad "$name: output directory mode $(mode "$dir"), want 700"
		return
	fi
	set -- "$dir"/artex-db-*.sql.gz
	if [ ! -f "$1" ] || [ "$(mode "$1")" != 600 ]; then
		bad "$name: dump ${1##*/} mode $(mode "$1" 2>/dev/null || echo missing), want 600"
		return
	fi
	if [ "$want_data" = 1 ]; then
		set -- "$dir"/artex-data-*.tar.gz
		if [ ! -f "$1" ] || [ "$(mode "$1")" != 600 ]; then
			bad "$name: data archive ${1##*/} mode $(mode "$1" 2>/dev/null || echo missing), want 600"
			return
		fi
	fi
	for f in "$dir"/* "$dir"/.[!.]*; do
		[ -e "$f" ] || continue
		case "$(mode "$f")" in
		600 | 700) ;;
		*)
			bad "$name: ${f##*/} mode $(mode "$f"), readable by others"
			return
			;;
		esac
	done
	ok "$name"
}

# The caller's umask must not matter: the usual 022, a permissive 000 and a group-readable 027.
for um in 022 000 027; do
	new_case
	run_backup "$um" --with-data
	expect_modes "default backups/ under umask $um: dir 0700, dump and data archive 0600" "$ROOT/backups" 1
done

# Database-only backup.
new_case
run_backup 022
expect_modes "database-only backup under umask 022" "$ROOT/backups" 0

# An output directory that already exists world-readable (an older release made backups/ 0755) is narrowed.
new_case
mkdir -p "$ROOT/backups"
chmod 755 "$ROOT/backups"
run_backup 022 --with-data
expect_modes "existing 0755 backups/ narrowed to 0700" "$ROOT/backups" 1

# An existing directory the operator names (shared, sticky like /tmp) keeps its mode; the files in it are 0600.
for dmode in 1777 755; do
	new_case
	mkdir -p "$ROOT/shared"
	chmod "$dmode" "$ROOT/shared"
	run_backup 022 --with-data --output-dir shared
	files_ok=1
	for f in "$ROOT"/shared/artex-db-*.sql.gz "$ROOT"/shared/artex-data-*.tar.gz; do
		[ -f "$f" ] && [ "$(mode "$f")" = 600 ] || files_ok=0
	done
	if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/shared")" = "$dmode" ] && [ "$files_ok" = 1 ] && [ ! -e "$ROOT/shared/.tar.err" ]; then
		ok "existing --output-dir with mode $dmode left as it is, dump and data archive 0600"
	else
		bad "existing --output-dir $dmode: dir mode $(mode "$ROOT/shared"), files_ok=$files_ok, exit $RC"
	fi
done

# --output-dir: a nested directory that does not exist yet (restore.sh uses backups/before-restore-<now>).
new_case
run_backup 022 --with-data --output-dir backups/before-restore-test
expect_modes "--output-dir nested new directory" "$ROOT/backups/before-restore-test" 1

# An absolute --output-dir elsewhere on the host.
new_case
run_backup 022 --with-data --output-dir "$ROOT/elsewhere/dumps"
expect_modes "--output-dir absolute path" "$ROOT/elsewhere/dumps" 1

# Legitimate use: the files are still complete and readable by their owner, and the data archive keeps the
# modes of the files it stores (restore.sh extracts with -p), so a restore gives back the same tree.
new_case
run_backup 022 --with-data
dump=$(ls "$ROOT"/backups/artex-db-*.sql.gz 2>/dev/null || true)
data=$(ls "$ROOT"/backups/artex-data-*.tar.gz 2>/dev/null || true)
if [ "$RC" -ne 0 ] || [ -z "$dump" ] || [ -z "$data" ]; then
	bad "content: backup failed"
elif [ "$(gunzip -c "$dump")" != "$SQL" ]; then
	bad "content: dump does not hold the pg_dump output"
else
	listing=$(tar -tvzf "$data")
	if ! grep -Eq '^-rw-r--r-- .* data/notes\.txt$' <<<"$listing" ||
		! grep -Eq '^-rw------- .* data/secrets/evidence-id\.key$' <<<"$listing"; then
		OUT=$listing
		bad "content: data archive does not keep the stored files' modes"
	else
		mkdir "$WORK/extract$n"
		tar -xzpf "$data" -C "$WORK/extract$n"
		if [ "$(mode "$WORK/extract$n/data/notes.txt")" = 644 ] && [ "$(cat "$WORK/extract$n/data/notes.txt")" = public ]; then
			ok "content: dump is the pg_dump output; data archive keeps file modes and content (restore unchanged)"
		else
			bad "content: extracted data/notes.txt differs"
		fi
	fi
fi

# Negative: a failing pg_dump leaves no dump behind and fails the script.
new_case
FAKE_PGDUMP_FAIL=1 run_backup 022
if [ "$RC" -ne 0 ] && ! ls "$ROOT"/backups/artex-db-*.sql.gz >/dev/null 2>&1 && grep -q 'pg_dump failed' <<<"$OUT"; then
	ok "failed pg_dump: exit $RC, no dump left"
else
	bad "failed pg_dump: exit $RC"
fi

# Negative: without POSTGRES_PASSWORD nothing is written.
new_case
: >"$ROOT/.env"
run_backup 022
if [ "$RC" -ne 0 ] && [ ! -e "$ROOT/backups" ]; then
	ok "missing POSTGRES_PASSWORD: exit $RC, nothing written"
else
	bad "missing POSTGRES_PASSWORD: exit $RC"
fi

echo "backup_test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
