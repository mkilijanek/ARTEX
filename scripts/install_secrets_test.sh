#!/usr/bin/env bash
# Tests for the secret-bearing files install.sh writes (GHSA-8g8c-cj8r-3x3m): .env (All-Docker path: database
# password, runner token, API key) and config.json (local path: database password) must be mode 0600 from the
# moment they exist, whatever the caller's umask, and an existing looser file from an earlier install must be
# narrowed (group and other bits removed, owner kept) before anything is written to it.
# Every case copies install.sh into its own fixture root and runs it with a PATH that has fake docker and go
# (nothing reaches a Docker daemon or builds anything) and no npm. Wrappers for sed and cat record the mode of
# .env / config.json at the moment a secret is written into them, so a "write, then chmod" order fails.
# update.sh (the upgrade path) must narrow an existing looser .env / config.json the same way before it writes.
# Usage: bash scripts/install_secrets_test.sh   (INSTALL_SCRIPT=<path> / UPDATE_SCRIPT=<path> test other copies)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${INSTALL_SCRIPT:-$HERE/../install.sh}"
UPDATE="${UPDATE_SCRIPT:-$HERE/../update.sh}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass=0
fail=0
n=0
OUT=""
RC=0

# PATH: every tool of /usr/bin and /bin except docker, go, npm, node and the wrapped sed/cat, plus the fakes.
BIN="$WORK/bin"
mkdir -p "$BIN"
for d in /usr/bin /bin; do
	for f in "$d"/*; do
		b=${f##*/}
		case "$b" in docker | go | npm | npx | node | sed | cat) continue ;; esac
		[ -e "$BIN/$b" ] || [ -L "$BIN/$b" ] || ln -s "$f" "$BIN/$b"
	done
done
REAL_SED=$(command -v sed)
REAL_CAT=$(command -v cat)
"$REAL_CAT" >"$BIN/docker" <<'EOF'
#!/bin/bash
exit 0
EOF
"$REAL_CAT" >"$BIN/go" <<'EOF'
#!/bin/bash
# Fake go: `go version` and `go build -o artex ...` (writes a stub that exits 0).
case "$1" in
version) echo "go version go1.26 fake" ;;
build) printf '#!/bin/sh\nexit 0\n' >artex && chmod 755 artex ;;
esac
EOF
# Wrappers: record "<file> <mode>" when sed edits .env in place or cat writes into config.json.
"$REAL_CAT" >"$BIN/sed" <<EOF
#!/bin/bash
for a in "\$@"; do [ "\$a" = .env ] && [ -e .env ] && echo ".env \$(stat -c %a .env)" >>"\${MODE_LOG:-/dev/null}"; done
exec "$REAL_SED" "\$@"
EOF
"$REAL_CAT" >"$BIN/cat" <<EOF
#!/bin/bash
[ \$# -eq 0 ] && [ -e config.json ] && echo "config.json \$(stat -c %a config.json)" >>"\${MODE_LOG:-/dev/null}"
exec "$REAL_CAT" "\$@"
EOF
chmod 755 "$BIN/docker" "$BIN/go" "$BIN/sed" "$BIN/cat"

new_case() {
	n=$((n + 1))
	ROOT="$WORK/case$n"
	mkdir -p "$ROOT"
	"$REAL_CAT" "$SCRIPT" >"$ROOT/install.sh"
	"$REAL_CAT" "$UPDATE" >"$ROOT/update.sh"
	chmod 755 "$ROOT/install.sh" "$ROOT/update.sh"
	printf 'POSTGRES_PASSWORD=change-me\nANTHROPIC_API_KEY=\nARTEX_RUNNER_TOKEN=\n' >"$ROOT/.env.example"
	chmod 644 "$ROOT/.env.example"
	MODE_LOG="$ROOT/modes.log"
	: >"$MODE_LOG"
}

# run_install UMASK INPUT: run the fixture's install.sh with the caller's umask UMASK, answers on stdin.
run_install() {
	RC=0
	OUT="$(cd "$ROOT" && umask "$1" && printf '%b' "$2" | env -i HOME="$ROOT" PATH="$BIN" MODE_LOG="$MODE_LOG" USER=test bash ./install.sh 2>&1)" || RC=$?
}

# run_update UMASK INPUT: the same for update.sh.
run_update() {
	RC=0
	OUT="$(cd "$ROOT" && umask "$1" && printf '%b' "$2" | env -i HOME="$ROOT" PATH="$BIN" MODE_LOG="$MODE_LOG" USER=test bash ./update.sh 2>&1)" || RC=$?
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

# never_open NAME: every recorded write saw the file at 0600 (or tighter).
never_open() {
	local bad_line
	bad_line=$(grep -Ev ' (600|400)$' "$MODE_LOG" || true)
	[ -z "$bad_line" ] || {
		OUT="$OUT
mode at secret write: $bad_line"
		return 1
	}
	[ -s "$MODE_LOG" ] || {
		OUT="$OUT
no secret write was observed"
		return 1
	}
}

DOCKER_FRESH='1\nsynthetic-pg-pass\nsynthetic-api-key\n'
for um in 022 000; do
	new_case
	run_install "$um" "$DOCKER_FRESH"
	if [ "$RC" -ne 0 ]; then
		bad "docker fresh install under umask $um: exit $RC"
	elif [ "$(mode "$ROOT/.env")" != 600 ]; then
		bad "docker fresh install under umask $um: .env mode $(mode "$ROOT/.env"), want 600"
	elif ! never_open; then
		bad "docker fresh install under umask $um: .env readable by others while a secret was written"
	elif ! grep -q '^POSTGRES_PASSWORD=synthetic-pg-pass$' "$ROOT/.env" || ! grep -q '^ANTHROPIC_API_KEY=synthetic-api-key$' "$ROOT/.env" ||
		! grep -Eq '^ARTEX_RUNNER_TOKEN=[0-9a-f]{64}$' "$ROOT/.env"; then
		bad "docker fresh install under umask $um: .env content"
	elif [ -e "$ROOT/.env.bak" ]; then
		bad "docker fresh install under umask $um: .env.bak left behind"
	else
		ok "docker fresh install under umask $um: .env 0600 from creation, secrets and runner token written"
	fi
done

# Re-run on an install from an earlier release: .env 0644 with a runner token: narrowed, content and owner kept.
new_case
printf 'POSTGRES_PASSWORD=old\nARTEX_RUNNER_TOKEN=%s\n' "$(printf 'a%.0s' $(seq 64))" >"$ROOT/.env"
chmod 644 "$ROOT/.env"
before=$(md5sum <"$ROOT/.env")
owner=$(stat -c %u "$ROOT/.env")
run_install 022 '1\n'
if [ "$RC" -ne 0 ] || [ "$(mode "$ROOT/.env")" != 600 ] || [ "$(md5sum <"$ROOT/.env")" != "$before" ] || [ "$(stat -c %u "$ROOT/.env")" != "$owner" ]; then
	bad "docker re-run: existing 0644 .env not narrowed to 0600 with content and owner kept (mode $(mode "$ROOT/.env"))"
else
	ok "docker re-run: existing 0644 .env narrowed to 0600, content and owner unchanged"
fi

# Re-run where the runner token is missing: narrowed before the token is written.
new_case
printf 'POSTGRES_PASSWORD=old\nARTEX_RUNNER_TOKEN=\n' >"$ROOT/.env"
chmod 664 "$ROOT/.env"
run_install 022 '1\n'
if [ "$RC" -ne 0 ] || [ "$(mode "$ROOT/.env")" != 600 ] || ! never_open || ! grep -Eq '^ARTEX_RUNNER_TOKEN=[0-9a-f]{64}$' "$ROOT/.env"; then
	bad "docker re-run without token: mode $(mode "$ROOT/.env"); token must be written into a 0600 file"
else
	ok "docker re-run without token: narrowed to 0600 before the token was written"
fi

# Legitimate tighter mode is kept (0400 stays 0400; only group/other bits are removed).
new_case
printf 'POSTGRES_PASSWORD=old\nARTEX_RUNNER_TOKEN=%s\n' "$(printf 'b%.0s' $(seq 64))" >"$ROOT/.env"
chmod 400 "$ROOT/.env"
run_install 022 '1\n'
if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/.env")" = 400 ]; then
	ok "docker re-run: a tighter 0400 .env is left as it is"
else
	bad "docker re-run: 0400 .env became $(mode "$ROOT/.env") (exit $RC)"
fi

# Local path: config.json with a password containing " and \.
LOCAL='2\n1\n127.0.0.1\n5432\nartex\nsyn"the\\tic\nartex\ndisable\n'
for um in 022 000; do
	new_case
	run_install "$um" "$LOCAL"
	if [ "$RC" -ne 0 ]; then
		bad "local install under umask $um: exit $RC"
	elif [ "$(mode "$ROOT/config.json")" != 600 ]; then
		bad "local install under umask $um: config.json mode $(mode "$ROOT/config.json"), want 600"
	elif ! never_open; then
		bad "local install under umask $um: config.json readable by others while the password was written"
	elif ! python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))["database"]; sys.exit(d["password"] != "syn\"the\\tic" or d["port"] != 5432)' "$ROOT/config.json"; then
		bad "local install under umask $um: config.json content"
	else
		ok "local install under umask $um: config.json 0600 from creation, valid JSON with the escaped password"
	fi
done

# Local re-run over an existing 0644 config.json: narrowed before the password is written.
new_case
printf '{}\n' >"$ROOT/config.json"
chmod 644 "$ROOT/config.json"
run_install 022 "$LOCAL"
if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/config.json")" = 600 ] && never_open; then
	ok "local re-run: existing 0644 config.json narrowed to 0600 before the password was written"
else
	bad "local re-run: config.json mode $(mode "$ROOT/config.json") (exit $RC)"
fi

# Negative: a bad port still stops before config.json is written.
new_case
run_install 022 '2\n1\n127.0.0.1\n54x2\nartex\npw\nartex\ndisable\n'
if [ "$RC" -ne 0 ] && [ ! -e "$ROOT/config.json" ] && grep -q 'port must be a number' <<<"$OUT"; then
	ok "local install with a bad port: refused, no config.json"
else
	bad "local install with a bad port: exit $RC"
fi

# Upgrade path: update.sh over a .env from an earlier release (0644, with a runner token): narrowed, content kept.
new_case
printf 'POSTGRES_PASSWORD=old\nARTEX_RUNNER_TOKEN=%s\n' "$(printf 'c%.0s' $(seq 64))" >"$ROOT/.env"
chmod 644 "$ROOT/.env"
before=$(md5sum <"$ROOT/.env")
run_update 022 '1\n'
if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/.env")" = 600 ] && [ "$(md5sum <"$ROOT/.env")" = "$before" ]; then
	ok "update.sh docker: existing 0644 .env narrowed to 0600, content unchanged"
else
	bad "update.sh docker: .env mode $(mode "$ROOT/.env") (exit $RC)"
fi

# Upgrade path: .env with an empty runner token (pre-sandbox release): narrowed before update.sh writes the token
# (the sed wrapper records the mode at that write).
new_case
printf 'POSTGRES_PASSWORD=old\nARTEX_RUNNER_TOKEN=\n' >"$ROOT/.env"
chmod 644 "$ROOT/.env"
run_update 022 '1\n'
if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/.env")" = 600 ] && never_open && grep -Eq '^ARTEX_RUNNER_TOKEN=[0-9a-f]{64}$' "$ROOT/.env"; then
	ok "update.sh docker without token: narrowed to 0600 before the token was written"
else
	bad "update.sh docker without token: .env mode $(mode "$ROOT/.env") (exit $RC)"
fi

# Upgrade path, local build: an existing 0644 config.json is narrowed.
new_case
printf '{"database":{"password":"old"}}\n' >"$ROOT/config.json"
chmod 644 "$ROOT/config.json"
before=$(md5sum <"$ROOT/config.json")
run_update 022 '2\n'
if [ "$RC" -eq 0 ] && [ "$(mode "$ROOT/config.json")" = 600 ] && [ "$(md5sum <"$ROOT/config.json")" = "$before" ]; then
	ok "update.sh local: existing 0644 config.json narrowed to 0600, content unchanged"
else
	bad "update.sh local: config.json mode $(mode "$ROOT/config.json") (exit $RC)"
fi

echo "install_secrets_test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
