#!/usr/bin/env bash
# Self-test of the AC13 lab tooling on synthetic data only: lab_eval.py (test_lab_eval.py) and the collector's curl
# shim (curl-in-artex.sh, against a stub docker). No Docker, no database, no network. Exit 0 only when all pass.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
FAILS=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: $2"; FAILS=$((FAILS + 1)); }

if python3 -I "$HERE/test_lab_eval.py" > "$T/unit.out" 2>&1; then ok "lab_eval.py ($(grep -o 'Ran [0-9]* tests' "$T/unit.out"))"; else bad lab_eval.py "$(tail -n 5 "$T/unit.out")"; fi

# stub docker: records its arguments and stdin, answers like curl would
mkdir -p "$T/bin"
cat > "$T/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$STUB_DIR/args"
cat > "$STUB_DIR/stdin"
printf 'BODY'
exit "${STUB_RC:-0}"
STUB
chmod 700 "$T/bin/docker"
printf 'Authorization: Bearer SYNTHETIC-SENTINEL-TOKEN\n' > "$T/auth"
export STUB_DIR="$T" AC13LAB_CONTAINER=ac13lab-artex

PATH="$T/bin:$PATH" "$HERE/curl-in-artex.sh" -fsS --max-time 60 -H @"$T/auth" http://127.0.0.1:8787/api/asm/schedules/7 > "$T/out1"
if [ "$(cat "$T/out1")" = BODY ] && ! grep -q SENTINEL "$T/args" && grep -qx 'header = "Authorization: Bearer SYNTHETIC-SENTINEL-TOKEN"' "$T/stdin" &&
	[ "$(paste -sd' ' "$T/args")" = "exec -i ac13lab-artex curl -K - -fsS --max-time 60 http://127.0.0.1:8787/api/asm/schedules/7" ]; then
	ok "shim: header file to a stdin config, never an argument; other arguments unchanged"
else
	bad shim-header "args: $(paste -sd' ' "$T/args")"
fi
PATH="$T/bin:$PATH" "$HERE/curl-in-artex.sh" -fsS -H @"$T/auth" -o "$T/zip" http://127.0.0.1:8787/api/asm/runs/3/artifacts.zip
if [ "$(cat "$T/zip" 2>/dev/null)" = BODY ] && ! grep -qx -- -o "$T/args"; then ok "shim: -o writes the body on the host"; else bad shim-o "args: $(paste -sd' ' "$T/args")"; fi
STUB_RC=22 PATH="$T/bin:$PATH" "$HERE/curl-in-artex.sh" -fsS -H @"$T/auth" http://127.0.0.1:8787/x > /dev/null
rc=$?
if [ "$rc" = 22 ]; then ok "shim: curl's exit status is kept"; else bad shim-rc "exit $rc, want 22"; fi
printf 'Authorization: Bearer a"b\\c\n' > "$T/auth2"
PATH="$T/bin:$PATH" "$HERE/curl-in-artex.sh" -H @"$T/auth2" http://127.0.0.1:8787/x > /dev/null
if grep -qxF 'header = "Authorization: Bearer a\"b\\c"' "$T/stdin"; then ok "shim: quotes and backslashes escaped in the config"; else bad shim-escape "$(cat "$T/stdin")"; fi

bash -n "$HERE/lab.sh" && ok "lab.sh parses" || bad lab.sh "syntax"
# the listeners' READY address count is checked against the expected count for both listener services
if [ "$(grep -c 'labsrv.py" ready open "$(wc -w <<<"$OPEN_IPS")"' "$HERE/lab.sh")" = 1 ] && [ "$(grep -c 'labsrv.py" ready count 2 ||' "$HERE/lab.sh")" = 1 ]; then
	ok "lab.sh checks the READY address count of open-srv and ctl-srv"
else
	bad ready-wiring "lab.sh does not check the READY address count of both listeners"
fi

# C2: once pins.json holds a value, lab.sh refuses an option that differs from it (before any Docker work)
mkdir -p "$T/lab" && cp "$HERE"/*.sh "$HERE"/*.json "$HERE"/*.py "$T/lab/"
printf '{"ac13_py_commit": "%s", "ac13_py_sha256": "%s", "config_sha256": "%s"}\n' "$(printf 1%.0s $(seq 40))" "$(printf a%.0s $(seq 64))" "$(printf c%.0s $(seq 64))" > "$T/lab/pins.json"
for opt in --frozen-ac13-sha256 --expect-config-sha256; do
	"$T/lab/lab.sh" --mode counted --out "$T/never" "$opt" "$(printf b%.0s $(seq 64))" > "$T/refuse.out" 2>&1
	rc=$?
	if [ "$rc" = 2 ] && grep -q "differs from the committed pin" "$T/refuse.out" && [ ! -e "$T/never" ]; then
		ok "lab.sh refuses $opt that differs from the committed pin"
	else
		bad "refuse$opt" "exit $rc: $(tail -n1 "$T/refuse.out")"
	fi
done
python3 -I -c 'import json,sys; [json.load(open(p)) for p in sys.argv[1:]]' "$HERE/manifest.json" "$HERE/config.json" "$HERE/pins.json" && ok "manifest.json, config.json and pins.json parse" || bad json "parse"

[ "$FAILS" = 0 ] && echo "ALL PASS" || echo "$FAILS FAILED"
[ "$FAILS" = 0 ]
