#!/usr/bin/env bash
# Tests for verify-register-rc.sh on made-up evidence files only: no docker, no images, no network.
# Usage: scripts/release/verify-register-rc-test.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
SCRIPT="$HERE/verify-register-rc.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/verify-register-rc-test.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT   # only the directory this test created

pass=0 fail=0
expect() { # name expected-prefix actual
  if [[ "$3" == "$2"* ]]; then pass=$((pass + 1)); echo "ok   $1"
  else fail=$((fail + 1)); echo "FAIL $1: expected '$2...', got '$3'"; fi
}

# shellcheck source=verify-register-rc.sh
VERIFY_REGISTER_RC_SOURCE_ONLY=1 source "$SCRIPT"
set +e   # the sourced file sets -e; the cases below inspect results themselves

PIN="/usr/local/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so"
newcase() { OUT="$WORK/$1"; mkdir -p "$OUT"; : >"$OUT/rows.txt"; R=(); }
# a complete, clean panel scan; $1 = extra lines appended
panel_static() {
  cat <<EOF
CHECK named PASS named-absent
RDEPS libxml2 bind9-libs,libllvm15,shared-mime-info
RDEPS liblmdb0 bind9-libs
RDEPS libsqlite3-0 libnss3
LINK libxml2.so.2 direct /usr/lib/x86_64-linux-gnu/libdns-9.18.so bind9-libs
LINK-COUNT libxml2.so.2 direct=1 transitive=0
LINK liblmdb.so.0 direct /usr/lib/x86_64-linux-gnu/libdns-9.18.so bind9-libs
LINK-COUNT liblmdb.so.0 direct=1 transitive=0
LINK libsqlite3.so.0 direct /usr/lib/x86_64-linux-gnu/libsoftokn3.so libnss3
LINK libsqlite3.so.0 direct $PIN -
LINK-COUNT libsqlite3.so.0 direct=2 transitive=0
${1:-}
ELF-SCAN-DONE files=10 errors=0
CHECK mdb PASS no *.mdb file
EOF
}
p14() { local a; mapfile -t a < <(lib_rows panel libsqlite3-0 libsqlite3.so.0 "libnss3" "$PIN"); row P14 panel "${a[@]}" >/dev/null; echo "${R[P14]}"; }

# --- S1: a linkage scan that did not run or did not finish is NOT_RUN, never PASS
newcase s1-no-scan
printf 'CHECK named PASS named-absent\nRDEPS libsqlite3-0 libnss3\n' >"$OUT/panel.static.txt"
expect "S1 no LINK-COUNT / no ELF-SCAN-DONE -> NOT_RUN" NOT_RUN "$(p14)"
newcase s1-crash
panel_static | grep -v '^ELF-SCAN-DONE' >"$OUT/panel.static.txt"
expect "S1 scan crashed before ELF-SCAN-DONE -> NOT_RUN" NOT_RUN "$(p14)"
newcase s1-errors
panel_static | sed 's/errors=0/errors=3/' >"$OUT/panel.static.txt"
expect "S1 scan with unreadable paths -> NOT_RUN" NOT_RUN "$(p14)"
newcase s1-missing-soname
panel_static | grep -v '^LINK-COUNT libsqlite3' >"$OUT/panel.static.txt"
expect "S1 soname not counted -> NOT_RUN" NOT_RUN "$(p14)"
newcase s1-empty-file
: >"$OUT/panel.static.txt"
expect "S1 empty evidence -> NOT_RUN" NOT_RUN "$(p14)"

# --- P14 exception: exactly the pinned path, nothing else
newcase p14-pinned
panel_static >"$OUT/panel.static.txt"
expect "P14 pinned python 3.12 _sqlite3 only -> PASS" PASS "$(p14)"
newcase p14-extra
panel_static "LINK libsqlite3.so.0 direct /opt/other/_sqlite3.so -" >"$OUT/panel.static.txt"
expect "P14 another unowned linker -> FAIL" FAIL "$(p14)"
newcase p14-near-miss
panel_static | sed "s|$PIN -|$PIN.bak -|" >"$OUT/panel.static.txt"
expect "P14 near-miss of the pinned path -> FAIL" FAIL "$(p14)"
newcase p14-owner
panel_static "LINK libsqlite3.so.0 direct /usr/lib/x/libfoo.so libfoo1" >"$OUT/panel.static.txt"
expect "P14 owned linker outside {libnss3} -> FAIL" FAIL "$(p14)"

# --- S2: an observed bus is FAIL even when the panel never listened
dbus_row() { row P12–P13 panel "$(dbus_check panel)" >/dev/null; echo "${R[P12–P13]}"; }
newcase s2-fail-not-listening
printf 'STARTUP not-listening\nCHECK dbus FAIL process:dbus-daemon\nCHECK dbus-start NOT_RUN container did not reach a running state (not-listening)\n' >"$OUT/panel.dbus.txt"
expect "S2 bus seen, :8787 never listening -> FAIL" FAIL "$(dbus_row)"
newcase s2-pass-not-listening
printf 'STARTUP not-listening\nCHECK dbus PASS no D-Bus process\nCHECK dbus-start NOT_RUN container did not reach a running state (not-listening)\n' >"$OUT/panel.dbus.txt"
expect "S2 clean, :8787 never listening -> NOT_RUN" NOT_RUN "$(dbus_row)"
newcase s2-pass-listening
printf 'STARTUP listening:8787 after 4s\nCHECK dbus PASS no D-Bus process\n' >"$OUT/panel.dbus.txt"
expect "S2 clean, listening -> PASS" PASS "$(dbus_row)"
newcase s2-missing
: >"$OUT/panel.dbus.txt"
expect "S2 no result -> NOT_RUN" NOT_RUN "$(dbus_row)"

# --- P19 (GHSA-79rr-g767-49f9): every Chromium build >= 157.0.8103.50, both kinds present
CH=/opt/ms-playwright/chromium-1255/chrome-linux64/chrome
HS=/opt/ms-playwright/chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell
chrome_ev() { printf 'CHROME chrome %s %s\nCHROME chrome-headless-shell %s %s\n%sCHROME-SCAN-DONE /opt/ms-playwright\n' "$CH" "$1" "$HS" "$2" "${3:-}"; }
p19() { row P19 panel "$(chrome_check panel)" >/dev/null; echo "${R[P19]}"; }
newcase p19-current
chrome_ev 159.0.8154.6 159.0.8154.6 >"$OUT/panel.chrome.txt"
expect "P19 159.0.8154.6 both -> PASS" PASS "$(p19)"
newcase p19-exact-min
chrome_ev 157.0.8103.50 157.0.8103.50 >"$OUT/panel.chrome.txt"
expect "P19 exactly the minimum -> PASS" PASS "$(p19)"
newcase p19-patch-below
chrome_ev 157.0.8103.49 159.0.8154.6 >"$OUT/panel.chrome.txt"
expect "P19 chrome one patch below -> FAIL" FAIL "$(p19)"
newcase p19-shell-below
chrome_ev 159.0.8154.6 156.0.9999.999 >"$OUT/panel.chrome.txt"
expect "P19 headless shell 156 -> FAIL" FAIL "$(p19)"
newcase p19-lexical
chrome_ev 157.0.8103.100 157.0.10000.1 >"$OUT/panel.chrome.txt"
expect "P19 numeric, not lexical, compare -> PASS" PASS "$(p19)"
newcase p19-lexical-below
chrome_ev 157.0.999.99 159.0.8154.6 >"$OUT/panel.chrome.txt"
expect "P19 157.0.999.99 (lexically larger) -> FAIL" FAIL "$(p19)"
newcase p19-second-old-build
chrome_ev 159.0.8154.6 159.0.8154.6 "CHROME chrome /opt/ms-playwright/chromium-1200/chrome-linux64/chrome 155.0.7000.1
" >"$OUT/panel.chrome.txt"
expect "P19 an older second build -> FAIL" FAIL "$(p19)"
newcase p19-unreadable
chrome_ev - 159.0.8154.6 >"$OUT/panel.chrome.txt"
expect "P19 version unreadable -> FAIL" FAIL "$(p19)"
newcase p19-shell-absent
chrome_ev 159.0.8154.6 159.0.8154.6 | grep -v '^CHROME chrome-headless-shell' >"$OUT/panel.chrome.txt"
expect "P19 headless shell absent -> FAIL" FAIL "$(p19)"
newcase p19-unfinished
chrome_ev 159.0.8154.6 159.0.8154.6 | grep -v '^CHROME-SCAN-DONE' >"$OUT/panel.chrome.txt"
expect "P19 scan did not finish -> NOT_RUN" NOT_RUN "$(p19)"
newcase p19-missing
expect "P19 no evidence file -> NOT_RUN" NOT_RUN "$(p19)"

# --- S4: a run on one image only is incomplete (exit 3), never 0
newcase s4-one-image
panel_static >"$OUT/panel.static.txt"
printf 'STARTUP listening:8787 after 4s\nCHECK dbus PASS no D-Bus process\n' >"$OUT/panel.dbus.txt"
{ printf 'CHECK dns DONE\n'; for t in dig-udp dig-tcp dig-any host nslookup; do echo "OPENS $t total=40 xml=none lmdb=none"; done; } >"$OUT/panel.dns.txt"
chrome_ev 159.0.8154.6 159.0.8154.6 >"$OUT/panel.chrome.txt"
# shellcheck disable=SC2034  # read by evaluate_rows in the sourced script
PANEL=img PANEL_OK=1 WORKER="" WORKER_OK=0
evaluate_rows >/dev/null
expect "S4 panel rows all PASS" "PASS PASS PASS PASS PASS" "${R[P11]} ${R[P12–P13]} ${R[P14]} ${R[P15–P17]} ${R[P19]}"
expect "S4 worker rows NOT_RUN when not requested" "NOT_RUN" "${R[W3]}"
expect "S4 one image only -> exit 3" 3 "$(final_rc 2>/dev/null)"
cp "$OUT/panel.static.txt" "$OUT/worker.static.txt"; sed -i 's/RDEPS libsqlite3-0 libnss3/RDEPS libsqlite3-0 libpython3.11-stdlib/; s|libsoftokn3.so libnss3|libsqlite3-mod.so libpython3.11-stdlib|; \|'"$PIN"'|d; s/libllvm15,shared-mime-info//; s/bind9-libs,$/bind9-libs/' "$OUT/worker.static.txt"
cp "$OUT/panel.dns.txt" "$OUT/worker.dns.txt"; cp "$OUT/panel.dbus.txt" "$OUT/worker.dbus.txt"
R=(); : >"$OUT/rows.txt"
# shellcheck disable=SC2034  # read by evaluate_rows in the sourced script
WORKER=img2 WORKER_OK=1
evaluate_rows >/dev/null
expect "S4 both images clean -> exit 0" 0 "$(final_rc 2>/dev/null)"

# --- S3: --out refused when it is a non-empty directory or inside the repository (exits before docker)
mkdir -p "$WORK/nonempty"; touch "$WORK/nonempty/x"
set +e
"$SCRIPT" --panel img --out "$WORK/nonempty" >/dev/null 2>"$WORK/err1"; rc1=$?
"$SCRIPT" --panel img --out "$HERE/out-in-repo" >/dev/null 2>"$WORK/err2"; rc2=$?
touch "$WORK/afile"; "$SCRIPT" --panel img --out "$WORK/afile" >/dev/null 2>"$WORK/err3"; rc3=$?
expect "S3 non-empty --out -> exit 2" 2 "$rc1"
expect "S3 --out inside the repository -> exit 2" 2 "$rc2"
expect "S3 --out is a file -> exit 2" 2 "$rc3"
[ -e "$WORK/nonempty/x" ] && [ ! -e "$HERE/out-in-repo" ] && expect "S3 nothing deleted or created" ok ok || expect "S3 nothing deleted or created" ok bad

echo "RESULT $pass passed, $fail failed"
[ "$fail" -eq 0 ]
