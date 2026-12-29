#!/usr/bin/env bash
# Self-test of the #333 AC13 evaluation (ac13.py) on synthetic fixtures only (testdata/gen_fixtures.py).
# No Docker, no database, no network. Prints PASS/FAIL per case; exit 0 only when every case passes.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
python3 -I "$HERE/testdata/gen_fixtures.py" "$T" || { echo "FAIL  fixture generation"; exit 1; }
FAILS=0 N=0
ok() { echo "PASS  $1"; N=$((N + 1)); }
bad() { echo "FAIL  $1: $2"; N=$((N + 1)); FAILS=$((FAILS + 1)); }

for d in "$T"/*/; do
	c=$(basename "$d")
	if ! python3 -I "$HERE/ac13.py" analyze "$d" > "$T/$c.out" 2>&1; then
		bad "$c" "analyze exited non-zero: $(tail -n1 "$T/$c.out")"
		continue
	fi
	got=$(jq -c '{verdict, checks: (.checks | map_values(.verdict))}' "$d/ac13.json")
	want=$(jq -c '{verdict, checks}' "$d/expected.json")
	if [ "$got" != "$want" ]; then
		bad "$c" "got $got, want $want"
		continue
	fi
	# the summary for #333 must carry none of the synthetic environment data
	if grep -nE '192\.0\.2\.|example\.test|host=|ip=|Europe|/opt/|qua-333-state' "$d/summary-333.md" > "$T/$c.leak"; then
		bad "$c" "summary-333.md leaks: $(head -n1 "$T/$c.leak")"
		continue
	fi
	ok "$c ($(jq -r .verdict "$d/ac13.json"))"
done

# select-run: the scheduled run of tonight's window, not the admin run-now in it, not another schedule's run
sel=$(python3 -I "$HERE/ac13.py" select-run "$T/runs.json" --schedule 7 --window-start 2037-12-29T20:00:00+00:00 --window-end 2037-12-30T02:30:00+00:00)
if [ "$sel" = 4242 ]; then ok "select-run picks the window's run"; else bad select-run "got '$sel', want 4242"; fi
sel=$(python3 -I "$HERE/ac13.py" select-run "$T/runs.json" --schedule 7 --window-start 2037-12-30T20:00:00+00:00 --window-end 2037-12-31T02:30:00+00:00)
case "$sel" in NONE*) ok "select-run: no run in the window is NONE" ;; *) bad select-run-none "got '$sel'" ;; esac

# the sanitiser refuses a summary that would carry an address, a domain, a host field or a path
leak=$(python3 -I - "$HERE" <<'PY'
import sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import ac13
cases = {"ipv4": "x 192.0.2.7 y", "domain": "see h1.example.test", "host field": "host=h1", "path": "in /var/lib/x",
         "ipv6": "addr 2001:db8::1", "secret": "Bearer abc"}
bad = [k for k, v in cases.items() if k not in ac13.leaks(v)]
clean = ac13.leaks("t+01:02:03 scanned=16/1000 94.04/h v0.8.9m actions.log sha256:" + "a" * 64 + " 2037-12-29T20:00:00Z")
print("ok" if not bad and not clean else "missed %s, false %s" % (bad, clean))
PY
)
if [ "$leak" = ok ]; then ok "sanitiser"; else bad sanitiser "$leak"; fi

# schedule-nights (preflight, owner Q4): windows and cron slots of the three approved nights
while IFS='|' read -r name want sched; do
	printf '%s\n' "$sched" > "$T/sched.json"
	got=$(python3 -I "$HERE/ac13.py" schedule-nights "$T/sched.json" 2037-12-29,2037-12-30,2037-12-31 | grep -c '^FAIL')
	if [ "$got" = "$want" ]; then ok "schedule-nights $name ($got FAIL)"; else bad "schedule-nights $name" "got $got FAIL line(s), want $want"; fi
done <<'CASES'
daily_covers|0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *"}
weekdays_mon_tue|2|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * 1-2"}
slot_late_in_window|3|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 0 * * *"}
slot_before_window|3|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"45 22 * * *"}
disabled|1|{"enabled":false,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *"}
roe_ends_31_12|1|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_valid_until":"2037-12-31T12:00:00Z"}
morning_window|0|{"enabled":true,"timezone":"UTC","window_start":"01:00","window_end":"06:00","cron":"0 1 * * *"}
morning_window_jan_missing|1|{"enabled":true,"timezone":"UTC","window_start":"01:00","window_end":"06:00","cron":"0 1 * 12 *"}
unknown_zone|1|{"enabled":true,"timezone":"Nowhere/Example","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *"}
CASES

echo "selftest: $((N - FAILS))/$N passed"
[ "$FAILS" = 0 ]
