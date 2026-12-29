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
	# numbers the case pins beyond the verdicts (expected.json "data": check -> key -> value)
	dbad=$(jq -r --slurpfile got "$d/ac13.json" '.data | to_entries[] | .key as $k | .value | to_entries[]
		| select(($got[0].checks[$k].data[.key]) != .value) | "check \($k) \(.key)=\($got[0].checks[$k].data[.key]) want \(.value)"' "$d/expected.json")
	if [ -n "$dbad" ]; then
		bad "$c" "$dbad"
		continue
	fi
	# the summary for #333 must carry none of the synthetic environment data: hosts, addresses, paths, the window and
	# its zone offset, the schedule's cron, run and schedule ids
	if grep -nE '192\.0\.2\.|example\.test|host=|ip=|Europe|/opt/|qua-333-state|[0-9]\+00:00|T20:00|0 20|424[0-9]|500[0-9]|schedule 7' "$d/summary-333.md" > "$T/$c.leak"; then
		bad "$c" "summary-333.md leaks: $(head -n1 "$T/$c.leak")"
		continue
	fi
	ok "$c ($(jq -r .verdict "$d/ac13.json"))"
done

# window-runs (variant A): every finished run of the schedule that started in the window, the admin run-now included (the
# analysis excludes it when it matches no slot); not the skipped row, not the night before, not another schedule's run
sel=$(python3 -I "$HERE/ac13.py" window-runs "$T/runs.json" --schedule 7 --window-start 2037-12-29T20:00:00+00:00 --window-end 2037-12-30T02:30:00+00:00 | paste -sd,)
if [ "$sel" = 4242,4243 ]; then ok "window-runs lists the window's finished runs"; else bad window-runs "got '$sel', want 4242,4243"; fi
sel=$(python3 -I "$HERE/ac13.py" window-runs "$T/runs.json" --schedule 7 --window-start 2037-12-30T20:00:00+00:00 --window-end 2037-12-31T02:30:00+00:00)
if [ -z "$sel" ]; then ok "window-runs: no run in the window lists nothing"; else bad window-runs-none "got '$sel'"; fi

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

# schedule-nights (preflight only, owner Q4 as corrected): a cron slot inside each night's window, roe_valid_until at or
# after window_end; a run span under 6 h is a WARN. want = FAIL lines / WARN lines.
while IFS='|' read -r name want sched; do
	printf '%s\n' "$sched" > "$T/sched.json"
	out=$(python3 -I "$HERE/preflight_checks.py" schedule-nights "$T/sched.json" 2037-12-29,2037-12-30,2037-12-31)
	got="$(grep -c '^FAIL' <<<"$out")/$(grep -c '^WARN' <<<"$out")"
	if [ "$got" = "$want" ]; then ok "schedule-nights $name ($got)"; else bad "schedule-nights $name" "got $got FAIL/WARN, want $want"; fi
done <<'CASES'
daily_covers|0/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
window_opens_hours_before_slot|0/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:00","window_end":"08:30","cron":"0 1 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
slot_late_short_span|0/3|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"0 1 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
slot_outside_window|3/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:00","window_end":"08:30","cron":"0 10 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
slot_before_window|3/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"45 22 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
weekdays_mon_tue|2/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * 1-2","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
disabled|1/0|{"enabled":false,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
roe_ends_31_12|1/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2037-12-31T12:00:00Z"}
roe_expired|3/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2037-12-28T00:00:00Z"}
roe_missing|1/0|{"enabled":true,"timezone":"Europe/Warsaw","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner"}
morning_window|0/0|{"enabled":true,"timezone":"UTC","window_start":"01:00","window_end":"07:30","cron":"0 1 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
morning_window_jan_missing|1/0|{"enabled":true,"timezone":"UTC","window_start":"01:00","window_end":"07:30","cron":"0 1 * 12 *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
unknown_zone|1/0|{"enabled":true,"timezone":"Nowhere/Example","window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}
CASES

# scope (preflight only): an owned active scope must exist; counts only. want = verdict of the one line.
while IFS='|' read -r name want sched runs; do
	printf '%s\n' "$sched" > "$T/sched.json"
	printf '%s\n' "$runs" > "$T/runs-scope.json"
	out=$(python3 -I "$HERE/preflight_checks.py" scope "$T/sched.json" "$T/runs-scope.json")
	got=${out%% *}
	if [ "$got" = "$want" ] && ! grep -qE '192\.0\.2\.|198\.51\.100\.|AS6449' <<<"$out"; then ok "scope $name ($got)"; else bad "scope $name" "got '$out', want $want and no prefix"; fi
done <<'CASES'
empty_scope|FAIL|{"id":7,"scope":{"seed_domains":["example.test"],"owned_cidrs":[],"owned_asns":[]}}|[]
owned_cidrs|PASS|{"id":7,"scope":{"seed_domains":[],"owned_cidrs":["192.0.2.0/24","198.51.100.0/24"],"owned_asns":[]}}|[]
asns_with_frozen_prefixes|PASS|{"id":7,"scope":{"owned_cidrs":[],"owned_asns":["AS64496"]}}|[{"id":5,"schedule_id":7,"owned_prefixes":["192.0.2.0/24"]}]
asns_froze_nothing|WARN|{"id":7,"scope":{"owned_cidrs":[],"owned_asns":["AS64496"]}}|[{"id":5,"schedule_id":7,"owned_prefixes":[]}]
CASES

echo "selftest: $((N - FAILS))/$N passed"
[ "$FAILS" = 0 ]
