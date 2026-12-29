#!/usr/bin/env bash
# Self-test of the #333 AC13 evaluation (ac13.py) on synthetic fixtures only (testdata/gen_fixtures.py).
# No Docker, no database, no network (collect-333.sh runs against shell-function stubs). Prints PASS/FAIL per case; exit 0 only when every case passes.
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
	# its zone offset, the schedule's cron, run and schedule ids (hashes dropped first: their hex can spell an id)
	if sed -E 's/[0-9a-f]{64}//g' "$d/summary-333.md" | grep -nE '192\.0\.2\.|example\.test|srv-db0|host=|ip=|Europe|/opt/|qua-333-state|[0-9]\+00:00|T20:00|0 20|424[0-9]|500[0-9]|600[0-9]|70[0-9][0-9]|schedule 7' > "$T/$c.leak"; then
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

# unmatched runs stay excluded, and the summary says how many of which status
if grep -q 'match no expected slot (excluded, e.g. an admin run-now): 2 (failed 1, running 1)' "$T/unmatched_failed_and_running/summary-333.md"; then
	ok "unmatched runs are counted by status"
else
	bad unmatched-status "the summary does not count the unmatched runs by status"
fi
# M2: a manual run in a gap is listed in the report, with times relative to the window start
if grep -qF '| M1 | t+01:51:00 | t+01:58:00 | complete | no | PASS |  |' "$T/manual_in_gap/summary-333.md" &&
	grep -qF '| M1 | t+05:55:00 | t+06:10:00 | complete | no | PASS |  |' "$T/multi_all_slots_pass/summary-333.md"; then
	ok "manual runs are listed in the report"
else
	bad manual-listed "$(grep -F '| M1 |' "$T/manual_in_gap/summary-333.md")"
fi

# the preflight's own window lines (not the fixture's copy) satisfy the night-window condition
cp -r "$T/pass_all" "$T/real-preflight"
printf '%s\n' '{"enabled":true,"timezone":"UTC","window_start":"20:00","window_end":"02:30","cron":"0 20 * * *","roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-01-06T23:59:00Z"}' > "$T/sched-real.json"
{
	python3 -I "$HERE/preflight_checks.py" schedule-nights "$T/sched-real.json" 2037-12-29,2037-12-30,2037-12-31 |
		while read -r v m; do [ "$v" = INFO ] || printf '%s  schedule-window: %s\n' "$v" "$m"; done
	echo "RESULT night 1 preflight: PASS (0 fail, 0 warn). Report: x"
} > "$T/real-preflight/preflight.txt"
python3 -I "$HERE/ac13.py" analyze "$T/real-preflight" > /dev/null 2>&1
got=$(jq -r '"\(.verdict) \(.conditions.night_window.state)"' "$T/real-preflight/ac13.json")
if [ "$got" = "PASS OK" ]; then ok "night window read from preflight_checks.py output"; else bad real-preflight "got '$got', want PASS OK"; fi

# analyze leaves no earlier summary or result behind when it refuses or crashes
for mode in refused crashed; do
	d="$T/stale-$mode"
	cp -r "$T/pass_all" "$d"
	echo "stale night: PASS" > "$d/summary-333.md"
	echo '{"verdict":"STALE"}' > "$d/ac13.json"
	if [ "$mode" = refused ]; then
		jq -c '.pinned = "h1.example.test"' "$T/pass_all/meta.json" > "$d/meta.json" # a domain in the summary: refused
	else
		echo '[1]' > "$d/meta.json"
	fi
	python3 -I "$HERE/ac13.py" analyze "$d" > /dev/null 2>&1; rc=$?
	if [ "$rc" != 0 ] && [ ! -e "$d/summary-333.md" ] && ! grep -qs STALE "$d/ac13.json"; then
		ok "analyze $mode: no stale summary or result"
	else
		bad "stale-$mode" "rc=$rc, left: $(cd "$d" && ls summary-333.md ac13.json 2>/dev/null | tr '\n' ' ')"
	fi
done

# ---- collect-333.sh against stub docker and curl (exported shell functions: nothing real is contacted); the artifacts
# are a real zip, unpacked by the collector's own stdlib unpacker -----------------------------------------------------
C="$T/collector"
mkdir -p "$C/deploy" "$C/state/baseline"
cp -r "$T/pass_all" "$C/src"
printf 'POSTGRES_USER=u\nPOSTGRES_PASSWORD=x\nPOSTGRES_DB=d\n' > "$C/deploy/.env"
printf 'Authorization: Bearer synthetic\n' > "$C/auth"
jq '. + {id: 7, scope: {owned_cidrs: ["192.0.2.0/24"]}, prompt: ""}' "$C/src/schedule-settings.json" > "$C/schedule.json"
jq -cS '.scope' "$C/schedule.json" | sha256sum | cut -c1-64 > "$C/state/baseline/scope.sha256"
jq -cS 'del(.last_slot) | .scope = "<hashed>" | .prompt = (.prompt | length)' "$C/schedule.json" | sha256sum | cut -c1-64 > "$C/state/baseline/schedule.sha256"
cp "$C/src/preflight.txt" "$C/state/preflight-night1-20261229T200000Z.txt"
curl() {
	local out="" url=""
	while [ $# -gt 0 ]; do
		case "$1" in
		-o) out=$2; shift 2 ;;
		--max-time | -H) shift 2 ;;
		-*) shift ;;
		*) url=$1; shift ;;
		esac
	done
	case "$url" in
	*/api/asm/schedules) [ "$BROKEN" != 1 ] && echo '[{"id": 8, "name": "other-secret-name"}, {"id": 7, "name": "n"}]' ;;
	*/api/asm/schedules/8/runs'?limit=500') echo '[{"id": 6001, "schedule_id": 8, "status": "complete", "started_at": "2037-12-28T20:00:00Z", "finished_at": "2037-12-28T21:00:00Z", "stop_reason": "other-secret-reason"}]' ;;
	*'/runs?limit=500') cat "$C/src/runs.json" ;;
	*/api/asm/schedules/7) [ "$BROKEN" != 1 ] && cat "$C/schedule.json" ;;
	*/artifacts.zip)
		if [ "$BROKEN" = 0 ] || [ "$BROKEN" = 3 ]; then
			python3 -I -c 'import os, sys, zipfile
src, out, evil = sys.argv[1], sys.argv[2], sys.argv[3] == "3"
with zipfile.ZipFile(out, "w") as z:
    for n in sorted(os.listdir(src)):
        z.write(os.path.join(src, n), n)
    if evil:
        z.writestr("../evil-e2e", "x")' "$C/src/runs/4242/artifacts" "$out" "$BROKEN"
		else
			echo partial > "$out"
			return 18 # a partial transfer
		fi ;;
	*/api/asm/runs/4242) cat "$C/src/runs/4242/run-full.json" ;;
	*) return 22 ;;
	esac
}
docker() {
	[ "$BROKEN" != 1 ] || return 1
	case "$*" in
	"compose ps -q artex") echo cid ;;
	*'{{.Image}}'*) echo img ;;
	"image inspect"*) cat "$C/src/image-after.txt" ;;
	*StartedAt*) cat "$C/src/container-started.txt" ;;
	*Config.Env*) echo ARTEX_ASM_FILTERED_PROBE=1 ;;
	"compose logs"*--since*) cat "$C/src/server.log" ;;
	"compose logs"*) cat "$C/src/server-log-earliest.txt" ;;
	"compose exec"*)
		local sql
		sql=$(cat)
		case "$sql" in
		*'md5(o.evidence_ref)'*) cat "$C/src/runs/4242/scan-ends.txt" ;;
		*parallel_scans*) cat "$C/src/runs/4242/context-hints.txt" ;;
		*ROLLUP*) echo ;;
		*'SELECT count(*)'*) cat "$C/src/runs/4242/interrupted-total.txt" ;;
		esac
		;;
	*) return 1 ;;
	esac
}
export -f curl docker
export C
collect() { # collect BROKEN(0 nothing, 1 docker, schedule, artifacts; 2 artifacts only; 3 an unsafe archive) WINDOW_START STATE_DIR
	(cd "$C/deploy" && BROKEN=$1 bash "$HERE/collect-333.sh" --night 1 --schedule 7 --auth "$C/auth" --window-start "$2" \
		--window-end 2037-12-30T02:30:00+00:00 --state "$3" --out "$C/out" --api http://127.0.0.1:9) > "$C/log" 2>&1 || return
	# the collector stamps collected_at with the real clock; judge the collection as made after the synthetic night
	jq '.collected_at = "2037-12-30T06:00:00Z"' "$C/out/meta.json" > "$C/meta.json" && cp "$C/meta.json" "$C/out/meta.json"
	python3 -I "$HERE/ac13.py" analyze "$C/out" >> "$C/log" 2>&1
}
verdict() { jq -r .verdict "$C/out/ac13.json" 2>/dev/null || echo none; }
DERIVED="other-runs.json server.log server-log-earliest.txt image-after.txt container-started.txt asm-env.txt schedule-settings.json preflight.txt
runs/4242/artifacts runs/4242/artifacts.zip"

collect 0 2037-12-29T20:00:00+00:00 "$C/state"; rc=$?
if [ "$rc" = 0 ] && [ "$(verdict)" = PASS ]; then ok "collector: a complete collection"; else bad "collector complete" "rc=$rc verdict=$(verdict): $(tail -n3 "$C/log")"; fi
# the collector records the log period it asked docker for (owner decision 2026-12-29: completeness of that period)
if [ "$(jq -r '.log_since + " " + (.log_until | type)' "$C/out/meta.json" 2>/dev/null)" = "2037-12-29T20:00:00Z string" ] &&
	[ "$(jq -r .checks.\"3\".data.log_period_complete "$C/out/ac13.json")" = true ]; then
	ok "collector: records the log collection period"
else
	bad "collector log period" "$(jq -c '{log_since, log_until}' "$C/out/meta.json" 2>&1)"
fi
# M3: the other schedules' runs, with id, status, start and end only; nothing of them in the summary
if [ "$(jq -c . "$C/out/other-runs.json" 2>/dev/null)" = '{"complete":true,"schedules":[{"rows":[{"id":6001,"status":"complete","started_at":"2037-12-28T20:00:00Z","finished_at":"2037-12-28T21:00:00Z"}]}]}' ] &&
	! grep -rq 'other-secret' "$C/out" && [ ! -e "$C/out/.schedules.json" ] &&
	[ "$(jq -r .checks.\"2\".data.other_schedules_verified "$C/out/ac13.json")" = true ]; then
	ok "collector: keeps only the minimum of the other schedules' runs"
else
	bad "collector other schedules" "$(cat "$C/out/other-runs.json" 2>&1)"
fi

# a second collection into the same directory with only the artifacts failing: the earlier actions.log must not count
collect 2 2037-12-29T20:00:00+00:00 "$C/state"; rc=$?
if [ "$(verdict)" = INCONCLUSIVE ] && [ ! -e "$C/out/runs/4242/artifacts" ] && [ ! -e "$C/out/runs/4242/artifacts.zip" ]; then
	ok "collector: artifacts that failed to unzip are not taken from the earlier collection"
else
	bad "collector stale artifacts" "rc=$rc verdict=$(verdict)"
fi

# the download succeeds but the archive carries a ".." member: nothing of it is unpacked, the night is not PASS
collect 0 2037-12-29T20:00:00+00:00 "$C/state"
collect 3 2037-12-29T20:00:00+00:00 "$C/state"; rc=$?
c2=$(jq -r '.checks["2"].verdict' "$C/out/ac13.json" 2>/dev/null)
if [ "$(verdict)" = INCONCLUSIVE ] && [ "$c2" = INCONCLUSIVE ] && [ ! -e "$C/out/runs/4242/artifacts" ] &&
	[ ! -e "$C/out/runs/evil-e2e" ] && [ ! -e "$C/out/runs/4242/evil-e2e" ] && grep -q 'cannot fetch the artifacts' "$C/log"; then
	ok "collector: a downloaded but unsafe archive is not unpacked (INCONCLUSIVE)"
else
	bad "collector unsafe archive" "rc=$rc verdict=$(verdict) check2=$c2"
fi

# the next one: docker, the schedule and the artifacts fail, no preflight report
mkdir -p "$C/empty-state"
collect 0 2037-12-29T20:00:00+00:00 "$C/state"
collect 1 2037-12-29T20:00:00+00:00 "$C/empty-state"; rc=$?
left=""
for f in $DERIVED; do [ ! -e "$C/out/$f" ] || left="$left $f"; done
if [ -z "$left" ] && [ "$(verdict)" = INCONCLUSIVE ] && [ "$(jq -r '.log_since, .log_until' "$C/out/meta.json")" = "null
null" ] && [ ! -e "$C/out/other-runs.json" ]; then
	ok "collector: a failed re-collection leaves nothing of the earlier one, and no log period"
else
	bad "collector re-collection" "rc=$rc verdict=$(verdict), left:$left"
fi

# a window start that date(1) accepts and ac13.py rejects: window-runs fails and so must the collector
collect 0 "2037-12-29 20:00" "$C/state"; rc=$?
if [ "$rc" != 0 ] && [ ! -e "$C/out/summary-333.md" ] && [ ! -e "$C/out/ac13.json" ]; then
	ok "collector: a failing window-runs stops the collection"
else
	bad "collector window-runs" "rc=$rc, verdict=$(verdict): $(tail -n3 "$C/log")"
fi
unset -f curl docker

# the collector's stdlib unpacker (the QUA host has no unzip): a good archive unpacks byte for byte; an absolute or ".."
# member, a backslash name, a drive letter, a link, a duplicate, a corrupt member, a non-zip or an archive over the size
# cap rejects the whole archive and leaves no directory behind
Z="$T/unpack"
mkdir -p "$Z"
python3 -I - "$Z" <<'ZIPS'
import os, stat, sys, warnings, zipfile
warnings.simplefilter("ignore")
z = sys.argv[1]
def mk(name, members):
    with zipfile.ZipFile(os.path.join(z, name), "w") as f:
        for n, data, *mode in members:
            i = zipfile.ZipInfo(n)
            if mode:
                i.external_attr = mode[0] << 16
            f.writestr(i, data)
mk("good.zip", [("actions.log", "2037-12-29T20:00:20Z tool=asm_get_context ok\n"), ("summary.md", "# Run\n")])
mk("abs.zip", [(os.path.join(os.path.dirname(z), "evil-abs"), "x")])
mk("unknown.zip", [("actions.log", "x"), ("notes.txt", "x")])
mk("dotdot.zip", [("ok.txt", "x"), ("../evil", "x")])
mk("dotdot_mid.zip", [("a/../../evil", "x")])
mk("backslash.zip", [("..\\evil", "x")])
mk("drive.zip", [("C:/evil", "x")])
mk("link.zip", [("lnk", "/etc/passwd", stat.S_IFLNK | 0o777)])
mk("dup.zip", [("summary.md", "1"), ("summary.md", "2")])
data = open(os.path.join(z, "good.zip"), "rb").read()
i = data.find(b"# Run")
open(os.path.join(z, "corrupt.zip"), "wb").write(data[:i] + b"# Rux" + data[i + 5:])
open(os.path.join(z, "notzip.zip"), "w").write("partial")
ZIPS
UNPACK_SRC=$(sed -n '/^UNPACK_MAX_BYTES=/p; /^unpack() {/,/^}/p' "$HERE/collect-333.sh")
outside() { [ -e "$Z/evil" ] || [ -e "$T/evil" ] || [ -e "$T/evil-abs" ]; }
upres=$(cd "$Z" && eval "$UNPACK_SRC" && {
	if unpack good.zip out-good 2>/dev/null && [ "$(cat out-good/summary.md)" = "# Run" ] &&
		grep -q 'tool=asm_get_context ok' out-good/actions.log; then printf 'good=ok '; else printf 'good=BAD '; fi
	# an EMPTY existing directory: os.rename would replace it silently, so only the explicit check refuses it
	mkdir -p out-exists
	if unpack good.zip out-exists 2>/dev/null || [ -n "$(ls -A out-exists)" ]; then
		printf 'exists=BAD '
	else
		printf 'exists=ok '
	fi
	for b in abs unknown dotdot dotdot_mid backslash drive link dup corrupt notzip; do
		if unpack "$b.zip" "out-$b" 2>/dev/null || [ -e "out-$b" ] || outside; then
			printf '%s=BAD ' "$b"
		else
			printf '%s=ok ' "$b"
		fi
	done
	if UNPACK_MAX_BYTES=10 unpack good.zip out-cap 2>/dev/null || [ -e out-cap ]; then printf 'cap=BAD'; else printf 'cap=ok'; fi
	if find . -maxdepth 1 -name '.unpack-*' | grep -q .; then printf ' tmp-left=BAD'; fi
})
if [[ "$upres" != *BAD* ]]; then ok "collector unpacks artifacts.zip with stdlib, rejects unsafe archives ($upres)"; else bad unpack "$upres"; fi

# each layer of the unpacker on its own (G2): the function with the other layers cut out must still reject what that
# layer is for, and the mutation must really have changed the function
layer() { # layer NAME SED_EDITS ZIPS... (SED_EDITS: one sed edit per line): unpack with the edited function; every ZIP must be rejected, nothing written outside
	local name=$1 script=$2 src res="" e
	shift 2
	# every edit on its own must change the function, or the layer would not be isolated
	mapfile -t edits <<<"$script" # one sed edit per line
	for e in "${edits[@]}"; do
		if [ "$(sed -E "$e" <<<"$UNPACK_SRC")" = "$UNPACK_SRC" ]; then bad "unpack layer $name" "edit '$e' did not apply"; return; fi
	done
	src=$(sed -E "$script" <<<"$UNPACK_SRC")
	res=$(cd "$Z" && eval "$src" && for b in "$@"; do
		rm -rf "out-L-$b"
		if unpack "$b.zip" "out-L-$b" 2>/dev/null || [ -e "out-L-$b" ] || outside; then printf '%s=BAD ' "$b"; else printf '%s=ok ' "$b"; fi
	done)
	if [[ "$res" != *BAD* ]]; then ok "unpack layer $name alone ($res)"; else bad "unpack layer $name" "$res"; fi
}
NO_ALLOW='/if n not in NAMES:/{N;d}'
NO_NAME_CHECKS='s/if \(not n or n\.startswith/if False and (not n or n.startswith/'
NO_DOTDOT='s/ or "\.\." in parts//'
NO_RESOLVED='s/if os\.path\.commonpath\(\[root, target\]\) != root:/if False:/'
# the allow-list alone rejects every name that is not a run file
layer allow-list "$NO_NAME_CHECKS"$'\n'"$NO_RESOLVED" abs unknown dotdot dotdot_mid backslash drive link
# the name checks alone reject absolute, "..", backslash, drive-letter and link members
layer name-checks "$NO_ALLOW"$'\n'"$NO_RESOLVED" abs dotdot dotdot_mid backslash drive link
# without the allow-list and without the ".." check, the resolved-path check still stops ".." members
layer resolved-path-without-dotdot "$NO_ALLOW"$'\n'"$NO_DOTDOT" dotdot dotdot_mid
# the resolved-path check alone (no allow-list, no name checks) stops every member that would land outside
layer resolved-path "$NO_ALLOW"$'\n'"$NO_NAME_CHECKS" abs dotdot dotdot_mid
# control: with all three layers cut, a ".." member does escape, so the checks above can see an escape
ctl=$(cd "$Z" && eval "$(sed -E "$NO_ALLOW"$'\n'"$NO_NAME_CHECKS"$'\n'"$NO_RESOLVED" <<<"$UNPACK_SRC")" && unpack dotdot.zip out-ctl 2>/dev/null; outside && echo escaped)
rm -rf "$Z/evil" "$Z/out-ctl"
if [ "$ctl" = escaped ]; then ok "unpack: with every layer cut a '..' member escapes (control)"; else bad "unpack control" "no escape seen: the layer cases may not detect one"; fi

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

# window dates (v0.8.9m asm/window.go and asm/cron.go, local times through Go's time.Date): which night a window and a
# slot belong to. want = FAIL/WARN counts; the pattern must appear in the output (UTC instants).
W='"roe_id":"RoE-1","roe_approver":"owner","roe_valid_until":"2038-12-31T23:59:00Z","enabled":true,"timezone":"Europe/Warsaw"'
while IFS='|' read -r name nights want pat sched; do
	printf '{%s,%s}\n' "$W" "$sched" > "$T/sched.json"
	out=$(python3 -I "$HERE/preflight_checks.py" schedule-nights "$T/sched.json" "$nights")
	got="$(grep -c '^FAIL' <<<"$out")/$(grep -c '^WARN' <<<"$out")"
	if [ "$got" = "$want" ] && grep -qF -- "$pat" <<<"$out"; then ok "window-dates $name"; else bad "window-dates $name" "got $got, want $want and '$pat': $(head -c 300 <<<"$out")"; fi
done <<'CASES'
slot_just_before_midnight|2037-12-29|0/1|(2037-12-29T22:15:00Z to 2037-12-30T04:41:00Z); use these as --window-start/--window-end: 1 slot(s), first 2037-12-29T22:59:00Z|"window_start":"23:15","window_end":"05:41","cron":"59 23 * * *"
slot_just_after_midnight|2037-12-29|0/1|1 slot(s), first 2037-12-29T23:01:00Z|"window_start":"23:15","window_end":"05:41","cron":"1 0 * * *"
window_end_next_day_morning_start|2037-12-29|0/0|(2037-12-29T09:00:00Z to 2037-12-30T04:00:00Z)|"window_start":"10:00","window_end":"05:00","cron":"0 10 * * *"
window_23_to_0830|2037-12-29|0/0|(2037-12-29T22:00:00Z to 2037-12-30T07:30:00Z)|"window_start":"23:00","window_end":"08:30","cron":"0 1 * * *"
new_year_slot_only_jan_1|2037-12-29,2037-12-30,2037-12-31|2/0|night 2037-12-31: window 2038-01-01T00:00:00+01:00 to|"window_start":"00:00","window_end":"06:00","cron":"0 0 1 1 *"
new_year_night_3|2037-12-31|0/0|(2037-12-31T22:15:00Z to 2038-01-01T04:41:00Z); use these as --window-start/--window-end: 3 slot(s), first 2037-12-31T22:15:00Z|"window_start":"23:15","window_end":"05:41","cron":"15 23,0,2 * * *"
dst_spring_gap_no_slot|2027-03-27|1/0|no cron slot inside the window|"window_start":"23:15","window_end":"05:41","cron":"30 2 * * *"
dst_autumn_ambiguous_one_slot|2027-10-30|0/1|1 slot(s), first 2027-10-31T01:30:00Z|"window_start":"23:15","window_end":"05:41","cron":"30 2 * * *"
equal_start_end_refused|2037-12-29|1/0|window_start equals window_end|"window_start":"23:15","window_end":"23:15","cron":"15 23 * * *"
CASES

# retention (owner: retention_runs and actions_log_runs approved before the freeze): each at least one night's expected
# runs + 2; want = FAIL/WARN counts
while IFS='|' read -r name want sched; do
	printf '{%s,%s}\n' "$W" "$sched" > "$T/sched.json"
	out=$(python3 -I "$HERE/preflight_checks.py" retention "$T/sched.json" 2037-12-29,2037-12-30,2037-12-31)
	got="$(grep -c '^FAIL' <<<"$out")/$(grep -c '^WARN' <<<"$out")"
	if [ "$got" = "$want" ]; then ok "retention $name ($got)"; else bad "retention $name" "got $got, want $want: $out"; fi
done <<'CASES'
sixty_covers_three_slots|0/0|"window_start":"23:15","window_end":"05:41","cron":"15 23,0,2 * * *","retention_runs":60,"actions_log_runs":60
default_three_too_few|1/0|"window_start":"23:15","window_end":"05:41","cron":"15 23,0,2 * * *","retention_runs":10,"actions_log_runs":3
both_too_few|2/0|"window_start":"23:15","window_end":"05:41","cron":"*/10 * * * *","retention_runs":30,"actions_log_runs":30
run_list_may_be_cut|2/1|"window_start":"23:15","window_end":"05:41","cron":"* * * * *","retention_runs":60,"actions_log_runs":60
unreadable|1/0|"window_start":"23:15","window_end":"05:41","cron":"15 23 * * *","retention_runs":60
CASES

# backup: a large dump, so a reader that stops early (gzip -dc | head under pipefail) really gets SIGPIPE (141); the
# check reads the whole archive and still requires the completion line
B="$T/backup"
mkdir -p "$B"
{
	printf -- '--\n-- PostgreSQL database dump\n--\n'
	python3 -I -c 'import sys; w = sys.stdout.write
for i in range(400000): w("INSERT INTO synthetic VALUES (%d, %r);\n" % (i, "x" * 40))'
	printf -- '--\n-- PostgreSQL database dump complete\n--\n'
} | gzip -1 > "$B/full.sql.gz"
( set -o pipefail; gzip -dc "$B/full.sql.gz" | head -n 40 | grep -q 'PostgreSQL database dump' ); rc=$?
if [ "$rc" != 0 ]; then ok "backup: the old gzip|head check fails on a large dump (exit $rc, reproduced)"; else bad backup-repro "gzip|head did not fail"; fi
if python3 -I "$HERE/preflight_checks.py" backup "$B/full.sql.gz" > "$B/out" && grep -q '^PASS' "$B/out"; then ok "backup: large complete dump PASS"; else bad backup-full "$(cat "$B/out")"; fi
head -c $(($(stat -c %s "$B/full.sql.gz") / 2)) "$B/full.sql.gz" > "$B/cut.sql.gz"
if ! python3 -I "$HERE/preflight_checks.py" backup "$B/cut.sql.gz" > "$B/out"; then ok "backup: truncated archive FAIL"; else bad backup-cut "$(cat "$B/out")"; fi
gzip -dc "$B/full.sql.gz" | sed '$d' | sed '$d' | gzip -1 > "$B/nocomplete.sql.gz"
if ! python3 -I "$HERE/preflight_checks.py" backup "$B/nocomplete.sql.gz" > "$B/out" && grep -q 'completion line' "$B/out"; then ok "backup: no completion line FAIL"; else bad backup-nocomplete "$(cat "$B/out")"; fi
printf 'not a dump\n' | gzip > "$B/other.sql.gz"
if ! python3 -I "$HERE/preflight_checks.py" backup "$B/other.sql.gz" > "$B/out" && grep -q 'start like a pg_dump' "$B/out"; then ok "backup: not a pg_dump FAIL"; else bad backup-other "$(cat "$B/out")"; fi
printf 'plain' > "$B/plain.sql.gz"
if ! python3 -I "$HERE/preflight_checks.py" backup "$B/plain.sql.gz" > /dev/null; then ok "backup: not gzip FAIL"; else bad backup-plain "accepted"; fi

# collect-333.sh reads .env as data (G3 M3): last KEY=VALUE wins, quotes removed, nothing expanded or executed
E2="$T/envtest"
mkdir -p "$E2"
printf '%s\n' '# comment' 'POSTGRES_USER=u1' 'export POSTGRES_DB="d1"' "POSTGRES_PASSWORD='p\$(touch $E2/pwned)\`touch $E2/pwned2\`x'" 'POSTGRES_USER=u2' 'NOT A PAIR' > "$E2/.env"
envres=$(cd "$E2" && eval "$(sed -n '/^envget() {/,/^}/p' "$HERE/collect-333.sh")" && printf '%s|%s|%s' "$(envget POSTGRES_USER)" "$(envget POSTGRES_DB)" "$(envget POSTGRES_PASSWORD)")
if [ "$envres" = "u2|d1|p\$(touch $E2/pwned)\`touch $E2/pwned2\`x" ] && [ ! -e "$E2/pwned" ] && [ ! -e "$E2/pwned2" ]; then ok "collector .env parsed as data"; else bad env-parse "got '$envres'"; fi

echo "selftest: $((N - FAILS))/$N passed"
[ "$FAILS" = 0 ]
