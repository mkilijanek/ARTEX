#!/usr/bin/env bash
# Evidence collection for one #333 AC13 QUA field night (runbook docs/runbooks/qua-333-field-nights.md).
#
# Run on the QUA host, in the deployment directory, after the night's window has closed and its runs have finished
# (the morning after: the schedule keeps actions.log only for its last actions_log_runs runs, 3 by default, so a night
# with more runs than that loses the oldest runs' actions.log and their checks 1 and 2 become INCONCLUSIVE).
# It collects every finished run of the schedule that started in the window (owner decision 2026-12-29, variant A);
# ac13.py matches them to the schedule's cron slots in the window and gives one verdict for the night.
#
# Read-only towards ARTEX: it reads the local API (GET only), the compose logs, the runs' artifacts and, with SELECT
# only, the runs' conversations and observations in the database. It never starts or stops a run, never changes configuration and never
# contacts a scan target. It writes only the evidence directory (mode 0700).
#
# Usage:
#   scripts/qua/collect-333.sh --night N --schedule SID --auth FILE \
#       --window-start "<RFC3339 start>" --window-end "<RFC3339 end>"
# Options:
#   --night N            1, 2 or 3.
#   --schedule SID       the ASM schedule id.
#   --auth FILE          mode-0600 file with one line "Authorization: Bearer <admin token>".
#   --window-start/end   tonight's window (RFC3339 with offset): the schedule's occurrence, as the preflight prints it.
#   --pinned DIGEST      the pinned artex digest (default: v0.8.9m from the release notes).
#   --state DIR          the preflight state directory (default ./qua-333-state).
#   --out DIR            evidence directory (default ./qua-night-N).
#   --api URL            ARTEX base URL (default http://127.0.0.1:8787).
#
# Output: the private evidence directory, with ac13.json (full result) and summary-333.md (sanitised: no hostnames,
# addresses, domains, targets, tokens or paths) to post on #333. Exit 0 when the summary was written.
set -uo pipefail
umask 077

PUBLISHED_ARTEX_DIGEST=sha256:9f061db61601b4cef713c27e59f0e592dcee7f26cde358440336a4f6fb37ff1f
HERE=$(cd "$(dirname "$0")" && pwd)
NIGHT="" SID="" AUTH="" WS="" WE="" PINNED="$PUBLISHED_ARTEX_DIGEST" STATE="./qua-333-state" OUT="" API="http://127.0.0.1:8787"
usage() { awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2; exit 2; }
while [ $# -gt 0 ]; do
	case "$1" in
	--night) NIGHT="${2:-}"; shift 2 ;;
	--schedule) SID="${2:-}"; shift 2 ;;
	--auth) AUTH="${2:-}"; shift 2 ;;
	--window-start) WS="${2:-}"; shift 2 ;;
	--window-end) WE="${2:-}"; shift 2 ;;
	--pinned) PINNED="${2:-}"; shift 2 ;;
	--state) STATE="${2:-}"; shift 2 ;;
	--out) OUT="${2:-}"; shift 2 ;;
	--api) API="${2:-}"; shift 2 ;;
	-h | --help) usage ;;
	*) echo "unknown option: $1" >&2; usage ;;
	esac
done
case "$NIGHT" in 1 | 2 | 3) ;; *) echo "--night must be 1, 2 or 3" >&2; usage ;; esac
[[ "$SID" =~ ^[0-9]+$ ]] || { echo "--schedule must be a schedule id" >&2; usage; }
[[ "$PINNED" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "--pinned must be sha256:<64 hex>" >&2; usage; }
[ -r "$AUTH" ] || { echo "--auth must name a readable header file" >&2; usage; }
if ! date -d "$WS" +%s >/dev/null 2>&1 || ! date -d "$WE" +%s >/dev/null 2>&1; then echo "--window-start/--window-end must be dates" >&2; usage; fi
for t in docker jq curl sha256sum python3; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done

E="${OUT:-qua-night-$NIGHT}"
mkdir -p "$E" && chmod 700 "$E"
A=(-fsS --max-time 60 -H @"$AUTH")
note() { printf '%s\n' "$*" >&2; }
# unpack ZIP DIR: the run's artifacts.zip into DIR with Python's zipfile (the host need not have unzip). Every member is
# CRC-checked. The whole archive is rejected by any of three independent layers: a member that is not one of the six run
# files v0.8.9m writes (db/asm.go ASMArtifactNames, flat names only: server/asm_api.go asmZipEntryName); an absolute
# name, a ".." component, a backslash, a drive letter or a link; a name that resolves outside DIR. Also by more than
# UNPACK_MAX_BYTES uncompressed, a duplicate name or an existing DIR. DIR appears only when everything was written.
UNPACK_MAX_BYTES=$((2 * 1024 * 1024 * 1024))
unpack() {
	python3 -I -c '
import os, shutil, stat, sys, tempfile, zipfile
src, dest, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
NAMES = ("actions.log", "assets.json", "findings.json", "changes.json", "summary.md", "coverage.json")
def bad(why):
    sys.exit("unpack: " + why)
try:
    zf = zipfile.ZipFile(src)
except (OSError, zipfile.BadZipFile) as e:
    bad("not a readable zip (%s)" % type(e).__name__)
with zf:
    infos = zf.infolist()
    total = 0
    for i in infos:
        n = i.filename
        if n not in NAMES:
            bad("member that is not a run file rejected")
        parts = n.split("/")
        if (not n or n.startswith("/") or "\\" in n or ":" in parts[0] or ".." in parts
                or stat.S_ISLNK(i.external_attr >> 16)):
            bad("unsafe member name rejected")
        total += i.file_size
        if total > cap:
            bad("archive larger than the cap")
    if os.path.lexists(dest):
        bad("destination already exists")
    parent = os.path.dirname(os.path.abspath(dest))
    tmp = tempfile.mkdtemp(prefix=".unpack-", dir=parent)
    try:
        root = os.path.realpath(tmp)
        for i in infos:
            target = os.path.realpath(os.path.join(root, i.filename))
            if os.path.commonpath([root, target]) != root:
                bad("member outside the destination rejected")
            if i.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(i) as r, open(target, "xb") as w:
                shutil.copyfileobj(r, w)
        os.rename(tmp, dest)
    except BaseException as e:
        shutil.rmtree(tmp, ignore_errors=True)
        if isinstance(e, SystemExit):
            raise
        bad("cannot unpack (%s)" % type(e).__name__)
' "$1" "$2" "$UNPACK_MAX_BYTES"
}
# envget KEY: the value of KEY in ./.env, read as data: KEY=VALUE lines only (an optional "export "), the last one wins,
# one pair of surrounding quotes removed; no expansion, no command substitution, nothing executed. Never printed.
envget() {
	local line k v val=""
	[ -r ./.env ] || return 0
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%$'\r'}
		line=${line#export }
		[[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || continue
		k=${line%%=*}
		[ "$k" = "$1" ] || continue
		v=${line#*=}
		if [[ "$v" =~ ^\"(.*)\"$ ]] || [[ "$v" =~ ^\'(.*)\'$ ]]; then v=${BASH_REMATCH[1]}; fi
		val=$v
	done < ./.env
	printf '%s' "$val"
}

# Nothing of an earlier collection into this directory may be read as tonight's: every file written below is removed
# first, so a command that fails leaves its file absent (ac13.py: INCONCLUSIVE). Only what this script writes.
(cd "$E" && rm -rf runs/[0-9]* && rm -f runs.json other-runs.json .schedules.json .other.jsonl .schedule.json schedule-settings.json schedule-check.txt preflight.txt \
	image-after.txt container-started.txt asm-env.txt server.log server-log-earliest.txt meta.json SHA256SUMS .sums.tmp \
	ac13.json summary-333.md) || { note "cannot clear the earlier collection in $E"; exit 1; }

# ---- the runs of tonight's window (owner decision 2026-12-29, variant A: all runs of the schedule in the window) -------
# limit=500 is the most the API returns; ac13.py refuses a list cut before the window start (INCONCLUSIVE)
curl "${A[@]}" "$API/api/asm/schedules/$SID/runs?limit=500" > "$E/runs.json" || { note "cannot list the runs of schedule $SID"; exit 1; }
# captured first: mapfile does not see the exit status of a process substitution
RUN_IDS=$(python3 -I "$HERE/ac13.py" window-runs "$E/runs.json" --schedule "$SID" --window-start "$WS" --window-end "$WE") || exit 1
mapfile -t RIDS < <(printf '%s' "$RUN_IDS")
for r in "${RIDS[@]}"; do [[ "$r" =~ ^[0-9]+$ ]] || { note "unexpected run id"; exit 1; }; done
note "finished runs of the schedule in the window: ${#RIDS[@]} (unfinished, skipped and missing slots are judged by ac13.py)"

# ---- the other schedules' runs (owner decision M3, 2026-12-29): GET only, and only each run's id, status, start and end
# are kept (no schedule names, scope or ids). ac13.py makes check 2 INCONCLUSIVE when one ran at the same time as a
# measured run, and when this file is missing or not complete (concurrency then cannot be verified).
other_runs() {
	local oid ids
	curl "${A[@]}" "$API/api/asm/schedules" > "$E/.schedules.json" || return 1
	ids=$(jq -r --argjson sid "$SID" 'if type == "array" then .[] | .id | select(. != $sid) else error("not a list") end' "$E/.schedules.json") || return 1
	: > "$E/.other.jsonl"
	for oid in $ids; do
		[[ "$oid" =~ ^[0-9]+$ ]] || return 1
		curl "${A[@]}" "$API/api/asm/schedules/$oid/runs?limit=500" |
			jq -c 'if type == "array" then {rows: [.[] | {id, status, started_at, finished_at}]} else error("not a list") end' \
				>> "$E/.other.jsonl" || return 1
	done
	jq -s -c '{complete: true, schedules: .}' "$E/.other.jsonl" > "$E/other-runs.json"
}
if ! other_runs; then
	rm -f "$E/other-runs.json"
	note "cannot read the other schedules' runs: check 2 will be INCONCLUSIVE"
fi
rm -f "$E/.schedules.json" "$E/.other.jsonl"

# ---- schedule and scope compared with night 1 (hashes only) ------------------------------------------------------------
SCOPE_HASH=""
if curl "${A[@]}" "$API/api/asm/schedules/$SID" > "$E/.schedule.json"; then
	SCOPE_HASH=$(jq -cS '.scope' "$E/.schedule.json" | sha256sum | cut -c1-64)
	SCHED_HASH=$(jq -cS 'del(.last_slot) | .scope = "<hashed>" | .prompt = (.prompt | length)' "$E/.schedule.json" | sha256sum | cut -c1-64)
	jq -cS '{enabled, cron, timezone, window_start, window_end, limits, retention_runs, actions_log_runs, inventory_size}' "$E/.schedule.json" > "$E/schedule-settings.json" || rm -f "$E/schedule-settings.json"
	rm -f "$E/.schedule.json"
	B="$STATE/baseline"
	{
		if [ -f "$B/scope.sha256" ]; then [ "$SCOPE_HASH" = "$(cat "$B/scope.sha256")" ] && echo scope=same || echo scope=changed; else echo scope=unknown; fi
		if [ -f "$B/schedule.sha256" ]; then [ "$SCHED_HASH" = "$(cat "$B/schedule.sha256")" ] && echo schedule=same || echo schedule=changed; else echo schedule=unknown; fi
	} > "$E/schedule-check.txt"
else
	printf 'scope=unknown\nschedule=unknown\n' > "$E/schedule-check.txt"
fi
# this night's preflight report (the newest one)
PF=$(find "$STATE" -maxdepth 1 -name "preflight-night$NIGHT-*.txt" 2>/dev/null | sort | tail -n1)
if [ -n "$PF" ]; then cp "$PF" "$E/preflight.txt" || rm -f "$E/preflight.txt"; fi

# ---- the image and container after the night ---------------------------------------------------------------------------
CID=$(docker compose ps -q artex 2>/dev/null | head -n1)
if [ -n "$CID" ]; then
	IMG=$(docker inspect --format '{{.Image}}' "$CID")
	docker image inspect --format '{{join .RepoDigests "\n"}}' "$IMG" > "$E/image-after.txt" || rm -f "$E/image-after.txt"
	docker inspect --format '{{.State.StartedAt}}' "$CID" > "$E/container-started.txt" || rm -f "$E/container-started.txt"
	docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$CID" | grep -E '^ARTEX_ASM_(PARALLEL_SCANS|FILTERED_PROBE)=' > "$E/asm-env.txt"
	[ "${PIPESTATUS[0]}" = 0 ] || rm -f "$E/asm-env.txt" # no matching variable is normal; a failed inspect is not
fi

COLLECTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)
LAST=$(date -d "$WE" +%s)
for RID in "${RIDS[@]}"; do
	R="$E/runs/$RID"
	mkdir -p "$R"
	curl "${A[@]}" "$API/api/asm/runs/$RID" > "$R/run-full.json" || { rm -f "$R/run-full.json"; note "cannot read run $RID"; }
	if ! { curl "${A[@]}" -o "$R/artifacts.zip" "$API/api/asm/runs/$RID/artifacts.zip" && unpack "$R/artifacts.zip" "$R/artifacts"; }; then
		rm -rf "$R/artifacts" "$R/artifacts.zip" # a partly fetched or partly unpacked archive is not evidence
		note "cannot fetch the artifacts of run $RID: its checks 1 and 2 will be INCONCLUSIVE"
	fi
	FIN=$(jq -r '.run.finished_at // empty' "$R/run-full.json" 2>/dev/null)
	if [ -n "$FIN" ] && FS=$(date -d "$FIN" +%s 2>/dev/null) && [ "$FS" -gt "$LAST" ]; then LAST=$FS; fi
	CONV=$(jq -r '.run.conversation_id // empty' "$R/run-full.json" 2>/dev/null)
	[[ "$CONV" =~ ^[0-9]+$ ]] || CONV=""
	(
	# Database password through the environment, never on a command line. SELECT only. A query that fails leaves no
	# file, so its check is INCONCLUSIVE for this run.
	PGU=$(envget POSTGRES_USER) PGD=$(envget POSTGRES_DB) PGPW=$(envget POSTGRES_PASSWORD)
	q() { # q OUTFILE [psql options]: the SQL comes on stdin
		local out="$1"
		shift
		if ! PGPASSWORD="$PGPW" docker compose exec -T -e PGPASSWORD postgres psql -X -q -v ON_ERROR_STOP=1 \
			-U "$PGU" -d "$PGD" -v cid="${CONV:-0}" -v rid="$RID" "$@" > "$out"; then
			rm -f "$out"
			note "database query for run $RID $(basename "$out") failed"
		fi
	}
	# check 4 reads the run's conversation; without one (no LLM stage) check 4 stays INCONCLUSIVE for this run
	[ -n "$CONV" ] && q "$R/interrupted-results.txt" <<-'SQL'
		SELECT tool, count(*) AS interrupted_results
		  FROM conversation_activities
		 WHERE conversation_id = :cid AND kind = 'tool_result' AND is_error
		   AND detail = 'tool execution interrupted'
		 GROUP BY ROLLUP (tool) ORDER BY tool NULLS LAST;
	SQL
	[ -n "$CONV" ] && q "$R/interrupted-total.txt" -At <<-'SQL'
		SELECT count(*) FROM conversation_activities
		 WHERE conversation_id = :cid AND kind = 'tool_result' AND is_error
		   AND detail = 'tool execution interrupted';
	SQL
	# only two numbers of the port_scan block of asm_get_context; nothing else of its answer leaves the database
	[ -n "$CONV" ] && q "$R/context-hints.txt" -At <<-'SQL'
		SELECT coalesce(substring(detail from '"parallel_scans":\s*([0-9]+)'), ''),
		       coalesce(substring(detail from '"connect_timeout_seconds":\s*([0-9.]+)'), '')
		  FROM conversation_activities
		 WHERE conversation_id = :cid AND kind = 'tool_result' AND tool = 'asm_get_context' AND NOT is_error;
	SQL
	# check 1: the exact end of every port scan with open ports (observed_at of its port_open rows, one instant per
	# call, evidence_ref = the call's tool use id or, for a scan of the deterministic pipeline, its work evidence) and
	# its completed dials: the scanned count of the model's tool_result, or FULL when the call's port_scan coverage
	# attempt is ok or empty (every port of the run's list completed a dial). Only a hash of the call id, two instants
	# and a count leave the database: no host, address or port.
	q "$R/scan-ends.txt" -At -F '|' <<-'SQL'
		SELECT md5(o.evidence_ref),
		       extract(epoch FROM min(o.observed_at)), extract(epoch FROM max(o.observed_at)),
		       coalesce(
		         (SELECT max(substring(a.detail from '"scanned":\s*([0-9]+)'))
		            FROM conversation_activities a
		           WHERE a.conversation_id = :cid AND a.kind = 'tool_result' AND a.tool = 'asm_port_scan'
		             AND NOT a.is_error AND a.tool_use_id = o.evidence_ref),
		         (SELECT 'FULL' FROM asm_run_coverage c, jsonb_array_elements(c.attempts) att
		           WHERE c.run_id = :rid AND c.check_name = 'port_scan' AND att->>'evidence' = o.evidence_ref
		             AND att->>'outcome' IN ('ok', 'empty') LIMIT 1),
		         '')
		  FROM asm_observations o
		 WHERE o.run_id = :rid AND o.source = 'asm_port_scan' AND o.kind = 'port_open' AND o.evidence_ref <> ''
		 GROUP BY o.evidence_ref;
	SQL
	) || note "the database queries of run $RID stopped early: the checks without their file are INCONCLUSIVE"
done

# check 3: the server log of the whole window, up to 15 min after the window end or the last run's end
if [ -n "$CID" ]; then
	# the period asked for is recorded in meta.json (log_since, log_until): ac13.py checks that it covers the window and
	# every run, with a tail after the last end
	LOG_SINCE=$(date -u -d "$WS" +%Y-%m-%dT%H:%M:%SZ)
	LOG_UNTIL=$(date -u -d "@$((LAST + 900))" +%Y-%m-%dT%H:%M:%SZ)
	docker compose logs --timestamps --no-color --no-log-prefix --since "$LOG_SINCE" --until "$LOG_UNTIL" artex > "$E/server.log" 2>/dev/null ||
		{ rm -f "$E/server.log"; LOG_SINCE="" LOG_UNTIL=""; }
	# the oldest retained line: the log covers the window only if it reaches back before the window opened
	docker compose logs --timestamps --no-color --no-log-prefix artex 2>/dev/null | head -n1 | cut -d' ' -f1 > "$E/server-log-earliest.txt"
	# head closes the pipe early, so the pipeline's status says nothing: only an empty result is a failure
	[ -s "$E/server-log-earliest.txt" ] || rm -f "$E/server-log-earliest.txt"
fi

# the digests the night-1 preflight accepted: the pinned one and, if the host runs it, its platform image (owner Q2)
ACCEPTED=$(grep -hE '^sha256:[0-9a-f]{64}$' "$STATE/baseline/accepted-digests.txt" 2>/dev/null | sort -u | jq -R . | jq -sc .)
RIDS_JSON=$(printf '%s\n' "${RIDS[@]}" | jq -R 'select(. != "") | tonumber' | jq -sc .)
jq -n --argjson night "$NIGHT" --argjson sid "$SID" --argjson rids "${RIDS_JSON:-[]}" --arg ws "$WS" --arg we "$WE" --arg pinned "$PINNED" \
	--arg log_since "${LOG_SINCE:-}" --arg log_until "${LOG_UNTIL:-}" \
	--arg collected "$COLLECTED" --arg scope "$SCOPE_HASH" --argjson accepted "${ACCEPTED:-[]}" \
	'{night: $night, schedule_id: $sid, collected_runs: $rids, window_start: $ws, window_end: $we, pinned: $pinned,
	  accepted_digests: ($accepted + [$pinned] | unique), collected_at: $collected, scope_hash: $scope,
	  log_since: (if $log_since == "" then null else $log_since end), log_until: (if $log_until == "" then null else $log_until end)}' > "$E/meta.json" || rm -f "$E/meta.json"

# shellcheck disable=SC2094 # find excludes the file being written
(cd "$E" && find . -type f ! -name SHA256SUMS ! -name .sums.tmp ! -name 'summary-333.md' ! -name ac13.json -print0 | sort -z | xargs -0 sha256sum > .sums.tmp && mv .sums.tmp SHA256SUMS)
python3 -I "$HERE/ac13.py" analyze "$E" || exit 1
note "private evidence: $E (stays on this host); post $E/summary-333.md on #333 after reading it"
