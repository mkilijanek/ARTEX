#!/usr/bin/env bash
# Preflight for one #333 AC13 QUA field night (runbook docs/runbooks/qua-333-field-nights.md).
#
# Read-only. It never starts a scan, never changes configuration, never stops or restarts a container
# and never contacts a scan target. It reads the compose stack on this host, the local ARTEX API
# (127.0.0.1 by default) and files in the deployment directory. Only when the running artex digest differs from the
# pinned one does it read the pinned manifest list from the image registry (docker buildx imagetools inspect --raw,
# read-only, owner Q2) to tell whether the running image is that list's platform image. Its only writes are under the state
# directory (mode 0700): the night-1 baseline (hashes only, never the scope itself) and one report per run.
#
# Usage (run in the deployment directory on the QUA host, before each night's window):
#   scripts/qua/preflight-333.sh --night 1 --schedule SID --auth .../.auth --window-start 2026-12-29T22:00:00+01:00 \
#       --backup qua-pre-night1-....sql.gz
#   scripts/qua/preflight-333.sh --night 2 --schedule SID --auth .../.auth
#
# Options:
#   --night N            1, 2 or 3 (required). Night 1 records the baseline; nights 2 and 3 compare with it.
#   --schedule SID       the ASM schedule id (required).
#   --auth FILE          a mode-0600 file with one line "Authorization: Bearer <admin token>" (see the runbook).
#                        Without it the API checks are FAIL (cannot verify), never PASS.
#   --pinned DIGEST      the pinned artex digest (default: the v0.8.9m digest from the release notes).
#   --window-start TIME  night 1 only: the start of tonight's window (RFC3339). The backup must be older than it.
#   --backup FILE        night 1 only: the pre-night-1 pg_dump (gzip) of the runbook's prerequisite 4.
#   --state DIR          state directory (default ./qua-333-state).
#   --api URL            ARTEX base URL (default http://127.0.0.1:8787).
#   --new-series         night 1 only: replace an existing baseline (a series restart). Never needed otherwise.
#   --nights D,D,D       the evening dates of the approved nights (default 2026-12-29,2026-12-30,2026-12-31); the
#                        schedule's windows and cron must cover each of them.
#
# Output: one line per item, PASS / FAIL / WARN, then a verdict. Exit 0 when nothing FAILs, 1 otherwise, 2 on usage.
# Nothing it prints contains a hostname, an address, a target or a secret (it prints hashes, counts and the schedule's
# window times, for the operator on the host; the report is not posted).
set -uo pipefail
umask 077

# v0.8.9m, release notes of https://github.com/mkilijanek/ARTEX/releases/tag/v0.8.9m ("Image digests").
PUBLISHED_ARTEX_DIGEST=sha256:9f061db61601b4cef713c27e59f0e592dcee7f26cde358440336a4f6fb37ff1f

NIGHT="" SID="" AUTH="" PINNED="$PUBLISHED_ARTEX_DIGEST" WSTART="" BACKUP="" STATE="./qua-333-state"
API="http://127.0.0.1:8787" NEW_SERIES=0 NIGHTS="2026-12-29,2026-12-30,2026-12-31"
HERE=$(cd "$(dirname "$0")" && pwd)
usage() { awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2; exit 2; }
while [ $# -gt 0 ]; do
	case "$1" in
	--night) NIGHT="${2:-}"; shift 2 ;;
	--schedule) SID="${2:-}"; shift 2 ;;
	--auth) AUTH="${2:-}"; shift 2 ;;
	--pinned) PINNED="${2:-}"; shift 2 ;;
	--window-start) WSTART="${2:-}"; shift 2 ;;
	--backup) BACKUP="${2:-}"; shift 2 ;;
	--state) STATE="${2:-}"; shift 2 ;;
	--api) API="${2:-}"; shift 2 ;;
	--new-series) NEW_SERIES=1; shift ;;
	--nights) NIGHTS="${2:-}"; shift 2 ;;
	-h | --help) usage ;;
	*) echo "unknown option: $1" >&2; usage ;;
	esac
done
case "$NIGHT" in 1 | 2 | 3) ;; *) echo "--night must be 1, 2 or 3" >&2; usage ;; esac
[[ "$SID" =~ ^[0-9]+$ ]] || { echo "--schedule must be a schedule id" >&2; usage; }
[[ "$PINNED" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "--pinned must be sha256:<64 hex>" >&2; usage; }
for t in docker jq curl sha256sum gzip python3; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done

BASE="$STATE/baseline"
NOW=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$STATE" && chmod 700 "$STATE"
REPORT="$STATE/preflight-night$NIGHT-$NOW.txt"
WORK=$(mktemp -d "$STATE/.preflight.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
FAILS=0 WARNS=0
say() { printf '%s\n' "$*" | tee -a "$REPORT"; }
pass() { say "PASS  $1: $2"; }
fail() { say "FAIL  $1: $2"; FAILS=$((FAILS + 1)); }
warn() { say "WARN  $1: $2"; WARNS=$((WARNS + 1)); }
h() { sha256sum | cut -c1-64; }

if [ "$NIGHT" = 1 ] && [ -d "$BASE" ] && [ "$NEW_SERIES" = 0 ]; then
	echo "a night-1 baseline already exists in $BASE; pass --new-series only if the owner restarts the series" >&2
	exit 2
fi
if [ "$NIGHT" != 1 ] && [ ! -d "$BASE" ]; then
	echo "no night-1 baseline in $BASE: run the night-1 preflight first (same --state)" >&2
	exit 2
fi
REC="$WORK/rec" # what this run observed; becomes the baseline on night 1
mkdir -p "$REC"

say "# #333 AC13 preflight, night $NIGHT, $(date -u +%Y-%m-%dT%H:%M:%SZ) (read-only)"

api() { # api PATH OUTFILE: GET with the admin header file; 0 on success
	[ -n "$AUTH" ] && [ -r "$AUTH" ] || return 1
	curl -fsS --max-time 20 -H @"$AUTH" -o "$2" "$API$1" 2>/dev/null
}
if [ -n "$AUTH" ]; then
	if [ ! -r "$AUTH" ]; then
		fail auth "the header file is not readable"
		AUTH=""
	elif [ "$(stat -c %a "$AUTH")" != 600 ]; then
		warn auth "the header file is not mode 0600"
	fi
fi

# ---- 1. image digests -------------------------------------------------------------------------------------------------
CID=$(docker compose ps -q artex 2>/dev/null | head -n1)
if [ -z "$CID" ]; then
	fail digest "no running artex container in this compose project (run in the deployment directory)"
else
	IMG=$(docker inspect --format '{{.Image}}' "$CID")
	docker image inspect --format '{{join .RepoDigests "\n"}}' "$IMG" | sed -n 's/.*@\(sha256:[0-9a-f]\{64\}\)$/\1/p' | sort -u > "$WORK/running-digests.txt"
	if grep -qx "$PINNED" "$WORK/running-digests.txt"; then
		pass digest "the running artex image carries the pinned digest $PINNED"
	else
		# Owner Q2: is it the platform image of the pinned multi-platform manifest list? Read-only registry lookup of the
		# pinned digest; nothing is pulled, updated or restarted.
		REPO=$(sed -n 's/^ARTEX_IMAGE=//p' .env 2>/dev/null | tail -n1 | tr -d "\"' ")
		REPO=${REPO:-ghcr.io/mkilijanek/artex}
		if docker buildx imagetools inspect --raw "$REPO@$PINNED" > "$WORK/index.json" 2>/dev/null && jq -e '.manifests | type == "array"' "$WORK/index.json" >/dev/null 2>&1; then
			jq -r '.manifests[] | select((.platform.os // "") != "unknown") | "\(.digest) \(.platform.os // "?")/\(.platform.architecture // "?")"' "$WORK/index.json" > "$WORK/platforms.txt"
			MATCH="" PLAT=""
			while read -r d p; do
				if grep -qx "$d" "$WORK/running-digests.txt"; then MATCH=$d PLAT=$p; break; fi
				# an image without a repo digest of its own: compare its id with the platform manifest's config digest
				if docker buildx imagetools inspect --raw "$REPO@$d" 2>/dev/null | jq -e --arg id "$IMG" '.config.digest == $id' >/dev/null 2>&1; then
					MATCH=$d PLAT=$p
					break
				fi
			done < "$WORK/platforms.txt"
			if [ -n "$MATCH" ]; then
				pass digest "the running image is the $PLAT platform image $MATCH of the pinned manifest list $PINNED"
				ACCEPTED_PLATFORM=$MATCH
			else
				fail digest "the running image ($(tr '\n' ' ' < "$WORK/running-digests.txt")) is neither the pinned digest nor a platform image of its manifest list: nothing was changed; ask the owner"
			fi
		else
			fail digest "the running image differs from the pinned digest and the pinned manifest list could not be read (docker buildx imagetools, registry access): nothing was changed; ask the owner"
		fi
	fi
fi
{
	printf '%s\n' "$PINNED"
	[ -n "${ACCEPTED_PLATFORM:-}" ] && printf '%s\n' "$ACCEPTED_PLATFORM"
} > "$REC/accepted-digests.txt"
ENV_DIGEST=$(sed -n 's/^ARTEX_IMAGE_DIGEST=//p' .env 2>/dev/null | tail -n1 | tr -d "\"' ")
if grep -qx "$ENV_DIGEST" "$REC/accepted-digests.txt" 2>/dev/null && [ -n "$ENV_DIGEST" ]; then
	pass digest-env ".env ARTEX_IMAGE_DIGEST is the pinned digest$([ "$ENV_DIGEST" != "$PINNED" ] && echo " (its platform image)")"
else
	fail digest-env ".env ARTEX_IMAGE_DIGEST is missing or differs from the pinned digest"
fi
# every service of the stack: service name, image id (the content address of what runs)
for c in $(docker compose ps -q 2>/dev/null); do
	docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.Image}}' "$c"
done | sort > "$REC/images.txt"
printf '%s\n' "$PINNED" > "$REC/pinned.txt"
if [ "$NIGHT" != 1 ]; then
	if cmp -s "$REC/pinned.txt" "$BASE/pinned.txt" && cmp -s "$REC/images.txt" "$BASE/images.txt"; then
		pass digest-series "the images of every service equal night 1's"
	else
		fail digest-series "the images differ from night 1 (services: $(diff "$BASE/images.txt" "$REC/images.txt" | sed -n 's/^[<>] \([^ ]*\) .*/\1/p' | sort -u | tr '\n' ' ')): the series restarts"
	fi
fi

# ---- 2. configuration fingerprint (values hashed per key, never stored in clear) --------------------------------------
{
	for f in $(printf '%s' "$(sed -n 's/^COMPOSE_FILE=//p' .env 2>/dev/null | tail -n1 | tr -d "\"'")" | tr ':' ' ') docker-compose.yml; do
		[ -f "$f" ] && printf 'file %s %s\n' "$(basename "$f")" "$(h < "$f")"
	done | sort -u
	if [ -f .env ]; then
		grep -E '^[A-Za-z_][A-Za-z0-9_]*=' .env | while IFS= read -r l; do
			printf 'dotenv %s %s\n' "${l%%=*}" "$(printf '%s' "${l#*=}" | h)"
		done | sort
	fi
	if [ -n "$CID" ]; then
		docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$CID" | grep -E '^[A-Za-z_][A-Za-z0-9_]*=' |
			grep -vE '^(HOSTNAME)=' | while IFS= read -r l; do
			printf 'env %s %s\n' "${l%%=*}" "$(printf '%s' "${l#*=}" | h)"
		done | sort
	fi
} > "$REC/config.fp"
CFP=$(h < "$REC/config.fp")
if [ ! -s "$REC/config.fp" ]; then
	fail config "no compose file, .env or container environment found"
elif [ "$NIGHT" = 1 ]; then
	pass config "fingerprint recorded: ${CFP:0:16} ($(wc -l < "$REC/config.fp") entries, values hashed)"
elif cmp -s "$REC/config.fp" "$BASE/config.fp"; then
	pass config "fingerprint unchanged from night 1: ${CFP:0:16}"
else
	fail config "configuration changed since night 1 (keys: $(diff "$BASE/config.fp" "$REC/config.fp" | sed -n 's/^[<>] \([a-z]*\) \([^ ]*\) .*/\1:\2/p' | sort -u | tr '\n' ' ')): the series restarts"
fi
if [ -n "$CID" ]; then
	for k in ARTEX_ASM_PARALLEL_SCANS ARTEX_ASM_FILTERED_PROBE; do
		v=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$CID" | sed -n "s/^$k=//p")
		say "INFO  setting: $k=${v:-<unset: default>}"
	done
fi

# ---- 3. tool isolation (server/server.go /api/stats .tool_isolation.status at v0.8.9m) -------------------------------
if api /api/stats "$WORK/stats.json"; then
	ISO=$(jq -r '.tool_isolation.status // "missing"' "$WORK/stats.json")
	if [ "$ISO" = enforced ]; then pass isolation "/api/stats tool_isolation.status=enforced"; else fail isolation "/api/stats tool_isolation.status=$ISO (only enforced passes)"; fi
	MODE=$(jq -r '.engine_mode // "unknown"' "$WORK/stats.json")
	[ "$MODE" = idle ] || warn active-task "engine_mode=$MODE: a task is active; do not interrupt it"
else
	fail isolation "cannot read /api/stats (no or invalid --auth): isolation not verified"
fi
if [ -n "$CID" ]; then # secondary signal only: the start-up line (sandbox/isolation.go logStatus)
	L=$(docker logs "$CID" 2>&1 | grep -o '\[isolation\] status=[a-z]*' | tail -n1)
	say "INFO  isolation log line: ${L:-<not in the retained log>}"
fi

# ---- 4. backup before night 1 ----------------------------------------------------------------------------------------
if [ "$NIGHT" = 1 ]; then
	if [ -z "$BACKUP" ] || [ ! -s "$BACKUP" ]; then
		fail backup "no backup file given (--backup) or it is empty"
	elif ! gzip -t "$BACKUP" 2>/dev/null; then
		fail backup "the backup is not a valid gzip file"
	elif ! BMSG=$(python3 -I "$HERE/preflight_checks.py" backup "$BACKUP"); then
		# one full read of the archive, no pipe a reader can close early (gzip | head under pipefail gave 141)
		fail backup "${BMSG#FAIL }"
	else
		MT=$(stat -c %Y "$BACKUP")
		if [ -z "$WSTART" ]; then
			fail backup "--window-start not given: cannot show the backup was taken before night 1"
		elif ! WS=$(date -d "$WSTART" +%s 2>/dev/null); then
			fail backup "--window-start is not a date"
		elif [ "$MT" -ge "$WS" ]; then
			fail backup "the backup is not older than the start of the night-1 window"
		else
			[ $((WS - MT)) -gt 86400 ] && warn backup-age "the backup is more than 24 h older than the night-1 window: consider a fresh one"
			pass backup "valid pg_dump, $(($(stat -c %s "$BACKUP") / 1024)) KiB, $(((WS - MT) / 60)) min before the window"
		fi
		printf '%s %s\n' "$(h < "$BACKUP")" "$(readlink -f "$BACKUP")" > "$REC/backup.txt"
	fi
else
	if [ -f "$BASE/backup.txt" ] && read -r BSUM BPATH < "$BASE/backup.txt" && [ -f "$BPATH" ] && [ "$(h < "$BPATH")" = "$BSUM" ]; then
		pass backup "the night-1 backup is still present and unchanged"
	else
		warn backup "the night-1 backup is missing or changed (it is kept until the owner releases it)"
	fi
fi

# ---- 5. #426 measurements and active ASM runs: warn only, never stop anything ----------------------------------------
case "$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')" in
*a320*) warn issue-426 "this host is a320: the #426 measurements run here; do not start the night if one is active" ;;
*) pass issue-426 "host is a320: no" ;;
esac
N426=$(docker ps --format '{{.Names}}' | grep -cE '^(c1-426-|cap426-)')
if [ "$N426" -gt 0 ]; then warn issue-426 "$N426 #426 measurement container(s) running: leave them alone, the night must not disturb them"; else pass issue-426 "no #426 measurement container running"; fi
if api "/api/asm/schedules/$SID/runs" "$WORK/runs.json"; then
	NACT=$(jq '[.[] | select(.status == "running" or .status == "queued")] | length' "$WORK/runs.json")
	if [ "$NACT" = 0 ]; then pass active-run "no queued or running run of the schedule"; else warn active-run "$NACT run(s) of the schedule queued or running: do not interrupt"; fi
fi

# ---- 6. schedule and scope (hashes only; the scope never leaves the host) --------------------------------------------
if api "/api/asm/schedules/$SID" "$WORK/schedule.json"; then
	jq -cS '.scope' "$WORK/schedule.json" | h > "$REC/scope.sha256"
	# last_slot moves every night by design; updated_at moves on any edit, so it stays in
	jq -cS 'del(.last_slot) | .scope = "<hashed>" | .prompt = (.prompt | length)' "$WORK/schedule.json" | h > "$REC/schedule.sha256"
	jq -cS '{enabled, cron, timezone, window_start, window_end, limits, retention_runs, actions_log_runs, inventory_size, roe_valid_until}' \
		"$WORK/schedule.json" > "$REC/schedule-settings.json"
	# Owner Q4: the schedule's time zone and its windows for the three approved nights (read-only)
	while read -r v m; do
		case "$v" in
		PASS) pass schedule-window "$m" ;;
		FAIL) fail schedule-window "$m" ;;
		WARN) warn schedule-window "$m" ;;
		*) say "INFO  $m" ;;
		esac
	done < <(python3 -I "$HERE/preflight_checks.py" schedule-nights "$WORK/schedule.json" "$NIGHTS")
	# the schedule must own an active scope, or every port_scan/http/tls is OUT_OF_SCOPE (counts only, never prefixes)
	while read -r v m; do
		case "$v" in
		PASS) pass scope-owned "$m" ;;
		FAIL) fail scope-owned "$m" ;;
		WARN) warn scope-owned "$m" ;;
		*) say "INFO  $m" ;;
		esac
	done < <(python3 -I "$HERE/preflight_checks.py" scope "$WORK/schedule.json" "$WORK/runs.json")
	# retention (owner, before the configuration freeze): actions_log_runs and retention_runs hold one night's expected
	# runs plus a margin, and do not change between nights (numbers only)
	while read -r v m; do
		case "$v" in
		PASS) pass retention "$m" ;;
		FAIL) fail retention "$m" ;;
		WARN) warn retention "$m" ;;
		*) say "INFO  $m" ;;
		esac
	done < <(python3 -I "$HERE/preflight_checks.py" retention "$WORK/schedule.json" "$NIGHTS")
	jq -r '"retention_runs=\(.retention_runs) actions_log_runs=\(.actions_log_runs)"' "$WORK/schedule.json" > "$REC/retention.txt"
	if [ "$NIGHT" != 1 ]; then
		if cmp -s "$REC/retention.txt" "$BASE/retention.txt"; then
			pass retention "unchanged from night 1 ($(cat "$REC/retention.txt"))"
		else
			fail retention "changed since night 1 (now $(cat "$REC/retention.txt"), night 1 $(cat "$BASE/retention.txt" 2>/dev/null || echo unknown)): the series restarts"
		fi
	fi
	EN=$(jq -r .enabled "$WORK/schedule.json")
	if [ "$EN" = true ]; then pass schedule-enabled "the schedule is enabled"; else fail schedule-enabled "the schedule is disabled: the night will not run"; fi
	RV=$(jq -r '.roe_valid_until // empty' "$WORK/schedule.json")
	if [ -n "$RV" ] && [ "$(date -d "$RV" +%s)" -lt $(($(date +%s) + 3 * 86400)) ]; then
		warn roe "the authorization (roe_valid_until) ends within 3 days: check it covers night 3"
	fi
	if [ "$NIGHT" = 1 ]; then
		pass schedule "scope hash $(cut -c1-16 "$REC/scope.sha256"), schedule hash $(cut -c1-16 "$REC/schedule.sha256") recorded"
	elif cmp -s "$REC/scope.sha256" "$BASE/scope.sha256" && cmp -s "$REC/schedule.sha256" "$BASE/schedule.sha256"; then
		pass schedule "schedule and scope unchanged from night 1 (scope hash $(cut -c1-16 "$REC/scope.sha256"))"
	else
		fail schedule "schedule or scope changed since night 1 (scope $(cmp -s "$REC/scope.sha256" "$BASE/scope.sha256" && echo same || echo changed), settings $(cmp -s "$REC/schedule-settings.json" "$BASE/schedule-settings.json" && echo same || echo changed)): the series restarts"
	fi
else
	fail schedule "cannot read schedule $SID (no or invalid --auth): schedule and scope not verified"
fi

# ---- verdict ---------------------------------------------------------------------------------------------------------
if [ "$NIGHT" = 1 ]; then
	if [ "$FAILS" = 0 ]; then
		rm -rf "$BASE" && cp -a "$REC" "$BASE" && say "INFO  night-1 baseline written to $BASE"
	else
		say "INFO  no baseline written: night 1 has failing items"
	fi
fi
say "RESULT night $NIGHT preflight: $([ "$FAILS" = 0 ] && echo PASS || echo FAIL) ($FAILS fail, $WARNS warn). Report: $REPORT"
[ "$FAILS" = 0 ]
