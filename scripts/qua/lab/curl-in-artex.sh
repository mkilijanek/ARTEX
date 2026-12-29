#!/usr/bin/env bash
# curl for collect-333.sh in the AC13 lab (lab.sh puts it first in PATH, as "curl", for the collector only).
# The lab's networks are --internal, so the host cannot reach ARTEX's API; this runs the same curl call inside the
# ARTEX container ($AC13LAB_CONTAINER) against its own 127.0.0.1:8787, unchanged except for two arguments:
#   -H @FILE   the header file is read here and handed to curl as a config file on stdin (never on a command line)
#   -o FILE    the body comes back on stdout and is written to FILE here (the container's file system is not the host's)
# Every other argument is passed through as it is. The exit status is curl's.
set -uo pipefail
C=${AC13LAB_CONTAINER:?AC13LAB_CONTAINER is not set}
args=() hdr="" out=""
while [ $# -gt 0 ]; do
	case "$1" in
	-H)
		if [[ "${2:-}" == @* ]]; then hdr=${2#@}; shift 2; continue; fi
		args+=("$1" "${2:-}"); shift 2 ;;
	-o) out=${2:-}; shift 2 ;;
	*) args+=("$1"); shift ;;
	esac
done
cfg() {
	if [ -n "$hdr" ]; then
		while IFS= read -r line || [ -n "$line" ]; do
			line=${line%$'\r'}
			[ -n "$line" ] || continue
			line=${line//\\/\\\\}
			printf 'header = "%s"\n' "${line//\"/\\\"}"
		done < "$hdr"
	fi
}
run() { cfg | docker exec -i "$C" curl -K - "${args[@]}"; }
if [ -n "$out" ]; then
	run > "$out"
else
	run
fi
