#!/bin/sh
# Differential fuzz of the command decoder against real bash (../../difffuzz_test.go).
# Invariant: a command the decoder allowed never runs the substitution in a value.
# Fixed budget and seed, so a run is reproducible:
#   run.sh [image...]       (CASES, SEED override the defaults;
#                           CMDPOLICY_DIFFFUZZ_IN=list.json replays another generator)
# The images need bash and coreutils; the default is the panel's base image. Commands
# run only inside the container: no network, non-root, no capabilities, read-only
# root, a tmpfs /tmp.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
CASES=${CASES:-60000}
SEED=${SEED:-904009}
[ $# -gt 0 ] || set -- python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
chmod 755 "$out"
(cd "$dir/../.." && CMDPOLICY_DIFFFUZZ_OUT="$out/cases.nul" CMDPOLICY_DIFFFUZZ_N="$CASES" \
	CMDPOLICY_DIFFFUZZ_SEED="$SEED" go test -count=1 -run '^TestDifferentialFuzzGenerate$' -v .)
cp "$dir/run-in-container.sh" "$out/run-in-container.sh"
chmod 644 "$out/cases.nul" "$out/run-in-container.sh"
sha256sum "$out/cases.nul" | cut -d" " -f1
status=0
for image in "$@"; do
	echo "image=$image seed=$SEED cases=$CASES"
	docker run --rm --network none --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
		--read-only --tmpfs /tmp:exec --pids-limit 512 --memory 2g -v "$out:/in:ro" "$image" \
		bash /in/run-in-container.sh /in/cases.nul || status=1
done
exit $status
