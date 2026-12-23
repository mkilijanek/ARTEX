#!/usr/bin/env bash
# Negative test for the pinned sha256 of the release binaries the root Dockerfile downloads:
# the build must stop when a pinned hash does not match the downloaded archive.
#
#   scripts/test-image-checksums.sh [TOOL...]     TOOL is the prefix of the build args, e.g. FFUF or DALFOX
#                                                  (default: FFUF DALFOX)
#
# The install RUN of the Dockerfile (from `ARG NUCLEI_VERSION` to the end of that RUN) is cut out
# with its ARG lines and built on a small Debian-based image, so the real text is tested, not a copy,
# and the test does not build the whole panel image. Runs:
#   1. positive control: every pinned hash correct, amd64: the build must succeed;
#   2. for each TOOL and each architecture: the pinned hash of that tool replaced by zeros: the
#      build must fail, and the log must show sha256sum reporting a mismatch of the archive.
# Needs docker and network access to github.com. Wrap it in the host's build lock when one exists.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dockerfile=${DOCKERFILE:-$root/Dockerfile}
export TMPDIR=${TMPDIR:-/var/tmp}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/ctx"

tools=("$@")
[ ${#tools[@]} -gt 0 ] || tools=(FFUF DALFOX)

# The block: from the first `ARG NUCLEI_VERSION` to the last line of the RUN that follows it.
awk '
  !started && /^ARG NUCLEI_VERSION=/ { started = 1 }
  started && !inrun && /^RUN / { inrun = 1 }
  started { print }
  inrun && !/\\$/ { exit }
' "$dockerfile" >"$work/block"
if ! grep -q '^RUN ' "$work/block" || ! grep -q 'sha256sum -c' "$work/block"; then
  echo "FAIL: could not cut the install step out of $dockerfile" >&2
  exit 2
fi

{
  echo 'FROM python:3.12-slim-bookworm'
  echo 'ARG TARGETARCH'
  echo 'RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git unzip && rm -rf /var/lib/apt/lists/*'
  cat "$work/block"
} >"$work/Dockerfile"

build() { # build <log> <build-arg>...   (no tag: nothing to clean up but the build cache)
  local log=$1 a
  shift
  local args=()
  for a in "$@"; do args+=(--build-arg "$a"); done
  docker build --progress=plain -f "$work/Dockerfile" "${args[@]}" "$work/ctx" >"$log" 2>&1
}

fails=0
zeros=0000000000000000000000000000000000000000000000000000000000000000

echo "== positive control: pinned hashes correct (amd64)"
if build "$work/pos.log" TARGETARCH=amd64; then
  echo "PASS positive control built"
else
  echo "FAIL positive control did not build; the negative results below would prove nothing"
  tail -n 30 "$work/pos.log"
  exit 1
fi

for tool in "${tools[@]}"; do
  for arch in amd64 arm64; do
    up=$(echo "$arch" | tr '[:lower:]' '[:upper:]')
    var="${tool}_SHA256_${up}"
    if ! grep -q "^ARG $var=" "$work/block"; then
      echo "FAIL $var is not an ARG of the install step"
      fails=$((fails + 1))
      continue
    fi
    echo "== negative: $var=zeros, TARGETARCH=$arch"
    log="$work/neg-$tool-$arch.log"
    if build "$log" "TARGETARCH=$arch" "$var=$zeros"; then
      echo "FAIL the build succeeded with a wrong $var"
      fails=$((fails + 1))
    elif grep -q 'FAILED' "$log" && grep -q 'did NOT match' "$log"; then
      echo "PASS build stopped on the checksum mismatch:"
      grep -E 'FAILED|did NOT match' "$log" | sed 's/^/       /'
    else
      echo "FAIL the build failed, but not on a checksum mismatch:"
      tail -n 20 "$log"
      fails=$((fails + 1))
    fi
  done
done

[ "$fails" -eq 0 ] || { echo "$fails check(s) failed"; exit 1; }
echo "all checks passed"
