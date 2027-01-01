#!/usr/bin/env bash
# Test of the Node.js install step of the Dockerfiles:
#   1. static: no Dockerfile pipes a downloaded script into a shell;
#   2. positive control: the install step, cut out of the Dockerfile, builds, node, npm and npx run, and the npm does
#      not bundle a cross-spawn older than 7.1.0 (#842);
#   3. negative: with the pinned sha256 of either architecture (and of the npm tarball, NODE_NPM_SHA256, where the step
#      replaces the bundled npm) replaced by zeros, the build must fail,
#      and the log must show sha256sum reporting a mismatch of the archive.
#
#   scripts/test-node-install.sh [Dockerfile...]    (default: Dockerfile docker/base/Dockerfile)
#
# The install RUN (from `ARG NODE_VERSION` to the end of the RUN that follows) is built on a small
# Debian-based image with curl, so the real text is tested and the whole image is not built.
# Needs docker and network access to nodejs.org. Wrap it in the host's build lock when one exists.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export TMPDIR=${TMPDIR:-/var/tmp}
files=("$@")
[ ${#files[@]} -gt 0 ] || files=("$root/Dockerfile" "$root/docker/base/Dockerfile")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/ctx"
zeros=0000000000000000000000000000000000000000000000000000000000000000
fails=0

build() { # build <log> <build-arg>...   (no tag: nothing to clean up but the build cache)
  local log=$1 a
  shift
  local args=()
  for a in "$@"; do args+=(--build-arg "$a"); done
  docker build --progress=plain -f "$work/Dockerfile" "${args[@]}" "$work/ctx" >"$log" 2>&1
}

n=0
for df in "${files[@]}"; do
  n=$((n + 1))
  echo "=== $df"

  # 1. static: a download piped into a shell (also with sudo or a path), or run as bash -c "$(curl ...)",
  # bash <(curl ...) or eval "$(curl ...)". Continuation lines are joined first; comment lines are dropped.
  joined=$(sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba}' "$df" | grep -v '^[[:space:]]*#')
  sh_bin='(sudo[[:space:]]+(-[^[:space:]]+[[:space:]]+)*)?(/[A-Za-z/]*/)?(ba|da|z|k|a)?sh'
  sh_re="${sh_bin}([[:space:]]|\$|;|&)"
  fetch='(curl|wget)'
  subst='["'"'"']?(\$\(|<\()[[:space:]]*'
  if printf '%s\n' "$joined" | grep -E -e "${fetch}[^|]*\|[[:space:]]*${sh_re}" \
      -e "${sh_bin}[[:space:]]+(-[^[:space:]]+[[:space:]]+)*${subst}${fetch}" \
      -e "eval[[:space:]]+${subst}${fetch}"; then
    echo "FAIL $df runs a downloaded script"
    fails=$((fails + 1))
  else
    echo "PASS no downloaded script is run"
  fi

  # the ARG lines from NODE_VERSION on, and the RUN instruction that downloads from nodejs.org
  awk '
    /^ARG NODE_/ { print; next }
    /^RUN / { inrun = 1; buf = "" }
    inrun { buf = buf $0 "\n"; if ($0 !~ /\\$/) { inrun = 0; if (buf ~ /nodejs\.org/) { printf "%s", buf; exit } } }
  ' "$df" >"$work/block"
  if ! grep -q '^RUN ' "$work/block" || ! grep -q 'sha256sum -c' "$work/block"; then
    echo "FAIL could not cut a checked Node install step out of $df"
    fails=$((fails + 1))
    continue
  fi
  {
    echo 'FROM python:3.12-slim-bookworm'
    echo 'ARG TARGETARCH'
    echo 'RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*'
    cat "$work/block"
    echo 'RUN node -e "console.log(process.version)" && npm --version && command -v node npm npx'
    # The npm in the image must not bundle cross-spawn older than 7.1.0 (CVE-2026-137199, CRITICAL; #842): the npm that
    # Node 22 bundles does, so a step that does not replace it fails here.
    cat <<'EOF_CS'
RUN f="$(npm root -g)/npm/node_modules/cross-spawn/package.json"; \
    if [ -e "$f" ]; then v=$(node -p "require(process.argv[1]).version" "$f"); else v=absent; fi; \
    echo "npm $(npm --version) bundles cross-spawn: $v"; \
    [ "$v" = absent ] || [ "$(printf '%s\n' 7.1.0 "$v" | sort -V | head -n1)" = 7.1.0 ] || { echo "npm bundles vulnerable cross-spawn $v" >&2; exit 1; }
EOF_CS
  } >"$work/Dockerfile"

  # 2. positive control
  echo "== positive control (amd64)"
  if build "$work/pos$n.log" TARGETARCH=amd64; then
    echo "PASS positive control built; node and npm run"
  else
    echo "FAIL positive control did not build; the negative results would prove nothing"
    tail -n 30 "$work/pos$n.log"
    fails=$((fails + 1))
    continue
  fi

  # 3. negative: each pinned hash of the step (Node per architecture and, where the step replaces the bundled npm,
  # NODE_NPM_SHA256) replaced by zeros.
  negs=("amd64 NODE_SHA256_AMD64" "arm64 NODE_SHA256_ARM64")
  if grep -q '^ARG NODE_NPM_SHA256=' "$work/block"; then
    negs+=("amd64 NODE_NPM_SHA256")
  else
    echo "INFO $df does not replace the npm bundled with Node (no ARG NODE_NPM_SHA256)"
  fi
  for neg in "${negs[@]}"; do
    arch=${neg%% *}
    var=${neg#* }
    echo "== negative: $var=zeros, TARGETARCH=$arch"
    log="$work/neg$n-$var.log"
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
