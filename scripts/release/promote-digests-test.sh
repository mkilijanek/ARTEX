#!/usr/bin/env bash
# Tests of promote-digests.sh (release mode) with a stub docker on PATH: no registry, no network.
#   scripts/release/promote-digests-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

d() { printf 'sha256:%064d' "$1"; }
cat > "$work/manifest.txt" <<EOF
egress-proxy artex-egress-proxy ghcr.io/o/artex-staging-egress-proxy $(d 4)
panel artex ghcr.io/o/artex-staging $(d 1)
runner artex-runner ghcr.io/o/artex-staging-runner $(d 2)
signal artex-signal ghcr.io/o/artex-staging-signal $(d 5)
worker artex-worker ghcr.io/o/artex-staging-worker $(d 3)
version v9.9.9m
commit 0000000000000000000000000000000000000000
EOF

# Stub: "imagetools create -t A -t B src@digest" records each tag -> digest; "imagetools inspect ref" answers from
# the record (or a wrong digest for a ref listed in $STUB_DIR/wrong), plus SBOM/provenance JSON. Calls are logged.
cat > "$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$STUB_DIR/calls"
[ "$1 $2" = "buildx imagetools" ] || exit 9
shift 2
case "$1" in
  create)
    shift; tags=()
    while [ "$1" = -t ]; do tags+=("$2"); shift 2; done
    for t in "${tags[@]}"; do echo "$t ${1#*@}" >> "$STUB_DIR/tags"; done ;;
  inspect)
    ref=$2; fmt=$4
    case "$fmt" in
      *Manifest.Digest*)
        if grep -qx "$ref" "$STUB_DIR/wrong" 2>/dev/null; then printf 'sha256:%064d\n' 99; exit 0; fi
        awk -v r="$ref" '$1 == r { d = $2 } END { print d }' "$STUB_DIR/tags" ;;
      *SBOM*) echo '{"SPDX":{"SPDXID":"SPDXRef-DOCUMENT"}}' ;;
      *Provenance*) echo '{"SLSA":{"buildDefinition":{}}}' ;;
    esac ;;
esac
EOF
chmod +x "$work/bin/docker"
export PATH="$work/bin:$PATH" STUB_DIR="$work"

fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

# 1. Release mode: version tags of all five first, latest-m only after, all resolving to the staged digests.
: > "$work/calls"; : > "$work/tags"; out="$work/out"; : > "$out"
if GITHUB_OUTPUT="$out" "$here/promote-digests.sh" release "$work/manifest.txt" o v9.9.9m > "$work/log" 2>&1; then
  ok "release run succeeds"
else
  bad "release run failed: $(cat "$work/log")"
fi
first_latest=$(grep -n 'create.*latest-m' "$work/calls" | head -1 | cut -d: -f1)
last_version=$(grep -n 'create.*:v9.9.9m' "$work/calls" | tail -1 | cut -d: -f1)
if [ -n "$first_latest" ] && [ -n "$last_version" ] && [ "$first_latest" -gt "$last_version" ]; then ok "latest-m moves after every version tag"; else bad "latest-m order"; fi
if [ "$(grep -c ':latest-m ' "$work/tags")" -eq 5 ]; then ok "five latest-m tags"; else bad "latest-m count"; fi
if grep -qx "ghcr.io/o/artex:v9.9.9m $(d 1)" "$work/tags" && grep -qx "ghcr.io/o/artex:9.9.9m $(d 1)" "$work/tags" \
  && grep -qx "ghcr.io/o/artex-signal:latest-m $(d 5)" "$work/tags"; then ok "targets and digests"; else bad "targets"; fi
if grep -qx "signal_digest=$(d 5)" "$out"; then ok "signal digest output"; else bad "signal digest output"; fi
if grep -qE '(^| )build( |$)' "$work/calls"; then bad "build call"; else ok "no build call"; fi

# 2. A copy that does not keep the digest stops before latest-m.
: > "$work/calls"; : > "$work/tags"; echo "ghcr.io/o/artex-runner:v9.9.9m" > "$work/wrong"
if "$here/promote-digests.sh" release "$work/manifest.txt" o v9.9.9m > "$work/log" 2>&1; then
  bad "digest mismatch accepted"
elif grep -q 'not to the verified' "$work/log" && ! grep -q latest-m "$work/calls"; then
  ok "digest mismatch stops before latest-m"
else
  bad "mismatch handling: $(cat "$work/log")"
fi
rm -f "$work/wrong"

# 3. A manifest with a missing image, a duplicated image or a foreign staging ref is refused before any copy.
for case in missing dup foreign; do
  : > "$work/calls"; : > "$work/tags"
  case "$case" in
    missing) grep -v '^worker ' "$work/manifest.txt" > "$work/m2" ;;
    dup) { grep -v '^worker ' "$work/manifest.txt"; grep '^panel ' "$work/manifest.txt"; } > "$work/m2" ;;
    foreign) sed 's#ghcr.io/o/artex-staging-runner#ghcr.io/evil/artex-runner#' "$work/manifest.txt" > "$work/m2" ;;
  esac
  if "$here/promote-digests.sh" release "$work/m2" o v9.9.9m > "$work/log" 2>&1; then
    bad "manifest '$case' accepted"
  elif ! grep -q create "$work/calls"; then
    ok "manifest '$case' refused before any copy"
  else
    bad "manifest '$case' copied something before failing"
  fi
done

# 4. Bad mode and bad version.
if "$here/promote-digests.sh" publish "$work/manifest.txt" o v9.9.9m > /dev/null 2>&1; then bad "bad mode accepted"; else ok "bad mode refused"; fi
if "$here/promote-digests.sh" release "$work/manifest.txt" o 9.9.9 > /dev/null 2>&1; then bad "bad version accepted"; else ok "bad version refused"; fi

exit "$fail"
