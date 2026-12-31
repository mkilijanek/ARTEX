#!/usr/bin/env bash
# promote-digests.sh: copy the verified staged digests to their target packages WITHOUT a rebuild (release.yml,
# owner decision Q-TAG1 variant B, #559).
#
#   scripts/release/promote-digests.sh release   <release-manifest.txt> <owner> <vX.Y.Zm>
#   scripts/release/promote-digests.sh rehearsal <release-manifest.txt> <owner> <vX.Y.Zm>
#
# <release-manifest.txt> is the manifest job's file: one line "<name> <suffix> <staging ref> <digest>" per image
# (panel, runner, worker, egress-proxy, signal) and a few "key value" lines. Needs a docker login to ghcr.io with
# write access to the targets and jq.
#
#   release    targets ghcr.io/<owner>/<suffix>, tags vX.Y.Zm and X.Y.Zm for all five images first, then latest-m
#   rehearsal  targets the private ghcr.io/<owner>/artex-rehearsal<suffix after "artex">, tag rehearsal-<run id>;
#              each target must not be anonymously readable before and after the copy (ghcr-private-probe.sh)
#
# Every new tag must resolve to the verified digest (the copy keeps the manifest; anything else fails) and carry the
# SPDX SBOM and the SLSA provenance. The first failure stops the script. Writes signal_digest=<digest> to
# $GITHUB_OUTPUT when set, and one summary line per image to $GITHUB_STEP_SUMMARY when set.
set -euo pipefail

mode=${1:?usage: promote-digests.sh release|rehearsal <manifest> <owner> <version>}
manifest=${2:?manifest}
owner=${3:?owner}
version=${4:?version}
here=$(cd "$(dirname "$0")" && pwd)
out=${GITHUB_OUTPUT:-/dev/null}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

case "$mode" in release|rehearsal) ;; *) echo "promote: mode must be release or rehearsal" >&2; exit 2 ;; esac
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+m$ ]] || { echo "::error::'$version' is not vMAJOR.MINOR.PATCHm"; exit 1; }
[[ "$owner" =~ ^[a-z0-9-]+$ ]] || { echo "::error::owner '$owner' must be lower case"; exit 1; }

check() { # <ref> <digest>: the tag resolves to the verified digest, which carries SBOM and provenance
  local got
  got=$(docker buildx imagetools inspect "$1" --format '{{ .Manifest.Digest }}')
  [ "$got" = "$2" ] || { echo "::error::$1 resolves to $got, not to the verified $2"; exit 1; }
  docker buildx imagetools inspect "$1" --format '{{ json .SBOM }}' | jq -e '.SPDX.SPDXID == "SPDXRef-DOCUMENT"' > /dev/null \
    || { echo "::error::no SBOM on $1"; exit 1; }
  docker buildx imagetools inspect "$1" --format '{{ json .Provenance }}' | jq -e '.SLSA.buildDefinition' > /dev/null \
    || { echo "::error::no provenance on $1"; exit 1; }
}

[ "$(grep -cE '^(panel|runner|worker|egress-proxy|signal) ' "$manifest")" -eq 5 ] \
  || { echo "::error::the manifest does not list the five images exactly once"; exit 1; }
[ "$(cut -d' ' -f1 "$manifest" | grep -E '^(panel|runner|worker|egress-proxy|signal)$' | sort -u | wc -l)" -eq 5 ] \
  || { echo "::error::the manifest lists an image twice"; exit 1; }

# Validate every line before the first copy, so a bad line never leaves a partial promotion behind.
while read -r name suffix staging digest _; do
  case "$name" in panel|runner|worker|egress-proxy|signal) ;; *) continue ;; esac
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::bad digest for $name"; exit 1; }
  [[ "$suffix" =~ ^artex(-[a-z-]+)?$ ]] || { echo "::error::bad package name for $name"; exit 1; }
  [ "$staging" = "ghcr.io/$owner/artex-staging${suffix#artex}" ] || { echo "::error::unexpected staging ref $staging"; exit 1; }
done < "$manifest"

promoted=()
while read -r name suffix staging digest _; do
  case "$name" in panel|runner|worker|egress-proxy|signal) ;; *) continue ;; esac
  if [ "$mode" = release ]; then
    target="ghcr.io/$owner/$suffix"
    tags=("$version" "${version#v}")
  else
    target="ghcr.io/$owner/artex-rehearsal${suffix#artex}"
    "$here/ghcr-private-probe.sh" "${target#ghcr.io/}"
    tags=("rehearsal-${GITHUB_RUN_ID:-local}")
  fi
  args=()
  for t in "${tags[@]}"; do args+=(-t "$target:$t"); done
  docker buildx imagetools create "${args[@]}" "$staging@$digest"
  for t in "${tags[@]}"; do check "$target:$t" "$digest"; done
  [ "$mode" = release ] || "$here/ghcr-private-probe.sh" "${target#ghcr.io/}"
  promoted+=("$target@$digest")
  [ "$name" != signal ] || echo "signal_digest=$digest" >> "$out"
  echo "| $name | \`$target:${tags[0]}\` | \`$digest\` |" >> "$summary"
done < "$manifest"

# latest-m moves last, once every version tag of every image resolves to its verified digest.
if [ "$mode" = release ]; then
  for ref in "${promoted[@]}"; do
    docker buildx imagetools create -t "${ref%@*}:latest-m" "$ref"
    check "${ref%@*}:latest-m" "${ref#*@}"
  done
fi
echo "promote: $mode done for ${#promoted[@]} images"
