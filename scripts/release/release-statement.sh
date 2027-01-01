#!/usr/bin/env bash
# release-statement.sh: print the release statement (docs/RELEASE-SIGNING.md) of a VERIFIED release run, from the
# run's release-manifest artifact, before anything is published.
#
#   scripts/release/release-statement.sh <tag> <release-manifest.txt> [<repo> [<registry>]]
#
# The statement names the candidate commit, the SHA-256 of SHA256SUMS and, for each of the five images, the PUBLIC
# reference at the digest that was verified in staging (the promotion copies that digest unchanged). The owner signs
# it before the approval by using it as the message of the signed release tag:
#
#   gh run download <run-id> -R mkilijanek/ARTEX -n release-manifest -D /tmp/rm
#   scripts/release/release-statement.sh vX.Y.Zm /tmp/rm/release-manifest.txt > vX.Y.Zm.statement
#   git tag -s vX.Y.Zm <candidate sha> -F vX.Y.Zm.statement
#
# release.yml (promote-images) checks the tag signature and that the tag message equals this statement for the run's
# manifest, so the owner's signature covers the exact digests before any copy. scripts/sign-release.sh produces the
# same statement from the published release afterwards.
set -euo pipefail

tag=${1:?usage: release-statement.sh <tag> <release-manifest.txt> [<repo> [<registry>]]}
manifest=${2:?manifest}
repo=${3:-${ARTEX_RELEASE_REPO:-mkilijanek/ARTEX}}
registry=${4:-${ARTEX_RELEASE_REGISTRY:-ghcr.io/${repo%%/*}}}
registry=${registry,,}

[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+m$ ]] || { echo "release-statement: '$tag' is not vMAJOR.MINOR.PATCHm" >&2; exit 1; }
field() { awk -v k="$1" '$1 == k { print $2 }' "$manifest"; }
[ "$(field version)" = "$tag" ] || { echo "release-statement: the manifest is for '$(field version)', not $tag" >&2; exit 1; }
[ "$(field mode)" = release ] || { echo "release-statement: the manifest is from a '$(field mode)' run, not a release run" >&2; exit 1; }
commit=$(field commit)
sums=$(field SHA256SUMS)
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "release-statement: no commit in the manifest" >&2; exit 1; }
[[ "$sums" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "release-statement: no SHA256SUMS hash in the manifest" >&2; exit 1; }

echo "artex-release-statement v1"
echo "repo: $repo"
echo "tag: $tag"
echo "commit: $commit"
echo "SHA256SUMS: $sums"
# Same order as scripts/sign-release.sh.
for suffix in artex artex-runner artex-worker artex-egress-proxy artex-signal; do
  digest=$(awk -v s="$suffix" '$2 == s { print $4 }' "$manifest")
  [ "$(awk -v s="$suffix" '$2 == s' "$manifest" | wc -l)" -eq 1 ] && [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || { echo "release-statement: no single verified digest for $suffix in the manifest" >&2; exit 1; }
  echo "image: $registry/$suffix@$digest"
done
