#!/usr/bin/env bash
# verify-release-tag.sh: the git-side check of the owner's release tag in release.yml (promote-images).
#
#   scripts/release/verify-release-tag.sh <tag> <candidate sha> <release-signers file> <expected statement file>
#
# Run inside a clone that has refs/tags/<tag> (fetched from the remote). Fails unless:
#   - the tag is ANNOTATED (a tag object) and points to <candidate sha>;
#   - its SSH signature verifies with a key in <release-signers file> (the file allows the namespace
#     "artex-release" for release statements; a git tag signature uses the namespace "git", so the check runs on a
#     copy with that namespace);
#   - its message (without the signature, trailing blank lines removed) is exactly <expected statement file>, the
#     release statement of the run's verified digests (scripts/release/release-statement.sh).
# release.yml also requires GitHub's verification of the same tag object (API) before this script runs.
set -euo pipefail

tag=${1:?usage: verify-release-tag.sh <tag> <candidate> <release-signers> <expected statement>}
candidate=${2:?candidate}
signers=${3:?release-signers}
expected=${4:?expected statement}

[[ "$candidate" =~ ^[0-9a-f]{40}$ ]] || { echo "::error::candidate must be a full SHA"; exit 1; }
[ "$(git cat-file -t "refs/tags/$tag" 2>/dev/null)" = tag ] \
  || { echo "::error::$tag is not an annotated tag (a release needs git tag -s)"; exit 1; }
[ "$(git rev-parse "refs/tags/$tag^{commit}")" = "$candidate" ] \
  || { echo "::error::tag $tag does not point to the verified candidate $candidate"; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed 's/namespaces="artex-release"/namespaces="git"/' "$signers" > "$work/allowed_signers"
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$work/allowed_signers" verify-tag "refs/tags/$tag" \
  || { echo "::error::tag $tag is not signed with a key in $signers"; exit 1; }

git cat-file tag "refs/tags/$tag" | sed '1,/^$/d' | sed '/^-----BEGIN SSH SIGNATURE-----$/,$d' \
  | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}' > "$work/message"
diff -u "$expected" "$work/message" \
  || { echo "::error::the message of tag $tag is not the release statement of the verified digests"; exit 1; }
echo "tag $tag: annotated, on $candidate, signed with a release-signers key, message = release statement"
