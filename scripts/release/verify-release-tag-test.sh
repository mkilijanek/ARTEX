#!/usr/bin/env bash
# Tests of verify-release-tag.sh and release-statement.sh with REAL SSH-signed git tags made with a throwaway key in a
# temporary repository (no network, no real key).
#   scripts/release/verify-release-tag-test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
command -v ssh-keygen >/dev/null || { echo "ssh-keygen missing"; exit 1; }

ssh-keygen -q -t ed25519 -N '' -C test -f "$work/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "$work/other"
echo "rel@example.invalid namespaces=\"artex-release\" $(cut -d' ' -f1,2 "$work/key.pub")" > "$work/release-signers"

# Ignore the user's and the system's git configuration (tag.gpgSign, commit.gpgSign, signing keys): only the
# throwaway keys of this test may sign anything.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q "$work/r"
cd "$work/r"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=rel@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=rel@example.invalid
git commit -q --allow-empty -m candidate
candidate=$(git rev-parse HEAD)
git commit -q --allow-empty -m other
other_commit=$(git rev-parse HEAD)

d() { printf 'sha256:%064d' "$1"; }
cat > "$work/manifest.txt" <<EOF
egress-proxy artex-egress-proxy ghcr.io/o/artex-staging-egress-proxy $(d 4)
panel artex ghcr.io/o/artex-staging $(d 1)
runner artex-runner ghcr.io/o/artex-staging-runner $(d 2)
signal artex-signal ghcr.io/o/artex-staging-signal $(d 5)
worker artex-worker ghcr.io/o/artex-staging-worker $(d 3)
version v9.9.9m
commit $candidate
mode release
run 1
SHA256SUMS $(d 7)
EOF
"$here/release-statement.sh" v9.9.9m "$work/manifest.txt" o/r ghcr.io/o > "$work/statement"

sign_tag() { # <name> <commit> <message file> <key>
  git -c gpg.format=ssh -c user.signingkey="$2" tag -f -s -F "$4" "$1" "$3" > /dev/null 2>&1
}
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }
verify() { "$here/verify-release-tag.sh" "$1" "$candidate" "$work/release-signers" "$work/statement" > "$work/log" 2>&1; }

sign_tag v9.9.9m "$work/key" "$candidate" "$work/statement"
if verify v9.9.9m; then ok "signed tag with the statement passes"; else bad "valid tag refused: $(cat "$work/log")"; fi

sed "s/$(d 3)/$(d 9)/" "$work/statement" > "$work/changed"
sign_tag v9.9.9m "$work/key" "$candidate" "$work/changed"
if verify v9.9.9m; then bad "changed digest accepted"; else ok "message with one changed digest refused"; fi

sign_tag v9.9.9m "$work/other" "$candidate" "$work/statement"
if verify v9.9.9m; then bad "foreign key accepted"; else ok "tag signed with a key not in release-signers refused"; fi

sign_tag v9.9.9m "$work/key" "$other_commit" "$work/statement"
if verify v9.9.9m; then bad "wrong commit accepted"; else ok "tag on another commit refused"; fi

git tag -d v9.9.9m > /dev/null
git tag v9.9.9m "$candidate"
if verify v9.9.9m; then bad "lightweight tag accepted"; else ok "lightweight tag refused"; fi

git tag -d v9.9.9m > /dev/null
git tag -a -F "$work/statement" v9.9.9m "$candidate"
if verify v9.9.9m; then bad "unsigned tag accepted"; else ok "unsigned annotated tag refused"; fi

# release-statement.sh refuses a rehearsal manifest and a manifest for another version.
sed 's/^mode release/mode rehearsal/' "$work/manifest.txt" > "$work/m2"
if "$here/release-statement.sh" v9.9.9m "$work/m2" > /dev/null 2>&1; then bad "rehearsal manifest accepted"; else ok "rehearsal manifest refused"; fi
if "$here/release-statement.sh" v9.9.8m "$work/manifest.txt" > /dev/null 2>&1; then bad "other version accepted"; else ok "manifest of another version refused"; fi

exit "$fail"
