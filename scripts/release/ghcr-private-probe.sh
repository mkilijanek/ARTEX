#!/usr/bin/env bash
# ghcr-private-probe.sh: fail unless every named GHCR repository is NOT anonymously readable.
#
#   scripts/release/ghcr-private-probe.sh <owner/name> [<owner/name> ...]
#
# Used by release.yml (Q-TAG1 variant B, #559) before and after it pushes a release candidate to the private
# staging packages: anything pushed to a public package is pullable at once, so a staging package must be private
# (or not exist yet; GitHub creates a new personal-account package as private). GHCR visibility is per package,
# not per tag. The probe asks the registry, without any credential, for a pull token and then for the tag list:
#
#   token 401 or 403                      not readable anonymously (private, or no such package)   -> OK
#   token 200, tags/list 401, 403 or 404  not readable anonymously                                  -> OK
#   token 200, tags/list 200              anonymously readable, i.e. public                         -> FAIL
#   anything else (5xx, timeout, 000)     cannot tell                                               -> FAIL (closed)
#
# The probe sends no credential, so it cannot leak one. Exit 0 when all names pass, 1 otherwise.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: ghcr-private-probe.sh <owner/name>..." >&2; exit 2; }
registry=${GHCR_PROBE_REGISTRY:-https://ghcr.io}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

rc=0
for repo in "$@"; do
  [[ "$repo" =~ ^[a-z0-9._-]+/[a-z0-9._/-]+$ ]] || { echo "::error::'$repo' is not a lower-case owner/name"; rc=1; continue; }
  code=$(curl -sS --max-time 30 -o "$tmp/token.json" -w '%{http_code}' "$registry/token?scope=repository:$repo:pull" 2>/dev/null) || code=000
  case "$code" in
    401|403)
      echo "private-probe: $repo not anonymously readable (token $code)"
      continue ;;
    200) ;;
    *)
      echo "::error::private-probe: cannot tell whether $repo is public (token request returned $code); failing closed"
      rc=1; continue ;;
  esac
  token=$(jq -r '.token // empty' "$tmp/token.json" 2>/dev/null || true)
  [ -n "$token" ] || { echo "::error::private-probe: no token in the 200 answer for $repo; failing closed"; rc=1; continue; }
  list=$(curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $token" "$registry/v2/$repo/tags/list" 2>/dev/null) || list=000
  case "$list" in
    401|403|404)
      echo "private-probe: $repo not anonymously readable (tags/list $list)" ;;
    200)
      echo "::error::private-probe: $repo is anonymously readable (public); refusing to stage or promote through it"
      rc=1 ;;
    *)
      echo "::error::private-probe: cannot tell whether $repo is public (tags/list returned $list); failing closed"
      rc=1 ;;
  esac
done
exit "$rc"
