#!/bin/bash
# Runs check-profile.sh in a built image with the identity and confinement agent commands get there.
#
#   docker/profiles/run-check.sh <panel|worker> <image>
#
# worker: the flags sandbox/docker.go gives a worker container (uid 30002, read-only root, cap-drop
#         ALL, no-new-privileges, pids/memory/cpu limits, the two tmpfs mounts, a workspace mount),
#         with --network none instead of the per-task network: the check sends no traffic.
# panel:  the panel image runs agent commands (ARTEX_SANDBOX=off) as uid 30002 after dropping every
#         capability and setting no_new_privs (sandbox/stages.go); the same as container options.
#
# The scripts are mounted read-only; the image digest is printed in the record. Exit code is the
# check's. Needs only docker; no registry access unless the image is not local.
set -euo pipefail

profile=${1:-}
image=${2:-}
case $profile in panel | worker) ;; *) echo "usage: $0 <panel|worker> <image>" >&2; exit 2 ;; esac
[ -n "$image" ] || { echo "usage: $0 <panel|worker> <image>" >&2; exit 2; }

here=$(cd "$(dirname "$0")" && pwd)
# A copy the tool account can read (a checkout is often not readable for uid 30002).
stage=$(mktemp -d)
ws=$(mktemp -d)
trap 'rm -rf "$stage" "$ws"' EXIT
install -m 0644 "$here/check-profile.sh" "$here/$profile.manifest" "$stage/"
[ "$profile" != panel ] || install -m 0644 "$here/panel-setuid-expected.txt" "$stage/"
chmod 0755 "$stage"
id=$(docker image inspect -f '{{.Id}}' "$image")
digest=$(docker image inspect -f '{{join .RepoDigests ","}}' "$image")
label="$image id=$id${digest:+ repo-digest=$digest}"

common=(--rm --network none --cap-drop ALL --security-opt no-new-privileges:true
  --user 30002:30002 -v "$stage:/mnt/profiles:ro" -e "ARTEX_PROFILE_IMAGE=$label" --entrypoint bash)

case $profile in
  worker)
    chmod 0777 "$ws"
    docker run "${common[@]}" --read-only --pids-limit 512 --memory 2g --cpus 2 \
      --tmpfs /tmp:rw,noexec,nosuid,size=512m \
      --tmpfs /home/exec:rw,nosuid,size=128m,uid=30002,gid=30002,mode=0700 \
      -v "$ws:/workspace:rw" -w /workspace \
      "$image" /mnt/profiles/check-profile.sh worker ;;
  panel)
    docker run "${common[@]}" --tmpfs /tmp:rw,nosuid,size=1g -w /home/artex-tool \
      "$image" /mnt/profiles/check-profile.sh panel ;;
esac
