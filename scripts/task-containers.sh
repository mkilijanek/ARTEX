#!/usr/bin/env bash
# List or stop the task containers (worker and egress proxy) that the runner of THIS installation started.
#
# Usage:
#   scripts/task-containers.sh list    # ID, name and state of each one, running or not
#   scripts/task-containers.sh stop    # stop the running ones; fails unless none runs afterwards
#
# Run it at the installation root as a user who may use Docker (backup.sh --stop-services and restore.sh call it).
#
# How an installation's containers are recognised. The runner labels every container it creates with
# artex.managed_by=artex-runner, artex.task=<task id> and artex.component=worker|egress-proxy (sandbox/types.go).
# Those labels are the same for every installation on a Docker host, so they are only the first filter: a
# container belongs to this installation when one of its bind mounts comes from this installation's data
# directory. The runner bind-mounts data/tasks/<id> into the worker and data/egress-audit/<id> into the egress
# proxy, with the host path it reads from its own container's mounts (or from ARTEX_HOST_WORKSPACE_ROOT and
# ARTEX_HOST_AUDIT_ROOT when they are absolute). Two installations never share a data directory, so the host path
# identifies the installation. Containers of other installations, and any container without such a mount, are
# never listed or stopped.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  list|stop) ACTION=$1 ;;
  *) echo "usage: scripts/task-containers.sh list|stop" >&2; exit 2 ;;
esac

HOST_WS=""; HOST_AUDIT=""
if [ -f .env ]; then
  # Only these two values are read; the rest of .env stays out of this process.
  HOST_WS=$(set -a; . ./.env; printf '%s' "${ARTEX_HOST_WORKSPACE_ROOT:-}")
  HOST_AUDIT=$(set -a; . ./.env; printf '%s' "${ARTEX_HOST_AUDIT_ROOT:-}")
fi

# The host directories of this installation that the runner mounts into task containers.
ROOTS=()
add_root() { [ -n "$1" ] && ROOTS+=("${1%/}"); return 0; }
case "$HOST_WS" in /*) add_root "$HOST_WS" ;; esac
case "$HOST_AUDIT" in /*) add_root "$HOST_AUDIT" ;; esac
add_root "$PWD/data/tasks"; add_root "$PWD/data/egress-audit"
PHYS=$(pwd -P)
add_root "$PHYS/data/tasks"; add_root "$PHYS/data/egress-audit"
# What the runner itself resolved: the sources of its own mounts (its container may be stopped; -a finds it).
RUNNER=$(docker compose ps -a -q artex-runner)
if [ -n "$RUNNER" ]; then
  while IFS= read -r src; do add_root "$src"; done < <(docker inspect -f \
    '{{range .Mounts}}{{if or (eq .Destination "/app/data/tasks") (eq .Destination "/app/data/egress-audit")}}{{println .Source}}{{end}}{{end}}' \
    "$RUNNER")
fi

mine() {   # mine ID: true when a bind mount of the container comes from one of ROOTS
  local src r
  while IFS= read -r src; do
    [ -n "$src" ] || continue
    for r in "${ROOTS[@]}"; do
      case "$src" in "$r"|"$r"/*) return 0 ;; esac
    done
  done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' "$1" 2>/dev/null || true)
  return 1
}

ours() {   # ours [running]: IDs of this installation's task containers (all, or only the running ones)
  local id filter=()
  [ "${1:-}" = running ] && filter=(--filter status=running)
  # docker ps fails loudly (set -e) when Docker cannot be reached: an empty answer must mean "none".
  local ids
  ids=$(docker ps -a -q --no-trunc --filter label=artex.managed_by=artex-runner "${filter[@]}")
  for id in $ids; do
    if mine "$id"; then printf '%s\n' "$id"; fi
  done
}

if [ "$ACTION" = list ]; then
  for id in $(ours); do
    docker inspect -f '{{.Id}} {{.Name}} {{.State.Status}} task={{index .Config.Labels "artex.task"}} component={{index .Config.Labels "artex.component"}}' "$id" \
      | sed 's#^\(.\{12\}\)[0-9a-f]* /#\1 #'
  done
  exit 0
fi

running=$(ours running)
if [ -n "$running" ]; then
  # shellcheck disable=SC2086 # one ID per word
  docker stop $running >/dev/null
fi
left=$(ours running)
if [ -n "$left" ]; then
  echo "task containers of this installation still running: $left" >&2
  exit 1
fi
echo "task containers of this installation: none running ($(printf '%s' "$running" | grep -c . || true) stopped now)"
