#!/bin/bash
# Checks a shipped image against its declared tool profile (issue 575), from inside the image, as
# the account that runs agent commands there. Read-only, offline, synthetic inputs only.
#
#   check-profile.sh <panel|worker>
#
# Do not start this by hand; run-check.sh starts it with the profile's identity and confinement.
# The script refuses to run as root: the inventory is what the non-root tool account finds.
#
# It prints a versioned inventory record, then one row per manifest entry and fixed rows for the
# identity and the writable paths, in the format of docker/base/check-tools.sh (PASS/FAIL/SKIP and
# a closing count line). It exits 1 on any FAIL.
#
# The manifest (<profile>.manifest next to this script) declares, per entry, one class:
#
#   supported   advertised to agents in this profile: must be present and its probe must succeed
#   present     installed for another component, not offered to agents: must be present
#   excluded    intentionally not in this profile (a recorded decision): must be absent
#   unavailable not in this profile and no decision recorded yet (requested in an issue): must be absent
#   prohibited  must never be available to agents (privilege elevation): must be absent
#
# and one kind: cmd (a program on PATH; probe = the program with the given arguments), py (a module
# the profile's python3 imports), node (a module node resolves with require()). The record never
# grants anything: what an agent may run is decided in code (agent/capability.go), not here.
#
# The environment is rebuilt before the checks, the way the server builds it for an agent command:
# panel = sandbox/env.go ToolEnv (PANEL_PASS_ENV mirrors passEnv; a Go test keeps them equal),
# worker = the Env of the worker container in sandbox/docker.go. Nothing else of the caller's
# environment is kept, and no variable value is printed except the fixed ones listed in the record.

set -u
export LC_ALL=C

TOOL_UID=30002
TOOL_GID=30002
TOOL_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# The names sandbox/env.go passEnv lets through from the server to a tool process (panel profile).
PANEL_PASS_ENV="HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy NO_PROXY no_proxy NODE_USE_ENV_PROXY SSL_CERT_FILE CURL_CA_BUNDLE REQUESTS_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS PAGER GIT_PAGER SYSTEMD_PAGER DEBIAN_FRONTEND TERM LANG LC_ALL TZ COLUMNS LINES PLAYWRIGHT_BROWSERS_PATH ARTEX_USER_AGENT"
# NODE_PATH is not passed through: ToolEnv sets it only when the server's value is exactly ToolNodePath.
TOOL_NODE_PATH=/usr/lib/node_modules
# Variables whose value the record shows: paths and locale only, never a proxy or a credential.
SHOWN_ENV="HOME PATH TMPDIR LANG NODE_PATH PLAYWRIGHT_BROWSERS_PATH"

HERE=$(cd "$(dirname "$0")" && pwd)

usage() { echo "usage: $0 <panel|worker>" >&2; exit 2; }

PROFILE=${1:-}
case $PROFILE in panel | worker) ;; *) usage ;; esac
MANIFEST=$HERE/$PROFILE.manifest
[ -r "$MANIFEST" ] || { echo "no manifest $MANIFEST" >&2; exit 2; }
[ "$(id -u)" -ne 0 ] || { echo "run as the tool account, not root (use run-check.sh)" >&2; exit 2; }

# Rebuild the environment once, then continue in the clean one.
if [ "${CP_CLEAN:-}" != 1 ]; then
  case $PROFILE in
    panel)
      envs=()
      for k in $PANEL_PASS_ENV; do
        [ -n "${!k+x}" ] && envs+=("$k=${!k}")
      done
      [ "${NODE_PATH-}" = "$TOOL_NODE_PATH" ] && envs+=("NODE_PATH=$TOOL_NODE_PATH")
      exec env -i "${envs[@]}" HOME=/home/artex-tool USER=artex-tool LOGNAME=artex-tool PATH="$TOOL_PATH" \
        TMPDIR=/tmp CP_CLEAN=1 ARTEX_PROFILE_IMAGE="${ARTEX_PROFILE_IMAGE:-unknown}" bash "$0" "$PROFILE" ;;
    worker)
      # The proxy variables have the schemes and ports of sandbox/docker.go; the host does not exist (the check
      # runs without a network), which is enough for tools that read them at start-up.
      exec env -i PATH="$TOOL_PATH" HOME=/home/exec LANG=C.UTF-8 TERM=xterm \
        HTTP_PROXY=http://artex-egress-check:3128 HTTPS_PROXY=http://artex-egress-check:3128 \
        ALL_PROXY=socks5h://artex-egress-check:1080 NO_PROXY=localhost,127.0.0.1 \
        http_proxy=http://artex-egress-check:3128 https_proxy=http://artex-egress-check:3128 \
        all_proxy=socks5h://artex-egress-check:1080 no_proxy=localhost,127.0.0.1 \
        CP_CLEAN=1 ARTEX_PROFILE_IMAGE="${ARTEX_PROFILE_IMAGE:-unknown}" bash "$0" "$PROFILE" ;;
  esac
fi

pass=0
fail=0
skip=0

report() { # report <PASS|FAIL> <name> <output>
  local first
  first=$(printf '%s\n' "$3" | grep -m1 . | cut -c1-140)
  printf '%-4s %s\n' "$1" "$2"
  if [ "$1" = FAIL ]; then
    printf '%s\n' "$3" | tail -n 20 | sed 's/^/       | /'
  elif [ -n "$first" ]; then
    printf '       > %s\n' "$first"
  fi
}

ok() { pass=$((pass + 1)); report PASS "$1" "$2"; }
bad() { fail=$((fail + 1)); report FAIL "$1" "$2"; }

# present_probe <kind> <name> <args...>: exit 0 when the entry is there and its probe works.
present_probe() {
  local kind=$1 name=$2
  shift 2
  case $kind in
    cmd)
      command -v "$name" >/dev/null || { echo "$name is not on PATH"; return 1; }
      [ $# -gt 0 ] || { command -v "$name"; return; }
      local out rc=0
      out=$(timeout -k 5 60 "$name" "$@" </dev/null 2>&1) || rc=$?
      printf '%s\n' "$out" | head -n 3
      return "$rc" ;;
    py)
      timeout -k 5 60 python3 -c 'import importlib, sys
m = importlib.import_module(sys.argv[1])
print(sys.argv[1], getattr(m, "__version__", ""), getattr(m, "__file__", "built-in"))' "$name" 2>&1 ;;
    node)
      command -v node >/dev/null || { echo "node is not on PATH"; return 1; }
      timeout -k 5 60 node -e 'const p = require.resolve(process.argv[1]); require(process.argv[1]); console.log(process.argv[1] + " " + p)' "$name" 2>&1 ;;
  esac
}

# absent_probe <kind> <name>: exit 0 when the entry is not there. A module that is there but fails to
# load does not count as absent: only "not found" does.
absent_probe() {
  local kind=$1 name=$2 out
  case $kind in
    cmd)
      if out=$(command -v "$name"); then echo "found: $out"; return 1; fi
      echo "not on PATH" ;;
    py)
      out=$(python3 -c 'import importlib, sys
try:
    importlib.import_module(sys.argv[1])
except ModuleNotFoundError as e:
    if e.name == sys.argv[1].split(".")[0] or e.name == sys.argv[1]:
        print("ModuleNotFoundError:", e.name); sys.exit(0)
    raise
print("importable"); sys.exit(1)' "$name" 2>&1) || { echo "$out"; return 1; }
      echo "$out" ;;
    node)
      if ! command -v node >/dev/null; then echo "no node on PATH"; return 0; fi
      out=$(node -e 'try { require.resolve(process.argv[1]); console.log("resolvable"); process.exit(1) }
catch (e) { if (e.code === "MODULE_NOT_FOUND") { console.log("MODULE_NOT_FOUND"); process.exit(0) } throw e }' "$name" 2>&1) \
        || { echo "$out"; return 1; }
      echo "$out" ;;
  esac
}

# ---------------------------------------------------------------- record ---

shown_env() {
  local k
  for k in $SHOWN_ENV; do
    if [ -n "${!k+x}" ]; then printf '  %s=%s\n' "$k" "${!k}"; else printf '  %s (unset)\n' "$k"; fi
  done
}

echo "artex-profile-inventory v1"
echo "profile: $PROFILE"
echo "image: $ARTEX_PROFILE_IMAGE"
echo "identity: uid=$(id -u) gid=$(id -g) groups=$(id -G)"
echo "python3: $(python3 -c 'import sys; print(sys.version.split()[0], sys.executable)' 2>/dev/null || echo absent)"
echo "node: $(node --version 2>/dev/null || echo absent)"
echo "environment (fixed names):"
shown_env

# ---------------------------------------------------------------- fixed rows ---

f_identity() {
  local k v got
  got="uid=$(id -u) gid=$(id -g) groups=$(id -G)"
  [ "$got" = "uid=$TOOL_UID gid=$TOOL_GID groups=$TOOL_GID" ] || { echo "identity is '$got'"; return 1; }
  grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status || { echo "no_new_privs is not set"; return 1; }
  while read -r k v; do
    case $k in
      CapInh: | CapPrm: | CapEff: | CapAmb:) [ -z "${v//0/}" ] || { echo "$k $v is not empty"; return 1; } ;;
    esac
  done </proc/self/status
  echo "$got NoNewPrivs=1, no effective, permitted, inheritable or ambient capability"
}

f_writable() { # f_writable <dir>: the tool account can create and remove a file there
  local f
  f=$(mktemp -p "$1" .check-profile.XXXXXX) || { echo "cannot create a file in $1"; return 1; }
  rm -f "$f"
  echo "$1 is writable"
}

f_rootfs_read_only() {
  local d
  for d in / /usr /opt /etc; do
    if touch "$d/.check-profile.$$" 2>/dev/null; then rm -f "$d/.check-profile.$$"; echo "$d is writable"; return 1; fi
  done
  echo "/, /usr, /opt and /etc are not writable"
}

f_tmp_noexec() { # the worker mounts /tmp noexec; the prompt says so
  local f
  f=$(mktemp -p /tmp .check-profile.XXXXXX) || return 1
  printf '#!/bin/sh\necho ran\n' >"$f"
  chmod 0700 "$f"
  if "$f" 2>/dev/null; then rm -f "$f"; echo "a file in /tmp can be executed"; return 1; fi
  rm -f "$f"
  echo "/tmp is noexec"
}

# Panel: the setuid/setgid files are exactly the reviewed list. A tool process runs with no_new_privs (see
# f_identity), so none of them can raise its privileges; the row catches a new one entering the image.
f_setuid_expected() {
  local got
  got=$(find / -xdev -perm /6000 -type f 2>/dev/null | sort)
  if [ "$got" != "$(sort "$HERE/panel-setuid-expected.txt")" ]; then
    echo "setuid/setgid files differ from panel-setuid-expected.txt (< expected, > found):"
    diff <(sort "$HERE/panel-setuid-expected.txt") <(printf '%s\n' "$got")
    return 1
  fi
  printf '%s\n' "$got" | wc -l | sed 's/$/ setuid\/setgid files, as expected/'
}

f_no_setuid() {
  local found
  found=$(find / -xdev -perm /6000 -type f 2>/dev/null | head -20)
  [ -z "$found" ] || { echo "setuid/setgid files:"; printf '%s\n' "$found"; return 1; }
  echo "no setuid or setgid file"
}

# A file capability with the effective bit cannot be granted in a container with an empty bounding
# set: execve fails with EPERM, so the program is present but unusable (ping in the worker, issue 575).
f_no_file_caps() {
  python3 - <<'PY'
import os, sys
found = []
for top in ("/usr", "/opt"):
    for d, _, files in os.walk(top):
        for f in files:
            p = os.path.join(d, f)
            try:
                if not os.path.islink(p) and "security.capability" in os.listxattr(p):
                    found.append(p)
            except OSError:
                pass
if found:
    print("files with a capability:", *found)
    sys.exit(1)
print("no file under /usr or /opt carries a file capability")
PY
}

# Panel, issue 572: a Node script launches Playwright's Chromium with the default options (Playwright's own
# sandbox defaults are kept; nothing is relaxed here) and loads a page served inside the container on
# 127.0.0.1. No traffic leaves the container (the check runs with --network none).
f_browser_launch() {
  local d port pid rc=0 marker=artex-profile-marker-7c1e
  d=$(mktemp -d -p /tmp check-browser.XXXXXX) || return 1
  printf '<!doctype html><title>%s</title><p>%s</p>\n' "$marker" "$marker" >"$d/index.html"
  port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
  python3 -m http.server "$port" --bind 127.0.0.1 --directory "$d" >/dev/null 2>&1 &
  pid=$!
  timeout -k 5 120 node -e '
const { chromium } = require("playwright");
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  for (let i = 0; i < 50; i++) {
    try { await page.goto(process.argv[1], { timeout: 5000 }); break; }
    catch (e) { if (i === 49) throw e; await new Promise(r => setTimeout(r, 100)); }
  }
  const title = await page.title();
  console.log("chromium " + browser.version() + " loaded the local page, title " + title);
  await browser.close();
  if (title !== process.argv[2]) process.exit(1);
})().catch(e => { console.error(String(e)); process.exit(1); });' "http://127.0.0.1:$port/" "$marker" 2>&1 || rc=$?
  kill "$pid" 2>/dev/null
  rm -rf "$d"
  return "$rc"
}

# Issue 574: the HTTP client libraries build their clients in the profile's environment (in the worker that
# includes the socks5h ALL_PROXY, which httpx refuses without socksio) and fetch a page served on 127.0.0.1,
# which NO_PROXY keeps direct. No traffic leaves the container.
f_py_http_clients() {
  local d port pid rc=0
  d=$(mktemp -d -p /tmp check-http.XXXXXX) || return 1
  echo artex-profile-http-ok >"$d/index.html"
  port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
  python3 -m http.server "$port" --bind 127.0.0.1 --directory "$d" >/dev/null 2>&1 &
  pid=$!
  timeout -k 5 60 python3 - "http://127.0.0.1:$port/" <<'PY' 2>&1 || rc=$?
import asyncio, sys, time
import aiohttp, httpx, requests
url = sys.argv[1]
for _ in range(50):
    try:
        requests.get(url, timeout=2)
        break
    except requests.ConnectionError:
        time.sleep(0.1)
async def via_aiohttp():
    async with aiohttp.ClientSession(trust_env=True) as s:
        async with s.get(url) as r:
            return await r.text()
got = {
    "requests": requests.get(url, timeout=5).text,
    "httpx": httpx.Client().get(url).text,
    "aiohttp": asyncio.run(via_aiohttp()),
}
bad = [k for k, v in got.items() if "artex-profile-http-ok" not in v]
if bad:
    sys.exit("wrong body from " + ", ".join(bad))
print("requests, httpx and aiohttp fetched the local page")
PY
  kill "$pid" 2>/dev/null
  rm -rf "$d"
  return "$rc"
}

# Panel, issue 590: the tools bbot installed carry their pinned versions, read from the tool home's links
# (the paths bbot uses at scan time). bbot ignores its version pins, so the image replaces these two.
f_bbot_tool_versions() {
  local t=$HOME/.bbot/tools g r
  g=$("$t/gowitness" version 2>&1 | grep -x 'gowitness: .*')
  r=$("$t/node/bin/node" "$t/retirejs/node_modules/.bin/retire" --version 2>&1)
  echo "$g, retire.js $r"
  [ "$g" = "gowitness: 3.2.2" ] && [ "$r" = "6.1.2" ]
}

row() { # row <name> <function...>
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then ok "$name" "$out"; else bad "$name" "$out"; fi
}

echo "== identity and paths"
row "identity: uid/gid $TOOL_UID, no_new_privs, no capabilities" f_identity
row "HOME ($HOME) is writable" f_writable "$HOME"
case $PROFILE in
  worker)
    row "/workspace is writable" f_writable /workspace
    row "/tmp is writable" f_writable /tmp
    row "the root filesystem is read-only" f_rootfs_read_only
    row "/tmp does not execute files" f_tmp_noexec
    row "no setuid or setgid file in the image" f_no_setuid
    row "no file capability in the image" f_no_file_caps ;;
  panel)
    row "/tmp is writable" f_writable /tmp
    row "setuid/setgid files equal panel-setuid-expected.txt" f_setuid_expected
    row "no file capability in the image" f_no_file_caps
    row "bbot's gowitness is 3.2.2 and its retire.js is 6.1.2" f_bbot_tool_versions
    row "a Node script launches Chromium with require('playwright') and loads a local page" f_browser_launch ;;
esac

# ---------------------------------------------------------------- manifest ---

echo "== Python HTTP clients"
row "requests, httpx and aiohttp build clients in this environment and fetch a local page" f_py_http_clients

echo "== manifest ($PROFILE.manifest)"
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  case $line in '' | '#'*) continue ;; esac
  # Strict syntax: single spaces, no tabs, no quoting, a plain name. Anything else is a manifest error.
  if ! [[ $line =~ ^(supported|present|excluded|unavailable|prohibited)\ (cmd|py|node)\ ([A-Za-z0-9@][A-Za-z0-9._/@+-]*)(\ [^[:space:]].*)?$ ]] \
    || [[ $line == *'  '* || $line == *$'\t'* || $line == *' ' ]]; then
    bad "manifest line $n is malformed" "$line"
    continue
  fi
  class=${BASH_REMATCH[1]} kind=${BASH_REMATCH[2]} name=${BASH_REMATCH[3]} rest=${BASH_REMATCH[4]# }
  read -r -a args <<<"$rest"
  case $class in
    supported | present)
      if out=$(present_probe "$kind" "$name" "${args[@]}"); then ok "$class $kind $name" "$out"
      else bad "$class $kind $name" "$out"; fi ;;
    excluded | unavailable | prohibited)
      if [ ${#args[@]} -gt 0 ]; then bad "manifest line $n: $class takes no probe arguments" "$line"; continue; fi
      if out=$(absent_probe "$kind" "$name"); then ok "$class $kind $name" "$out"
      else bad "$class $kind $name" "$out"; fi ;;
  esac
done <"$MANIFEST"

echo "check-profile: $pass passed, $fail failed, $skip skipped (profile $PROFILE)"
[ "$fail" -eq 0 ]
