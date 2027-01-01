#!/usr/bin/env bash
# verify-register-rc.sh: the "verify on the RC image" reachability checks of register rows P11–P17 and P19 (panel)
# and W3–W7 (worker) in docs/release/v0.9.0m-residual-risk.md, run offline against given image refs.
#
# Usage:
#   scripts/release/verify-register-rc.sh --panel <ref> --worker <ref> [--out <dir>] [--no-strace] [--pg-image <ref>]
#
#   <ref> is a local image (name:tag, image ID, or name@sha256:<digest> that is already pulled). The script never
#   pulls (`--pull never`) and never builds. Both images are expected: with only one of them the other image's rows
#   are NOT_RUN and the exit code is 3 (incomplete).
#   --out names the evidence directory. It must not exist yet or be empty, and must not resolve inside this
#   repository; without --out a fresh `mktemp -d` directory under ${TMPDIR:-/tmp} is used. The script never deletes
#   anything outside the containers it starts.
#
# Every container runs with `docker run --rm --network none --pull never` (the panel's D-Bus run: see dbus below).
# The only host mount is a read-only scripts dir (a fresh `mktemp -d` dir $OUT/scripts.XXXXXX, mounted at /mnt/v)
# that holds the in-container helpers and, when the host has strace, a self-contained strace bundle (host strace,
# its libraries and the host loader). No privileges or capabilities are added. The linkage, named and *.mdb scans
# run as root (`--user 0`) in their throwaway container so that no directory is skipped; the DNS clients run as the
# image's default user.
#
# Checks per image:
#   linkage   which installed packages depend on libxml2, liblmdb0, libglib2.0-0 and libsqlite3-0 (dpkg status,
#             Depends + Pre-Depends), and which ELF files link their sonames, directly (DT_NEEDED) and
#             transitively (through other libraries in the image), with the owning dpkg package of each file.
#             A scan that did not finish, or hit unreadable paths, makes the linkage check NOT_RUN, never PASS
#   named     whether bind9 (named) is installed
#   mdb       any *.mdb file in the image
#   dns       dig, host and nslookup against a local DNS stub on 127.0.0.1 under strace: every open/openat/creat of
#             an XML or LMDB data file (shared-library loads are not data opens); NOT_RUN without strace or when
#             ptrace is refused, or when a client gets no answer from the stub
#   dbus      the image started with its default entrypoint and command: FAIL on any D-Bus process, bus socket in
#             /run/dbus or /var/run/dbus, D-Bus entry in /proc/net/unix, or DBUS_SESSION_BUS_ADDRESS in a process
#             environment. Installed dbus-daemon, dbus-broker or at-spi-bus-launcher binaries are only reported.
#             The panel needs PostgreSQL to start: a throwaway PostgreSQL (--pg-image, default postgres:16-alpine,
#             local only) runs with --network none and data on tmpfs, and the panel joins its network namespace
#             (--network container:<pg>), so both see only that namespace's loopback; the DSN uses a synthetic
#             password. The panel check waits up to 120 s for :8787 to listen. If it never listens, an observed
#             D-Bus process or socket is still FAIL; a clean result is then NOT_RUN.
#   chrome    (panel) every Chromium build under $PLAYWRIGHT_BROWSERS_PATH (/opt/ms-playwright): chrome and
#             chrome-headless-shell, each run once with --version as the image's default user
#   probe     (panel, INFO only) in that running panel, one headless Chromium page on about:blank through the
#             image's global Playwright module; reports any dbus-daemon or AT-SPI bus process that appears and the
#             process chain that started it. It never changes a row verdict
#
# Rows (expected sets are the ones the register names; anything outside them is FAIL, to be registered or
# escalated):
#   P11      panel libxml2: named absent; reverse dependencies and the owners of the direct linkers within
#            {bind9-libs, shared-mime-info, libllvm15} (+ libxml2's own packages); dig/host/nslookup
#            open no XML data file
#   P12–P13  panel glib: no D-Bus daemon, process or bus socket in the running panel
#   P14      panel sqlite: reverse dependencies and direct-linker owners within {libnss3}, plus exactly one linker
#            without a dpkg owner, pinned by path: the python:3.12 base's
#            /usr/local/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so (any other unowned
#            linker is FAIL). Linkage only: "no shipped component runs target-supplied SQL" stays a review item
#   P15–P17  panel liblmdb: named absent; reverse dependencies and direct-linker owners within {bind9-libs}; no
#            *.mdb file; dig/host/nslookup open no LMDB file
#   P19      panel Chromium (GHSA-79rr-g767-49f9): at least one chrome and one chrome-headless-shell, and every
#            one of them reports a version >= 157.0.8103.50 (CHROME_MIN); an unreadable version is FAIL
#   W3, W4, W5–W7   as P11, P14, P15–P17 for the worker, with the sets {bind9-libs}, {libpython3.11-stdlib},
#            {bind9-libs}
# A row is NOT_RUN when any of its checks is NOT_RUN, FAIL when any is FAIL, PASS otherwise.
#
# Output: one line per row (PASS / FAIL / NOT_RUN and the reasons) on stdout and in $OUT/rows.txt; evidence per
# image in $OUT/<role>.image.txt, <role>.static.txt (root scan), <role>.dns.txt (DNS clients), <role>.links.txt,
# <role>.dbus.txt and <role>.dbus.log.
# Exit: 0 all PASS, 1 any FAIL, 3 NOT_RUN without FAIL (including a run on one image only), 2 usage or setup error.
# Tests on made-up input: scripts/release/verify-register-rc-test.sh (sources this file with
# VERIFY_REGISTER_RC_SOURCE_ONLY=1, which defines the row functions and returns before doing anything).
set -euo pipefail
umask 022

# ---------------------------------------------------------------- row evaluation (pure functions on evidence files)
declare -A R=()
# subset check: every comma item of $1 within the space list $2
outside() { local x out=""; IFS=, read -ra xs <<<"$1"; for x in "${xs[@]}"; do [ "$x" = none ] && continue; [[ " $2 " == *" $x "* ]] || out="$out $x"; done; echo "${out# }"; }

row() { # id role desc checks...   (each check: "STATUS reason")
  local id="$1" role="$2"; shift 2
  local st=PASS reasons="" c
  for c in "$@"; do
    case "$c" in FAIL*) st=FAIL ;; NOT_RUN*) [ "$st" = PASS ] && st=NOT_RUN ;; esac
    reasons="$reasons; $c"
  done
  # NOT_RUN wins over PASS, FAIL wins over both, but a NOT_RUN is kept visible in the reasons
  printf '%-8s %-7s %s:%s\n' "$id" "$st" "$role" "${reasons#;}" | tee -a "$OUT/rows.txt"
  R[$id]=$st
}

chk() { # file check-name -> "STATUS detail" of the first CHECK line, "NOT_RUN missing" otherwise
  local l; l="$(grep -m1 "^CHECK $2 " "$1" 2>/dev/null || true)"
  [ -n "$l" ] && echo "${l#CHECK "$2" }" || echo "NOT_RUN $2 check produced no result"
}

lib_rows() { # role libpkg soname allowed-set [pinned unowned linker paths, space-separated]
  local role="$1" lib="$2" so="$3" allowed="$4" pinned="${5:-}" f="$OUT/$1.static.txt" rd own bad unowned x ok="" done_l errs
  rd="$(awk -v l="$lib" '$1 == "RDEPS" && $2 == l {print $3}' "$f" 2>/dev/null)"
  if [ -z "$rd" ]; then echo "NOT_RUN reverse dependencies of $lib not read"
  else
    bad="$(outside "$rd" "$allowed")"
    if [ -n "$bad" ]; then echo "FAIL reverse dependencies of $lib outside the register set: $bad"; else echo "PASS reverse dependencies of $lib: $rd"; fi
  fi
  # the linkage scan must have finished, without unreadable paths, and must have counted this soname
  done_l="$(grep -m1 '^ELF-SCAN-DONE ' "$f" 2>/dev/null || true)"
  if [ -z "$done_l" ]; then echo "NOT_RUN linkage scan did not finish (no ELF-SCAN-DONE)"; return; fi
  errs="$(sed -n 's/.* errors=\([0-9][0-9]*\).*/\1/p' <<<"$done_l")"
  if [ "${errs:-x}" != 0 ]; then echo "NOT_RUN linkage scan incomplete: ${errs:-unknown} unreadable paths ($done_l)"; return; fi
  if ! grep -q "^LINK-COUNT $so " "$f"; then echo "NOT_RUN linkage scan for $so produced no result"; return; fi
  own="$(awk -v s="$so" '$1 == "LINK" && $2 == s && $3 == "direct" {print $5}' "$f" | sort -u | paste -sd, -)"
  bad="$(outside "${own:-none}" "$allowed $lib ${lib}-utils -")"
  if [ -n "$bad" ]; then echo "FAIL direct linkers of $so owned by packages outside the register set: $bad"
    return
  fi
  # a linker without a dpkg owner passes only when its exact path is pinned for this row
  unowned="$(awk -v s="$so" '$1 == "LINK" && $2 == s && $3 == "direct" && $5 == "-" {print $4}' "$f")"
  bad=""
  for x in $unowned; do if [[ " $pinned " == *" $x "* ]]; then ok="$ok $x"; else bad="$bad $x"; fi; done
  if [ -n "$bad" ]; then echo "FAIL direct linkers of $so not owned by any package and not pinned for this row:$(echo "$bad" | tr ' ' '\n' | head -6 | paste -sd' ' -)"
  else echo "PASS direct linkers of $so owned by: ${own:-none}${ok:+; pinned unowned:$ok} ($(grep -m1 "^LINK-COUNT $so " "$f" | cut -d' ' -f3-))"; fi
}

dns_check() { # role kind(xml|lmdb)
  local f="$OUT/$1.dns.txt" k="$2" l n bad="" nr=""
  l="$(chk "$f" dns)"
  case "$l" in NOT_RUN*) echo "$l"; return ;; esac
  nr="$(grep -E '^CHECK dns-[a-z-]+ NOT_RUN' "$f" | sed 's/^CHECK //' | paste -sd';' -)"
  n="$(grep -c '^OPENS ' "$f" || true)"
  bad="$(grep '^OPENS ' "$f" | awk -v k="$k" '{for (i = 3; i <= NF; i++) if ($i ~ "^" k "=" && $i != k "=none") print $2 ":" substr($i, length(k) + 2)}' | paste -sd' ' -)"
  if [ -n "$bad" ]; then echo "FAIL DNS clients opened $k data files: $bad"
  elif [ -n "$nr" ]; then echo "NOT_RUN $nr"
  elif [ "$n" -lt 5 ]; then echo "NOT_RUN only $n of 5 DNS client runs traced"
  else echo "PASS dig (udp, tcp, ANY+dnssec), host, nslookup against the stub: no $k data file opened ($n traced runs)"; fi
}

probe_check() {
  local f="$OUT/$1.dbus.txt" l
  l="$(grep -m1 '^CHECK dbus-probe ' "$f" 2>/dev/null || true)"
  [ -n "$l" ] && echo "${l#CHECK dbus-probe }" || echo "NOT_RUN the probe produced no result"
}

dbus_check() {
  local f="$OUT/$1.dbus.txt" s inner up
  inner="$(chk "$f" dbus)"
  up="$(grep -m1 '^STARTUP ' "$f" 2>/dev/null | cut -d' ' -f2- || true)"
  # an observed bus is positive evidence even when the panel never finished starting
  case "$inner" in FAIL*) echo "$inner (startup: ${up:-unknown})"; return ;; esac
  s="$(grep -m1 '^CHECK dbus-start ' "$f" 2>/dev/null || true)"
  [ -n "$s" ] && { echo "${s#CHECK dbus-start } [$inner]"; return; }
  echo "$inner (${up:-startup unknown})"
}

# P19: the first Chromium build with the fix of GHSA-79rr-g767-49f9
CHROME_MIN=157.0.8103.50
# version_ge a b: a >= b for dotted numeric versions
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | head -1)" = "$2" ]; }

chrome_check() { # role -> "STATUS reason" from $OUT/<role>.chrome.txt (lines: CHROME <kind> <path> <version|->)
  local f="$OUT/$1.chrome.txt" kind path ver n=0 bad="" ok="" k
  grep -q '^CHROME-SCAN-DONE' "$f" 2>/dev/null || { echo "NOT_RUN the Chromium version scan did not finish"; return; }
  while read -r _ kind path ver; do
    n=$((n + 1))
    if [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && version_ge "$ver" "$CHROME_MIN"; then ok="$ok $kind=$ver"
    else bad="$bad $path:${ver:--}"; fi
  done < <(grep '^CHROME ' "$f")
  for k in chrome chrome-headless-shell; do
    grep -q "^CHROME $k " "$f" || bad="$bad $k:absent"
  done
  if [ -n "$bad" ]; then echo "FAIL Chromium below $CHROME_MIN, unreadable or absent:$bad"
  else echo "PASS $n Chromium binaries >= $CHROME_MIN:$ok"; fi
}

P_XML="bind9-libs shared-mime-info libllvm15"
# P14: the panel's Python 3.12 comes from the python:3.12-slim base under /usr/local, without a dpkg owner
P14_PINNED="/usr/local/lib/python3.12/lib-dynload/_sqlite3.cpython-312-x86_64-linux-gnu.so"
evaluate_rows() { # uses PANEL, WORKER, PANEL_OK, WORKER_OK, OUT
  local pf wf id a
if [ "$PANEL_OK" = 1 ]; then
  pf="$OUT/panel.static.txt"
  mapfile -t a < <(lib_rows panel libxml2 libxml2.so.2 "$P_XML")
  row P11 panel "$(chk "$pf" named)" "${a[@]}" "$(dns_check panel xml)"
  row P12–P13 panel "$(dbus_check panel)"
  echo "INFO     panel   P12–P13 Chromium probe (does not change the row): $(probe_check panel)" | tee -a "$OUT/rows.txt"
  mapfile -t a < <(lib_rows panel libsqlite3-0 libsqlite3.so.0 "libnss3" "$P14_PINNED")
  row P14 panel "${a[@]}" "NOTE linkage only; \"no shipped component runs target-supplied SQL\" is a review item, not machine-checked"
  mapfile -t a < <(lib_rows panel liblmdb0 liblmdb.so.0 "bind9-libs")
  row P15–P17 panel "$(chk "$pf" named)" "${a[@]}" "$(chk "$pf" mdb)" "$(dns_check panel lmdb)"
  row P19 panel "$(chrome_check panel)"
elif [ -n "$PANEL" ]; then for id in P11 P12–P13 P14 P15–P17 P19; do row "$id" panel "NOT_RUN image $PANEL not present"; done
else for id in P11 P12–P13 P14 P15–P17 P19; do row "$id" panel "NOT_RUN not requested (no --panel)"; done; fi
if [ "$WORKER_OK" = 1 ]; then
  wf="$OUT/worker.static.txt"
  mapfile -t a < <(lib_rows worker libxml2 libxml2.so.2 "bind9-libs")
  row W3 worker "$(chk "$wf" named)" "${a[@]}" "$(dns_check worker xml)"
  mapfile -t a < <(lib_rows worker libsqlite3-0 libsqlite3.so.0 "libpython3.11-stdlib")
  row W4 worker "${a[@]}" "NOTE linkage only; \"no shipped component runs target-supplied SQL\" is a review item, not machine-checked"
  mapfile -t a < <(lib_rows worker liblmdb0 liblmdb.so.0 "bind9-libs")
  row W5–W7 worker "$(chk "$wf" named)" "${a[@]}" "$(chk "$wf" mdb)" "$(dns_check worker lmdb)"
  echo "INFO     worker  D-Bus at default start (no register row): $(dbus_check worker)" | tee -a "$OUT/rows.txt"
elif [ -n "$WORKER" ]; then for id in W3 W4 W5–W7; do row "$id" worker "NOT_RUN image $WORKER not present"; done
else for id in W3 W4 W5–W7; do row "$id" worker "NOT_RUN not requested (no --worker)"; done; fi
}


final_rc() { # prints the exit code; summary on stderr
  local id rc=0 np=0 nf=0 nn=0
  for id in "${!R[@]}"; do
    case "${R[$id]}" in PASS) np=$((np + 1)) ;; FAIL) nf=$((nf + 1)); rc=1 ;; *) nn=$((nn + 1)); [ "$rc" = 0 ] && rc=3 ;; esac
  done
  [ "${#R[@]}" -gt 0 ] || rc=3
  echo "verify-register-rc: rows $np PASS, $nf FAIL, $nn NOT_RUN; evidence $OUT" >&2
  echo "$rc"
}

[ "${VERIFY_REGISTER_RC_SOURCE_ONLY:-0}" = 1 ] && return 0

PANEL="" WORKER="" OUT="" USE_STRACE=1 PG_IMAGE=postgres:16-alpine
while [ $# -gt 0 ]; do
  case "$1" in
    --panel) PANEL="${2:-}"; shift 2 ;;
    --worker) WORKER="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --no-strace) USE_STRACE=0; shift ;;
    --pg-image) PG_IMAGE="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d'; exit 0 ;;
    *) echo "verify-register-rc: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$PANEL" ] || [ -n "$WORKER" ] || { echo "usage: $0 --panel <ref> --worker <ref> [--out <dir>] [--no-strace]" >&2; exit 2; }
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd -P)"
if [ -n "$OUT" ]; then
  t="$(realpath -m -- "$OUT")"
  case "$t/" in "$REPO_ROOT"/*) echo "verify-register-rc: --out $OUT resolves inside the repository ($REPO_ROOT): refused" >&2; exit 2 ;; esac
  if [ -e "$t" ] || [ -L "$t" ]; then
    { [ -d "$t" ] && [ -z "$(ls -A -- "$t")" ]; } || { echo "verify-register-rc: --out $OUT exists and is not an empty directory: refused" >&2; exit 2; }
  fi
  mkdir -p -- "$t"; OUT="$t"
else
  OUT="$(mktemp -d "${TMPDIR:-/tmp}/verify-register-rc.XXXXXX")"
fi
command -v docker >/dev/null || { echo "verify-register-rc: docker not found" >&2; exit 2; }
command -v python3 >/dev/null || { echo "verify-register-rc: python3 not found" >&2; exit 2; }
# a fresh directory for the helpers; readable by the image's default user (the DNS run)
SCR="$(mktemp -d "$OUT/scripts.XXXXXX")"
chmod 0755 "$SCR"

DNS_PORT=5300
CONTAINERS=()
cleanup() { local c; for c in "${CONTAINERS[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
trap 'echo "verify-register-rc: interrupted" >&2; exit 2' INT TERM

# ---------------------------------------------------------------- in-container helpers (read-only at /mnt/v)
cat >"$SCR/inspect.py" <<'PY'
"""In-container helper: dpkg reverse dependencies, ELF linkage scan, strace open classification."""
import os, re, stat, struct, sys

def owners(errors):
    m = {}
    d = "/var/lib/dpkg/info"
    for f in os.listdir(d):
        if f.endswith(".list"):
            pkg = f[:-5].split(":")[0]
            try:
                with open(os.path.join(d, f), errors="replace") as fh:
                    for line in fh:
                        m.setdefault(line.rstrip("\n"), pkg)
            except OSError:
                errors.append(os.path.join(d, f))
    return m

def rdeps(libpkg):
    out, pkg, fields, ok = [], None, {}, False
    def flush():
        if pkg and ok:
            deps = (fields.get("Depends", "") + "," + fields.get("Pre-Depends", ""))
            for alt in re.split(r"[,|]", deps):
                name = alt.strip().split(" ")[0].split(":")[0]
                if name == libpkg:
                    out.append(pkg); break
    cur = None
    with open("/var/lib/dpkg/status", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line:
                flush(); pkg, fields, ok, cur = None, {}, False, None; continue
            if line[0] in " \t" and cur:
                fields[cur] += " " + line.strip(); continue
            k, _, v = line.partition(":")
            cur = k; fields[k] = v.strip()
            if k == "Package": pkg = v.strip()
            if k == "Status": ok = v.strip().endswith(" installed")
    flush()
    return sorted(set(out))

def elf_dyn(path):
    """(soname, [needed]) for a 64-bit little-endian ELF, None for anything else."""
    with open(path, "rb") as f:
        h = f.read(64)
        if len(h) < 64 or h[:4] != b"\x7fELF" or h[4] != 2 or h[5] != 1:
            return None
        phoff, = struct.unpack_from("<Q", h, 32)
        phentsize, phnum = struct.unpack_from("<HH", h, 54)
        f.seek(phoff); ph = f.read(phentsize * phnum)
        loads, dyn = [], None
        for i in range(phnum):
            p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from("<IIQQQQQQ", ph, i * phentsize)
            if p_type == 1: loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2: dyn = (p_offset, p_filesz)
        if not dyn:
            return ("", [])
        f.seek(dyn[0]); d = f.read(dyn[1])
        needed, soname_off, strtab = [], None, None
        for i in range(0, len(d) - 15, 16):
            tag, val = struct.unpack_from("<qQ", d, i)
            if tag == 0: break
            if tag == 1: needed.append(val)
            elif tag == 14: soname_off = val
            elif tag == 5: strtab = val
        if strtab is None:
            return ("", [])
        off = None
        for va, fo, sz in loads:
            if va <= strtab < va + sz:
                off = fo + (strtab - va); break
        if off is None:
            return ("", [])
        def s(o):
            f.seek(off + o); b = f.read(256); return b.split(b"\0", 1)[0].decode(errors="replace")
        return (s(soname_off) if soname_off is not None else "", [s(o) for o in needed])

def elfscan(targets):
    errors = []
    own = owners(errors)
    root_dev = os.stat("/").st_dev
    files = {}
    for dp, dns, fns in os.walk("/", onerror=lambda e: errors.append(getattr(e, "filename", None) or str(e))):
        try:
            if os.lstat(dp).st_dev != root_dev:
                dns[:] = []; continue
        except OSError:
            continue
        dns[:] = [x for x in dns if not os.path.islink(os.path.join(dp, x))]
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                st = os.lstat(p)
                if not stat.S_ISREG(st.st_mode) or st.st_size < 64: continue
            except FileNotFoundError:
                continue
            except OSError:
                errors.append(p); continue
            try:
                r = elf_dyn(p)
            except FileNotFoundError:
                continue
            except PermissionError:
                errors.append(p); continue
            except (OSError, struct.error):
                continue
            if r is not None:
                files[p] = r
    print("ELF-FILES %d" % len(files))
    for t in targets:
        stem = t.split(".so")[0]
        for p in sorted(files):
            if os.path.basename(p).startswith(stem + ".so"):
                print("COPY %s %s %s" % (t, p, own.get(p, "-")))
        direct = {p for p, (_, nd) in files.items() if t in nd}
        linked = set(direct)
        while True:
            names = set()
            for p in linked:
                son = files[p][0]
                names.add(son or os.path.basename(p)); names.add(os.path.basename(p))
            new = {p for p, (_, nd) in files.items() if p not in linked and any(n in names for n in nd)}
            if not new: break
            linked |= new
        for p in sorted(direct):
            print("LINK %s direct %s %s" % (t, p, own.get(p, "-")))
        for p in sorted(linked - direct):
            print("LINK %s transitive %s %s" % (t, p, own.get(p, "-")))
        print("LINK-COUNT %s direct=%d transitive=%d" % (t, len(direct), len(linked - direct)))
    for e in errors[:20]:
        print("ELF-SCAN-ERROR %s" % e)
    print("ELF-SCAN-DONE files=%d errors=%d" % (len(files), len(errors)))

LIBEXT = re.compile(r"\.so(\.[0-9]+)*$")
def opens(tool, log):
    xml, mdb, paths = set(), set(), set()
    with open(log, errors="replace") as fh:
        for line in fh:
            m = re.search(r'\b(open|openat|openat2|creat)\(([^"]*)"([^"]*)"', line)
            if not m: continue
            p = m.group(3); paths.add(p)
            if LIBEXT.search(p): continue
            low = p.lower()
            if low.endswith(".xml") or low.endswith(".xsd") or low.endswith(".dtd") or "/xml" in low:
                xml.add(p)
            if low.endswith(".mdb") or "lmdb" in low or "/lock.mdb" in low:
                mdb.add(p)
    for p in sorted(paths):
        print("OPEN %s %s" % (tool, p))
    print("OPENS %s total=%d xml=%s lmdb=%s" % (tool, len(paths), ",".join(sorted(xml)) or "none", ",".join(sorted(mdb)) or "none"))

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "rdeps":
        for lp in sys.argv[2:]:
            print("RDEPS %s %s" % (lp, ",".join(rdeps(lp)) or "none"))
            v = os.popen("dpkg-query -W -f '${Version} ${db:Status-Abbrev}' %s 2>/dev/null" % lp).read().strip()
            print("PKG %s %s" % (lp, v or "not-installed"))
    elif cmd == "elfscan":
        elfscan(sys.argv[2:])
    elif cmd == "opens":
        opens(sys.argv[2], sys.argv[3])
PY

cat >"$SCR/dnsstub.py" <<'PY'
"""Minimal local DNS stub: answers A and ANY queries with A 192.0.2.1 (TEST-NET-1), everything else NOERROR/empty."""
import socket, struct, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
def answer(q):
    if len(q) < 12: return None
    tid, flags, qd = struct.unpack_from(">HHH", q, 0)
    i = 12
    while i < len(q) and q[i] != 0: i += q[i] + 1
    qend = i + 5
    if qend > len(q): return None
    qtype, = struct.unpack_from(">H", q, i + 1)
    question = q[12:qend]
    an = 1 if qtype in (1, 255) else 0
    hdr = struct.pack(">HHHHHH", tid, 0x8180 | (flags & 0x0100), 1, an, 0, 0)
    body = question
    if an: body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    return hdr + body
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, port))
    while True:
        q, a = s.recvfrom(4096); r = answer(q)
        if r: s.sendto(r, a)
def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((host, port)); s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            n = struct.unpack(">H", c.recv(2))[0]; q = b""
            while len(q) < n: q += c.recv(n - len(q))
            r = answer(q)
            if r: c.sendall(struct.pack(">H", len(r)) + r)
        except Exception:
            pass
        c.close()
threading.Thread(target=tcp, daemon=True).start()
udp()
PY

cat >"$SCR/static.sh" <<'SH'
#!/bin/sh
# in-container. "scan" (run as root): named, reverse dependencies, linkage, *.mdb. "dns" (run as the image's
# default user): the DNS clients under strace against a local stub.
P=/mnt/v; MODE="$1"; PORT="$2"
PY="$(command -v python3)" || { echo "CHECK python3 NOT_RUN no python3 in the image"; exit 0; }
echo "IMAGE-USER $(id)"
if [ "$MODE" = scan ]; then
  if dpkg -s bind9 >/dev/null 2>&1; then echo "CHECK named FAIL named installed (bind9)"; else echo "CHECK named PASS named-absent"; fi
  "$PY" -I "$P/inspect.py" rdeps libxml2 liblmdb0 libglib2.0-0 libsqlite3-0
  "$PY" -I "$P/inspect.py" elfscan libxml2.so.2 liblmdb.so.0 libglib-2.0.so.0 libgio-2.0.so.0 libsqlite3.so.0
  m="$(find / -xdev \( -name '*.mdb' -o -name 'data.mdb' \) -type f 2>/tmp/find.err | head -20 | tr '\n' ' ')"
  if [ -s /tmp/find.err ]; then echo "CHECK mdb NOT_RUN find reported errors: $(head -c 300 /tmp/find.err | tr '\n' ' ')"
  elif [ -z "$m" ]; then echo "CHECK mdb PASS no *.mdb file"; else echo "CHECK mdb FAIL $m"; fi
  exit 0
fi

# DNS clients under strace against the local stub
if [ ! -x "$P/strace/strace" ]; then echo "CHECK dns NOT_RUN no strace bundle"; exit 0; fi
ST() { "$P/strace/ld-linux-x86-64.so.2" --library-path "$P/strace" "$P/strace/strace" "$@"; }
if ! ST -f -qq -o /dev/null true 2>/tmp/st.err; then echo "CHECK dns NOT_RUN strace cannot trace: $(head -c 300 /tmp/st.err | tr '\n' ' ')"; exit 0; fi
"$PY" -I "$P/dnsstub.py" 127.0.0.1 "$PORT" & stub=$!
sleep 1
run() { # name expect-answer cmd...
  n="$1"; shift
  if ! command -v "$1" >/dev/null 2>&1; then echo "CHECK dns-$n NOT_RUN $1 not in the image"; return; fi
  ST -f -qq -e trace=open,openat,openat2,creat -o "/tmp/st.$n" -- "$@" >"/tmp/out.$n" 2>&1
  echo "----- $n: $* (exit $?)"; sed -n '1,40p' "/tmp/out.$n"
  if ! grep -q '192\.0\.2\.1' "/tmp/out.$n"; then echo "CHECK dns-$n NOT_RUN no answer from the stub"; fi
  "$PY" -I "$P/inspect.py" opens "$n" "/tmp/st.$n"
}
run dig-udp dig @127.0.0.1 -p "$PORT" +tries=1 +time=3 example.test A
run dig-tcp dig @127.0.0.1 -p "$PORT" +tcp +tries=1 +time=3 example.test A
run dig-any dig @127.0.0.1 -p "$PORT" +tries=1 +time=3 +dnssec example.test ANY
run host host -p "$PORT" -W 3 example.test 127.0.0.1
run nslookup nslookup -port="$PORT" -timeout=3 example.test 127.0.0.1
kill "$stub" 2>/dev/null
echo "CHECK dns DONE"
SH

cat >"$SCR/probe.js" <<'JS'
// P12–P13 probe: one headless Chromium page (about:blank) through the image's Playwright, then any D-Bus or
// AT-SPI bus process that appeared, with its parent chain. Offline: about:blank only.
const fs = require("fs");
function procs() {
  const out = [];
  for (const d of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(d)) continue;
    try {
      const st = fs.readFileSync(`/proc/${d}/stat`, "utf8");
      const ppid = st.slice(st.lastIndexOf(")") + 2).split(" ")[1];
      const comm = fs.readFileSync(`/proc/${d}/comm`, "utf8").trim();
      const cmd = fs.readFileSync(`/proc/${d}/cmdline`, "utf8").split("\0").join(" ").trim().slice(0, 200);
      out.push({ pid: d, ppid, comm, cmd });
    } catch (e) { /* process gone */ }
  }
  return out;
}
function chain(all, p) {
  const by = Object.fromEntries(all.map((x) => [x.pid, x]));
  const c = []; let cur = by[p.ppid];
  while (cur && c.length < 8) { c.push(`${cur.pid}:${cur.comm}`); cur = by[cur.ppid]; }
  return c.join(" <- ") || "parent not visible";
}
const bus = (x) => /dbus|at-spi/i.test(x.comm) || /dbus-daemon|at-spi-bus-launcher|at-spi2-registryd/.test(x.cmd);
(async () => {
  let pw;
  try { pw = require("playwright"); } catch (e) { console.log(`CHECK dbus-probe NOT_RUN playwright module not found: ${e.message}`); return; }
  const before = new Set(procs().filter(bus).map((x) => x.pid));
  let browser;
  try {
    browser = await pw.chromium.launch({ headless: true });
    const page = await browser.newPage();
    await page.goto("about:blank");
    await new Promise((r) => setTimeout(r, 5000));
    console.log(`PROBE page ${page.url()} chromium ${browser.version()}`);
  } catch (e) {
    console.log(`CHECK dbus-probe NOT_RUN Chromium did not start: ${String(e.message).split("\n")[0]}`);
    if (browser) await browser.close();
    return;
  }
  const all = procs();
  for (const x of all) console.log(`PROBE-PROC ${x.pid} ${x.ppid} ${x.comm} ${x.cmd}`);
  const seen = all.filter((x) => bus(x) && !before.has(x.pid));
  await browser.close();
  await new Promise((r) => setTimeout(r, 2000));
  const left = procs().filter((x) => bus(x) && !before.has(x.pid));
  if (seen.length === 0) {
    console.log("CHECK dbus-probe NONE no dbus-daemon or AT-SPI bus process appeared while the page was open");
  } else {
    const d = seen.map((x) => `${x.pid}:${x.comm} [${x.cmd}] started by ${chain(all, x)}`).join("; ");
    console.log(`CHECK dbus-probe INFO bus process appeared while the page was open: ${d}; still running after close: ${left.length}`);
  }
})();
JS

cat >"$SCR/chrome.sh" <<'SH'
# P19: the version of every Chromium build of the image, as the default user. A binary that does not answer
# gets "-" (FAIL in chrome_check); CHROME-SCAN-DONE marks a finished scan.
b="${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}"
for p in "$b"/chromium-*/chrome-linux*/chrome "$b"/chromium_headless_shell-*/chrome-headless-shell-linux*/chrome-headless-shell; do
  [ -f "$p" ] || continue
  v="$(timeout -k 5 30 "$p" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  echo "CHROME $(basename "$p") $p ${v:--}"
done
echo "CHROME-SCAN-DONE $b"
SH

cat >"$SCR/dbus.sh" <<'SH'
#!/bin/sh
# in-container (docker exec into the image started with its default entrypoint): D-Bus presence
echo "IMAGE-USER $(id)"
echo "PROCS:"; for c in /proc/[0-9]*/comm; do p="${c%/comm}"; printf '%s %s %s\n' "${p#/proc/}" "$(cat "$c" 2>/dev/null)" "$(tr '\0' ' ' <"$p/cmdline" 2>/dev/null | head -c 160)"; done
f=""
for c in /proc/[0-9]*/comm; do case "$(cat "$c" 2>/dev/null)" in *dbus*) f="$f process:$(cat "$c")";; esac; done
for b in dbus-daemon dbus-broker dbus-launch gdbus /usr/libexec/at-spi-bus-launcher; do command -v "$b" >/dev/null 2>&1 && echo "BINARY $b $(command -v "$b")"; done
for d in /run/dbus /var/run/dbus; do if [ -e "$d" ]; then echo "DIR $d: $(ls -la "$d" 2>&1 | tr '\n' ' ')"; [ -S "$d/system_bus_socket" ] && f="$f socket:$d/system_bus_socket"; fi; done
u="$(grep -i dbus /proc/net/unix 2>/dev/null | head -5 | tr '\n' ' ')"
[ -n "$u" ] && f="$f unix:$u"
echo "UNIX-SOCKETS: $(awk 'NR>1 && $8 != "" {print $8}' /proc/net/unix 2>/dev/null | sort -u | tr '\n' ' ')"
for e in /proc/[0-9]*/environ; do tr '\0' '\n' <"$e" 2>/dev/null | grep -q '^DBUS_SESSION_BUS_ADDRESS=' && f="$f env:${e%/environ}"; done
if [ -z "$f" ]; then echo "CHECK dbus PASS no D-Bus process, bus socket or bus address"; else echo "CHECK dbus FAIL$f"; fi
SH
chmod 0755 "$SCR"/*.sh

# ---------------------------------------------------------------- strace bundle (host strace, offline)
if [ "$USE_STRACE" = 1 ] && command -v strace >/dev/null && [ "$(uname -m)" = x86_64 ] && [ -e /lib64/ld-linux-x86-64.so.2 ]; then
  mkdir -p "$SCR/strace"
  cp -L "$(command -v strace)" "$SCR/strace/strace"
  cp -L /lib64/ld-linux-x86-64.so.2 "$SCR/strace/ld-linux-x86-64.so.2"
  ldd "$(command -v strace)" | awk '$3 ~ /^\// {print $3}' | while read -r l; do cp -L "$l" "$SCR/strace/"; done
  echo "strace bundle: $(strace -V | head -1) from $(command -v strace)" >"$OUT/strace-bundle.txt"
else
  echo "strace bundle: none (host has no usable strace or --no-strace)" >"$OUT/strace-bundle.txt"
fi

# ---------------------------------------------------------------- per image
check_image() { # role ref
  local role="$1" ref="$2" ev="$OUT/$1"
  if ! docker image inspect "$ref" >/dev/null 2>&1; then
    echo "IMAGE $role $ref: not present locally (this script does not pull)" | tee "$ev.static.txt" >&2; return 1
  fi
  { echo "ref $ref"; docker image inspect "$ref"; } >"$ev.image.txt"
  docker run --rm --network none --pull never --user 0 -v "$SCR:/mnt/v:ro" --entrypoint sh "$ref" /mnt/v/static.sh scan "$DNS_PORT" \
    >"$ev.static.txt" 2>&1 || echo "static run exit $?" >>"$ev.static.txt"
  grep -E '^(LINK|COPY|ELF-)' "$ev.static.txt" >"$ev.links.txt" || true
  docker run --rm --network none --pull never -v "$SCR:/mnt/v:ro" --entrypoint sh "$ref" /mnt/v/static.sh dns "$DNS_PORT" \
    >"$ev.dns.txt" 2>&1 || echo "dns run exit $?" >>"$ev.dns.txt"
  if [ "$role" = panel ]; then
    docker run --rm --network none --pull never -v "$SCR:/mnt/v:ro" --entrypoint sh "$ref" /mnt/v/chrome.sh \
      >"$ev.chrome.txt" 2>&1 || echo "chrome run exit $?" >>"$ev.chrome.txt"
  fi

  # default entrypoint and command, no mount; poll every 2 s, up to 60 times (120 s), for the panel's :8787
  # listener (0x2253); the worker counts as started once it has run for 10 s
  local c="verify-rc-$role-$$" net=(--network none) env=() pg="verify-rc-pg-$$" i
  CONTAINERS+=("$c")
  if [ "$role" = panel ]; then
    CONTAINERS+=("$pg")
    if docker run -d --rm --network none --pull never --name "$pg" --tmpfs /var/lib/postgresql/data \
        -e POSTGRES_PASSWORD=synthetic-verify-only "$PG_IMAGE" >/dev/null 2>"$ev.pg.err"; then
      for i in $(seq 1 30); do docker exec "$pg" pg_isready -q -h 127.0.0.1 2>/dev/null && break; sleep 2; done
      net=(--network "container:$pg")
      env=(-e "ARTEX_PG_DSN=postgres://postgres:synthetic-verify-only@127.0.0.1:5432/postgres?sslmode=disable")
    else
      echo "PostgreSQL $PG_IMAGE did not start: $(head -c 300 "$ev.pg.err")" >>"$ev.pg.err"
    fi
  fi
  if docker run -d --rm "${net[@]}" --pull never "${env[@]}" --name "$c" "$ref" >/dev/null 2>"$ev.dbus.err"; then
    # --rm drops the logs when the container exits: follow them into a file from the start
    docker logs -f "$c" >"$ev.dbus.log" 2>&1 &
    local logpid=$! up="not-listening"
    for i in $(seq 1 60); do
      sleep 2
      docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null | grep -q true || { up="exited"; break; }
      if [ "$role" = panel ]; then
        docker exec "$c" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' | awk '$4 == "0A" {print $2}' | grep -qi ':2253$' && { up="listening:8787 after $((i * 2))s"; break; }
      elif [ "$i" -ge 5 ]; then up="running after $((i * 2))s"; break; fi
    done
    {
      echo "STARTUP $up"
      if [ "$up" = exited ]; then echo "CHECK dbus NOT_RUN the container exited before the check"
      else docker exec -i "$c" sh -s <"$SCR/dbus.sh" || echo "CHECK dbus NOT_RUN exec into the container failed"; fi
      if [ "$role" = panel ] && [ "$up" != exited ]; then
        echo "----- Chromium probe"
        docker exec -i "$c" sh -c 'cat >/tmp/verify-probe.js' <"$SCR/probe.js" \
          && docker exec "$c" sh -c 'NODE_PATH="$(npm root -g 2>/dev/null)" timeout -k 5 90 node /tmp/verify-probe.js' \
          || echo "CHECK dbus-probe NOT_RUN the probe could not run (exit $?)"
      fi
    } >"$ev.dbus.txt" 2>&1
    case "$up" in listening*|running*) ;; *) echo "CHECK dbus-start NOT_RUN container did not reach a running state ($up)" >>"$ev.dbus.txt" ;; esac
    docker rm -f "$c" >/dev/null 2>&1 || true
    [ "$role" = panel ] && docker rm -f "$pg" >/dev/null 2>&1
    wait "$logpid" 2>/dev/null || true
    { echo "----- container log (tail, full log in $ev.dbus.log)"; tail -n 30 "$ev.dbus.log"; } >>"$ev.dbus.txt"
  else
    echo "CHECK dbus NOT_RUN container did not start: $(head -c 300 "$ev.dbus.err")" >"$ev.dbus.txt"
  fi
  return 0
}

echo "verify-register-rc: evidence in $OUT" >&2
: >"$OUT/rows.txt"
PANEL_OK=0 WORKER_OK=0
[ -n "$PANEL" ] && check_image panel "$PANEL" && PANEL_OK=1
[ -n "$WORKER" ] && check_image worker "$WORKER" && WORKER_OK=1

evaluate_rows
rc="$(final_rc)"
exit "$rc"
