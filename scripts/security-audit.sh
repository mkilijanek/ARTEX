#!/usr/bin/env bash
# Advisory lookup for the repository's dependency manifests (issue 555). It reads lockfiles and source only: nothing is
# installed, built, upgraded or dismissed.
#
# Usage:
#   scripts/security-audit.sh go       govulncheck -format json ./...            (go.mod, Go standard library)
#                                      and osv-scanner on `go list -m all` (graph-only modules: warning only)
#   scripts/security-audit.sh npm      npm audit --package-lock-only, all and --omit=dev
#                                      (web/package-lock.json, skills/api-recon/scripts/package-lock.json)
#   scripts/security-audit.sh python   osv-scanner on each hash-pinned Python manifest of python_manifests
#                                      (an osv-scanner.toml beside a manifest: owner-approved exceptions only,
#                                      each expiring; see check_exceptions)
#
# Needs jq, plus govulncheck / npm / osv-scanner on PATH (or GOVULNCHECK / OSV_SCANNER naming the binary); python
# needs python3 (3.11+) and a full clone with every release tag (all v*m tags, not only those reachable from HEAD)
# when a manifest has exceptions.
# Exit status: 0 no findings, 1 findings, 2 scanner error. A scanner error is never reported as "no findings".
# A Markdown summary goes to stdout and, in GitHub Actions, to $GITHUB_STEP_SUMMARY.
#
# Pre-tag candidate validation (owner decision on #556, 2026-12-25): ARTEX_AUDIT_CANDIDATE names the release about to
# be tagged and ARTEX_AUDIT_CANDIDATE_SHA the full commit SHA it will be tagged on. Every mode first checks that the
# audited checkout is exactly that commit (check_candidate_commit); ARTEX_AUDIT_REQUIRE_CANDIDATE_SHA=1 (set by
# security-audit.yml for a hand-dispatched candidate run) makes the SHA mandatory. See docs/RELEASE-SIGNING.md.
set -euo pipefail
cd "$(dirname "$0")/.."

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$@" | tee -a "$summary"; }
# A scanner error goes to the summary on one line and to the log as one workflow command, its data escaped as
# GitHub requires (%, CR, LF), so no value in it can start another workflow command.
scanner_error() {
  local msg="$1: $2"
  say "**SCANNER ERROR** ($1): ${2//[$'\r\n']/ }. This is not a clean result."
  msg=${msg//%/%25}
  msg=${msg//$'\r'/%0D}
  printf '::error::%s\n' "${msg//$'\n'/%0A}"
  exit 2
}
# shown prints an untrusted value (a dispatch input) for a message: at most 80 characters, anything but letters,
# digits, '.', '_' and '-' replaced by '?'. A malformed release_candidate or candidate_sha is echoed only this way.
shown() {
  local v=${1:0:80}
  printf '%s' "${v//[^A-Za-z0-9._-]/?}"
}
need() { command -v "$1" >/dev/null 2>&1 || scanner_error "$2" "$1 not found"; }

# The pre-tag check audits one exact commit: the candidate SHA must be a full commit id and be the checked-out HEAD
# (the workflow is dispatched on a ref at that commit; it never checks out another commit, which would run an older
# copy of this script). A candidate release without the SHA is refused when the caller requires it.
check_candidate_commit() {
  local mode=$1 sha=${ARTEX_AUDIT_CANDIDATE_SHA:-} cand=${ARTEX_AUDIT_CANDIDATE:-} head
  [ -z "$cand" ] || [[ "$cand" =~ ^v[0-9]+\.[0-9]+\.[0-9]+m$ ]] ||
    scanner_error "$mode" "release candidate '$(shown "$cand")' is not vMAJOR.MINOR.PATCHm"
  if [ -z "$sha" ]; then
    [ -z "$cand" ] || [ "${ARTEX_AUDIT_REQUIRE_CANDIDATE_SHA:-}" != 1 ] ||
      scanner_error "$mode" "release candidate $cand needs the exact candidate commit (candidate_sha, 40 hex digits)"
    return 0
  fi
  [ -n "$cand" ] || scanner_error "$mode" "candidate_sha is set without release_candidate"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || scanner_error "$mode" "candidate_sha '$(shown "$sha")' is not a full 40-digit commit SHA"
  head=$(git rev-parse HEAD 2>/dev/null) || scanner_error "$mode" "not a git checkout: the candidate commit cannot be checked"
  [ "$head" = "$sha" ] ||
    scanner_error "$mode" "the audited commit is $head, not the candidate $sha: dispatch on a ref that points at the candidate"
  say "Candidate commit: $sha (release candidate $cand), checked out exactly."
}

audit_go() {
  local bin=${GOVULNCHECK:-govulncheck}
  need jq go
  need go go
  need "$bin" go
  say "## Go (govulncheck, Go vulnerability database)"
  local rc=0
  "$bin" -format json ./... >"$work/go.json" 2>"$work/go.err" || rc=$?
  if [ "$rc" -ne 0 ]; then
    cat "$work/go.err" >&2
    scanner_error go "govulncheck exited $rc"
  fi
  jq -e -s 'map(select(.config)) | length == 1' "$work/go.json" >/dev/null ||
    scanner_error go "no govulncheck config record in the output"
  say "$(jq -r -s '.[] | select(.config) | .config |
    "\(.scanner_name) \(.scanner_version), \(.go_version), DB \(.db) modified \(.db_last_modified), scan level \(.scan_level)"' \
    "$work/go.json")"
  # One row per advisory and module, at its deepest level: called (a vulnerable symbol is reachable), imported (a
  # vulnerable package is imported, no vulnerable symbol is called) or required (a module of the build list, the
  # vulnerable package is not imported).
  jq -r -s '
    [.[] | select(.finding) | .finding
      | {id: .osv, module: .trace[0].module, version: (.trace[0].version // ""), fixed: (.fixed_version // "none"),
         level: (if .trace[0].function then 3 elif .trace[0].package then 2 else 1 end)}]
    | group_by([.id, .module])
    | map(max_by(.level))
    | sort_by(-.level, .id)[]
    | "| \(.id) | \(.module) \(.version) | \(.fixed) | \({"3": "called", "2": "imported", "1": "required, package not imported"}[.level | tostring]) |"' \
    "$work/go.json" >"$work/go.rows"
  jq -r -s '[.[] | select(.finding) | .finding.trace[0].module] | unique[]' "$work/go.json" >"$work/go.modules"
  local n status=0
  n=$(wc -l <"$work/go.rows")
  if [ "$n" -eq 0 ]; then
    say "No findings (called, imported or required)."
  else
    say "**FINDINGS: $n** (advisory and module pairs)" "" "| Advisory | Module | Fixed in | Level |" "|---|---|---|---|"
    tee -a "$summary" <"$work/go.rows"
    status=1
  fi
  go_graph_only
  return "$status"
}

# govulncheck does not look at modules that are in `go list -m all` but provide no package to the build (graph only).
# They are listed here with osv-scanner, as a warning: they are not compiled into ARTEX (issue 553 tracks the check
# against the release binaries). A scanner error still fails.
go_graph_only() {
  local bin=${OSV_SCANNER:-osv-scanner} rc=0
  need "$bin" go
  say "" "### Module graph only (osv-scanner on \`go list -m all\`, warning)"
  mkdir "$work/graph"
  go list -m -f '{{if not .Main}}{{if .Replace}}{{if .Replace.Version}}{{.Replace.Path}} {{.Replace.Version}}{{end}}{{else}}{{.Path}} {{.Version}}{{end}}{{end}}' all \
    >"$work/graph/list" || scanner_error go "go list -m all failed"
  grep . "$work/graph/list" >"$work/graph/mods" || scanner_error go "go list -m all listed no module"
  { echo "module artex.invalid/module-graph"; echo "require ("; cat "$work/graph/mods"; echo ")"; } >"$work/graph/go.mod"
  "$bin" scan source --all-packages --format json -L "$work/graph/go.mod" >"$work/graph.json" 2>"$work/graph.err" || rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
    cat "$work/graph.err" >&2
    scanner_error go "osv-scanner exited $rc on the module graph"
  fi
  jq -e 'type == "object" and (.results | type == "array")' "$work/graph.json" >/dev/null 2>&1 ||
    scanner_error go "osv-scanner output is not a report"
  local listed scanned
  listed=$(wc -l <"$work/graph/mods")
  scanned=$(jq '[.results[]?.packages[]? | select(.package.name != "stdlib" and .package.name != "toolchain")] | length' \
    "$work/graph.json") || scanner_error go "osv-scanner output is not a report"
  [ "$scanned" -eq "$listed" ] || scanner_error go "osv-scanner scanned $scanned modules, go list -m all lists $listed"
  say "$("$bin" --version 2>&1 | head -1); $scanned modules."
  jq -r --rawfile seen "$work/go.modules" '
    ($seen | split("\n")) as $s
    | .results[].packages[] | select((.vulnerabilities // []) | length > 0)
    | select(.package.name as $n | $s | index($n) | not) | . as $p | .groups[]
    | "| \(.ids | join(", ")) | \($p.package.name) \($p.package.version) | \(if (.max_severity // "") == "" then "?" else .max_severity end) | " +
      "\([$p.vulnerabilities[] | select(.id as $i | $p.groups[] | .ids | index($i)) | .affected[]? | .ranges[]?
          | .events[]? | .fixed // empty] | unique | if length == 0 then "none" else join(", ") end) |"' \
    "$work/graph.json" >"$work/graph.rows" || scanner_error go "osv-scanner output could not be read"
  local n
  n=$(wc -l <"$work/graph.rows")
  if [ "$n" -eq 0 ]; then
    [ "$rc" -eq 0 ] || [ -s "$work/go.modules" ] || scanner_error go "osv-scanner exited 1 but listed no vulnerability"
    say "No graph-only findings."
    return 0
  fi
  echo "::warning::$n advisory group(s) in Go modules that are only in the module graph (not built); see the summary"
  say "**WARNING: $n** advisory group(s) in modules that no built package uses (not a failure)" "" \
    "| Advisories | Module | Max CVSS | Fixed in |" "|---|---|---|---|"
  tee -a "$summary" <"$work/graph.rows"
  # Evidence for "not built": govulncheck above found no package of these modules in the build (not even at the
  # required level), and `go mod why -m` shows whether any package of the main module's import graph needs them.
  say "" "Evidence (govulncheck lists none of these modules; \`go mod why -m\`):"
  local mod why
  jq -r --rawfile seen "$work/go.modules" '
    ($seen | split("\n")) as $s
    | [.results[].packages[] | select((.vulnerabilities // []) | length > 0)
       | select(.package.name as $n | $s | index($n) | not) | .package.name] | unique[]' "$work/graph.json" \
    >"$work/graph.why" || scanner_error go "osv-scanner output could not be read"
  while read -r mod; do
    why=$(go mod why -m "$mod" 2>"$work/why.err") ||
      scanner_error go "go mod why -m $mod failed: $(tail -n 1 "$work/why.err")"
    say "- \`$mod\`: $(printf '%s\n' "$why" | grep -v '^#' | paste -sd '>' - | sed 's/>/ -> /g')"
  done <"$work/graph.why"
}

npm_lockfile() {
  local dir=$1 rc
  [ -f "$dir/package-lock.json" ] || scanner_error npm "$dir/package-lock.json not found"
  say "" "### $dir/package-lock.json"
  for mode in all runtime; do
    local args=(audit --package-lock-only --json)
    [ "$mode" = runtime ] && args+=(--omit=dev)
    rc=0
    (cd "$dir" && npm "${args[@]}") >"$work/npm-$mode.json" 2>"$work/npm.err" || rc=$?
    # npm audit exits 1 both on findings and on errors: only a report with metadata counts as a result.
    if ! jq -e '(.error | not) and (.metadata.vulnerabilities.total | type == "number")' "$work/npm-$mode.json" \
      >/dev/null 2>&1; then
      cat "$work/npm.err" >&2
      scanner_error npm "npm audit ($mode) in $dir gave no report (exit $rc)"
    fi
  done
  local total runtime
  total=$(jq '.metadata.vulnerabilities.total' "$work/npm-all.json")
  runtime=$(jq '.metadata.vulnerabilities.total' "$work/npm-runtime.json")
  say "$(jq -r '.metadata.dependencies | "dependencies: \(.prod) prod, \(.dev) dev"' "$work/npm-all.json")"
  if [ "$total" -eq 0 ]; then
    say "No findings."
    return 0
  fi
  say "**FINDINGS: $total** packages ($runtime runtime, $((total - runtime)) dev/build only)" "" \
    "| Package | Severity | Scope | Direct | Fix available | Advisories |" "|---|---|---|---|---|---|"
  jq -r --slurpfile rt "$work/npm-runtime.json" '
    .vulnerabilities | to_entries[] | .value
    | "| \(.name) \(.range) | \(.severity) | \(if ($rt[0].vulnerabilities[.name] // null) then "runtime" else "dev/build" end)" +
      " | \(.isDirect) | \(if .fixAvailable == false then "no" elif .fixAvailable == true then "yes"
                             else "via \(.fixAvailable.name)@\(.fixAvailable.version)" end)" +
      " | \([.via[] | if type == "object" then (.url // .source | tostring) else "via \(.)" end] | join(", ")) |"' \
    "$work/npm-all.json" | tee -a "$summary"
  return 1
}

audit_npm() {
  need jq npm
  need npm npm
  say "## npm (npm audit, GitHub advisory database)" "npm $(npm --version), node $(node --version)"
  local status=0 rc
  for dir in web skills/api-recon/scripts; do
    rc=0
    npm_lockfile "$dir" || rc=$?
    [ "$rc" -eq 0 ] || status=1
  done
  return "$status"
}

# Python manifests: path|required or optional|what installs it. Each is hash-pinned (pip --require-hashes format);
# an osv-scanner.toml next to it holds that manifest's owner-accepted exceptions. A missing required manifest is a
# scanner error; a missing optional one is reported as NOT SCANNED in the summary, never skipped silently.
python_manifests=(
  "scripts/detect/requirements.txt|required|the Sigma compiler the operator installs"
  "docker/python-libs/requirements.txt|optional|the Python libraries of the panel and worker images (issue 574)"
)

# Packages pinned to exactly one owner-assessed version: package|version|why. Any other version of the package in a
# scanned manifest is unreviewed dependency drift and a finding until the owner assesses it, whatever the advisory
# databases say. diskcache: the owner assessed only 5.6.3, for the v0.9.0m exception (owner decisions on #556,
# 2026-12-26). The advisory range ends at last_affected 5.6.3, so every later release scans clean; 5.6.4 is 5.6.3
# with a new version number and is not remediation.
exact_only=(
  "diskcache|5.6.3|unreviewed dependency drift: only diskcache 5.6.3 is owner-assessed (GHSA-w8v5-vhqr-4h9v, #556); any other version fails closed until the owner assesses it"
)

# Writes to $3 one finding row per requirement of an exact_only package that does not pin exactly its version. The
# manifest is read as pip reads it (continuation lines joined, comments dropped). --hash options, extras and
# environment markers do not change the version and are ignored. The only accepted specifier is a single == naming
# the version (PEP 440: trailing .0 components are equal, 5.6.3.0 is 5.6.3) or === naming it. Unpinned, ranges, ~=,
# !=, wildcards, compound specifiers, direct references, local, pre, post and dev versions are findings. The versions
# osv-scanner resolved from the manifest (its report) are checked too; a resolved lock is authoritative. An include
# (-r, -c) is a scanner error: what it would bring in is not checked.
exact_only_rows() {
  local req=$1 report=$2 out=$3
  python3 -I - "$req" "$report" "${exact_only[@]}" >"$out" 2>"$work/exact.err" <<'PY' ||
import json, re, sys
req, report, rules = sys.argv[1], sys.argv[2], [r.split("|", 2) for r in sys.argv[3:]]
norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()
name_re = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.A)
lines, buf = [], ""
with open(req, encoding="utf-8") as f:
    for raw in f.read().splitlines():
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        lines.append(buf + raw)
        buf = ""
if buf:
    lines.append(buf)
rows = []
def row(pkg, shown, why):
    shown = re.sub(r"[|`\s]+", " ", shown).strip()[:80] or "(no version)"
    rows.append(f"| {pkg} {shown} | {why} | ? | none |")
for line in lines:
    s = re.sub(r"(^|\s)#.*", "", line).strip()
    if re.match(r"(-r|-c|--requirement|--constraint)(\s|=|$)", s):
        sys.exit(f"{req} includes another file ({s.split()[0]}), which this check does not read")
    m = name_re.match(s)
    if not m:
        continue
    for pkg, ver, why in rules:
        if norm(m.group(0)) != norm(pkg):
            continue
        spec = re.sub(r"(^|\s)--hash[=\s]\S+", " ", s[m.end():]).strip()
        spec = re.sub(r"^\[[^\]]*\]\s*", "", spec.split(";", 1)[0].strip())
        v = re.escape(ver)
        if not re.fullmatch(rf"==\s*{v}(\.0+)*\s*|===\s*{v}\s*", spec):
            row(pkg, spec, why)
with open(report, encoding="utf-8") as f:
    data = json.load(f)
for res in data.get("results") or []:
    for p in res.get("packages") or []:
        name, got = p["package"]["name"], str(p["package"].get("version", ""))
        for pkg, ver, why in rules:
            if norm(name) == norm(pkg) and not re.fullmatch(re.escape(ver) + r"(\.0+)*", got):
                row(pkg, got + " (resolved)", why)
for r in dict.fromkeys(rows):
    print(r)
PY
    {
      cat "$work/exact.err" >&2
      scanner_error python "exact-version check of $req failed: $(tail -n 1 "$work/exact.err")"
    }
}

audit_python() {
  local bin=${OSV_SCANNER:-osv-scanner} status=0 entry req need_it what rc
  need jq python
  need "$bin" python
  say "## Python (osv-scanner, OSV database)" "$("$bin" --version 2>&1 | head -1)"
  for entry in "${python_manifests[@]}"; do
    IFS='|' read -r req need_it what <<<"$entry"
    if [ ! -f "$req" ]; then
      [ "$need_it" = optional ] || scanner_error python "$req not found"
      say "" "### $req" "**NOT SCANNED**: $req is not in this checkout (optional manifest)."
      continue
    fi
    rc=0
    python_manifest "$req" "$what" || rc=$?
    [ "$rc" -eq 0 ] || status=1
  done
  return "$status"
}

# Checks the owner-approved exceptions of an osv-scanner.toml (format: scripts/detect/osv-scanner.toml) and writes
# one line per entry to $work/exc: "live|<id>|<effectiveUntil>|<release>|<state>" or "lapsed|<id>|<why>". An entry
# without an approval line, reason or UTC effectiveUntil, one that expires more than 30 days after its approval, or
# any other kind of ignore rule is a policy error (exit 2), never a clean result.
# Release lapse: every v*m tag in the clone counts, not only the tags reachable from HEAD (a release tagged on a commit
# outside main would otherwise never lapse the exception in the weekly run). The exception is live only while every
# v*m tag is the recorded release or one of its ancestors; any other tag is a later or parallel release and lapses it.
# A shallow clone, a clone without v*m tags or a v*m tag that is not vMAJOR.MINOR.PATCHm is a scanner error.
# The recorded release is the release the owner approved the exception for. Its tag may not exist yet (the tag is cut
# only after the pre-tag candidate check, docs/RELEASE-SIGNING.md). Then the entry is checked as if that tag were on
# HEAD, and it is live only while the recorded release is strictly newer (by version) than every existing v*m tag
# and every existing v*m tag is an ancestor of HEAD:
#   - without a candidate (pull request, weekly and tag-less runs) the state is "pending": the summary says that the
#     release still needs its own candidate run on the exact commit;
#   - with ARTEX_AUDIT_CANDIDATE equal to the recorded release the state is "candidate";
#   - with any other candidate the exception lapses (it belongs to another release).
# Once the recorded tag exists the state is "released": live until the expiry or the next v*m tag, whichever is first.
# ARTEX_AUDIT_TODAY (YYYY-MM-DD) and ARTEX_AUDIT_RELEASE replace today's date and the release tags (one tag, the
# current release), for self-tests only; the summary says so.
# ARTEX_AUDIT_CANDIDATE (vMAJOR.MINOR.PATCHm, allowed in CI; release.yml passes the tag it publishes) names the
# release being cut from the audited commit, whose tag may not exist yet. An exception recorded for another release
# lapses, and so does one whose release is older than an existing v*m tag. An existing candidate tag must point to
# HEAD.
check_exceptions() {
  local cfg=$1 today tags cand=${ARTEX_AUDIT_CANDIDATE:-}
  need python3 python
  today=${ARTEX_AUDIT_TODAY:-$(date -u +%F)}
  if [ -n "$cand" ]; then
    [[ "$cand" =~ ^v[0-9]+\.[0-9]+\.[0-9]+m$ ]] ||
      scanner_error python "release candidate '$(shown "$cand")' is not vMAJOR.MINOR.PATCHm"
    if git rev-parse -q --verify "refs/tags/$cand" >/dev/null; then
      [ "$(git rev-parse "refs/tags/$cand^{commit}")" = "$(git rev-parse HEAD)" ] ||
        scanner_error python "release candidate tag $cand exists and does not point to the audited commit"
    fi
    say "Release candidate: $cand on $(git rev-parse --short HEAD) (an exception recorded for another release lapses)."
  fi
  if [ -n "${ARTEX_AUDIT_TODAY:-}${ARTEX_AUDIT_RELEASE:-}" ]; then
    # Self-tests only: in GitHub Actions an override would keep an exception alive, so it is refused there.
    [ "${GITHUB_ACTIONS:-}" != true ] ||
      scanner_error python "ARTEX_AUDIT_TODAY / ARTEX_AUDIT_RELEASE are for local self-tests and are refused in CI"
    say "**OVERRIDE** (self-test): today $today${ARTEX_AUDIT_RELEASE:+, current release $ARTEX_AUDIT_RELEASE}."
  fi
  if [ -z "${ARTEX_AUDIT_RELEASE:-}" ]; then
    [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = false ] ||
      scanner_error python "not a full git clone: the release tags cannot be checked (checkout with fetch-depth: 0)"
    tags=$(git tag -l 'v*m') || scanner_error python "git tag -l failed"
    [ -n "$tags" ] || scanner_error python "no v*m release tag in this clone: fetch the tags"
    say "Release tags checked: $(wc -l <<<"$tags") v*m tags (all tags in the clone, not only those reachable from HEAD)."
  fi
  python3 -I - "$cfg" "$today" "${ARTEX_AUDIT_RELEASE:-}" "${tags:-}" "$cand" >"$work/exc" 2>"$work/exc.err" <<'PY' ||
import datetime as dt, re, subprocess, sys, tomllib
cfg, today, override, tags, cand = sys.argv[1], dt.date.fromisoformat(sys.argv[2]), sys.argv[3], sys.argv[4].split(), sys.argv[5]

def git_ok(*args):
    r = subprocess.run(["git", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode not in (0, 1):
        sys.exit(f"git {' '.join(args)} exited {r.returncode}")
    return r.returncode == 0

def version(tag, what):
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)m", tag)
    if not m:
        sys.exit(f"{what} {tag!r} is not vMAJOR.MINOR.PATCHm")
    return tuple(int(g) for g in m.groups())

for t in tags:
    version(t, "release tag")

def later_releases(vid, rel):
    # Returns (later, state): the release tags that are neither the recorded release nor one of its ancestors, plus
    # a release candidate other than the recorded release; and the state of a live entry.
    later = [cand] if cand and cand != rel else []
    if override:
        return later + ([] if override == rel else [override]), "self-test"
    rel_ref = f"{rel}^{{commit}}"
    state = "released"
    if not git_ok("rev-parse", "-q", "--verify", f"refs/tags/{rel_ref}"):
        # Recorded for a release whose tag does not exist yet: checked as if it were on HEAD. It must be newer than
        # every existing release, or an older, never-tagged release name would keep the entry alive.
        rel_v = version(rel, f"{vid}: recorded release")
        later += [t for t in tags if t != cand and version(t, "release tag") > rel_v]
        rel_ref = "HEAD"
        state = "candidate" if cand == rel else "pending"
    return later + [t for t in tags if t not in (rel, cand) and not git_ok("merge-base", "--is-ancestor", f"{t}^{{commit}}", rel_ref)], state
raw = open(cfg, encoding="utf-8").read()
data = tomllib.loads(raw)
extra = sorted(set(data) - {"IgnoredVulns"})
if extra:
    sys.exit(f"only [[IgnoredVulns]] exceptions are allowed, found {extra}")
approvals = {}
for m in re.finditer(r"^# exception (\S+): approved=(\d{4}-\d{2}-\d{2}) release=(\S+)$", raw, re.M):
    if m.group(1) in approvals:
        sys.exit(f"{m.group(1)}: more than one approval line")
    approvals[m.group(1)] = (dt.date.fromisoformat(m.group(2)), m.group(3))
now = dt.datetime.combine(today, dt.time(), dt.timezone.utc)
for e in data.get("IgnoredVulns", []):
    vid, until = e.get("id"), e.get("effectiveUntil")
    if not vid or not e.get("reason"):
        sys.exit(f"exception {vid or '?'} has no id or no reason")
    if vid not in approvals:
        sys.exit(f"{vid}: no '# exception {vid}: approved=YYYY-MM-DD release=<tag>' line")
    if not isinstance(until, dt.datetime) or until.utcoffset() is None:
        sys.exit(f"{vid}: effectiveUntil is missing or not a UTC date-time")
    approved, rel = approvals[vid]
    if approved > today:
        sys.exit(f"{vid}: approval date {approved} is in the future")
    limit = dt.datetime.combine(approved, dt.time(), dt.timezone.utc) + dt.timedelta(days=30)
    if until > limit:
        sys.exit(f"{vid}: effectiveUntil {until.isoformat()} is more than 30 days after the approval on {approved}")
    why = []
    if now >= until:
        why.append(f"expired {until.date()}")
    later, state = later_releases(vid, rel)
    if later:
        shown = ", ".join(sorted(later)[:5]) + (f" and {len(later) - 5} more" if len(later) > 5 else "")
        why.append(f"approved for release {rel}, later or parallel release tag(s): {shown}")
    print(f"lapsed|{vid}|{'; '.join(why)}" if why else f"live|{vid}|{until.date()}|{rel}|{state}")
PY
    {
      cat "$work/exc.err" >&2
      scanner_error python "exception policy error in $cfg: $(tail -n 1 "$work/exc.err")"
    }
}

python_manifest() {
  local req=$1 what=$2 bin=${OSV_SCANNER:-osv-scanner} cfg rc=0 lapsed=0
  local args=(scan source --all-packages --format json -L "requirements.txt:$req")
  cfg=$(dirname "$req")/osv-scanner.toml
  say "" "### $req"
  if [ -f "$cfg" ]; then
    check_exceptions "$cfg"
    if grep -q '^lapsed|' "$work/exc"; then
      # A lapsed exception is not applied (no silent renewal): the scan runs with an empty configuration (osv-scanner
      # would otherwise pick up the osv-scanner.toml beside the manifest by itself) and the job fails.
      lapsed=1
      : >"$work/no-exceptions.toml"
      args+=(--config "$work/no-exceptions.toml")
    else
      args+=(--config "$cfg")
    fi
  fi
  "$bin" "${args[@]}" >"$work/py.json" 2>"$work/py.err" || rc=$?
  # 0 no findings, 1 findings; anything else (127 general error, 128 no packages found) is a scanner error.
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
    cat "$work/py.err" >&2
    scanner_error python "osv-scanner exited $rc on $req"
  fi
  # python_manifest runs as `python_manifest ... || rc=$?`, so set -e is off here: every check fails closed itself.
  # An empty or non-report output (jq prints nothing and exits 0 on an empty file) is a scanner error.
  jq -e 'type == "object" and (.results | type == "array")' "$work/py.json" >/dev/null 2>&1 ||
    scanner_error python "osv-scanner output for $req is not a report"
  # Before the package count: osv-scanner drops an unpinned or unresolvable requirement, and version drift must be
  # reported as the finding it is, not only as a count mismatch.
  exact_only_rows "$req" "$work/py.json" "$work/exact.rows"
  local pinned scanned
  pinned=$(grep -c -E '^[A-Za-z0-9_.-]+==' "$req") || scanner_error python "$req pins no package"
  scanned=$(jq '[.results[]?.packages[]?] | length' "$work/py.json") ||
    scanner_error python "osv-scanner output for $req is not a report"
  if [ "$scanned" -ne "$pinned" ]; then
    # With version drift the run fails anyway (its rows below); without it a mismatch is a scanner error.
    [ -s "$work/exact.rows" ] || scanner_error python "scanned $scanned packages, $req pins $pinned"
    say "Scanned $scanned packages, $req pins $pinned: not conclusive because of the version drift reported below."
  fi
  say "$scanned pinned packages scanned (runtime: $what)."
  if [ -f "$cfg" ] && [ -s "$work/exc" ]; then
    say "Owner-approved exceptions in $cfg (listed, not hidden):"
    awk -F'|' '$1 == "live" && $5 == "pending" {
        printf "- %s: applied as **PENDING** for release %s (its tag does not exist yet), until %s. PENDING is not release authorization: before %s is tagged it must pass a candidate run on the exact commit (release_candidate=%s, candidate_sha); release.yml checks it again.\n", $2, $4, $3, $4, $4 }
      $1 == "live" && $5 == "candidate" { printf "- %s: applied for release candidate %s on this exact commit, until %s\n", $2, $4, $3 }
      $1 == "live" && $5 != "pending" && $5 != "candidate" { printf "- %s: applied, until %s or the first release after %s\n", $2, $3, $4 }
      $1 == "lapsed" { printf "- **EXCEPTION LAPSED** %s: %s. Not applied; it needs a new owner decision.\n", $2, $3 }' \
      "$work/exc" | tee -a "$summary"
  else
    say "Owner-approved exceptions: none."
  fi
  { grep -h 'filtered out because' "$work/py.err" || true; } | sed 's/^/  - osv-scanner: /' | tee -a "$summary"
  jq -r '
    [.results[].packages[] | select((.vulnerabilities // []) | length > 0) | . as $p | .groups[]
      | {pkg: "\($p.package.name) \($p.package.version)", ids: (.ids | join(", ")), sev: (if (.max_severity // "") == "" then "?" else .max_severity end),
         fixed: ([$p.vulnerabilities[] | .affected[]? | .ranges[]? | .events[]? | .fixed // empty] | unique
                 | if length == 0 then "none" else join(", ") end)}]
    | .[] | "| \(.pkg) | \(.ids) | \(.sev) | \(.fixed) |"' "$work/py.json" >"$work/py.rows" ||
    scanner_error python "osv-scanner output for $req could not be read"
  [ -s "$work/py.rows" ] || [ "$rc" -eq 0 ] || scanner_error python "osv-scanner exited 1 on $req but listed no vulnerability"
  # Version drift of an exact_only package is a finding even when the advisory databases list nothing for it.
  cat "$work/exact.rows" >>"$work/py.rows"
  local n
  n=$(wc -l <"$work/py.rows")
  if [ "$n" -eq 0 ]; then
    [ "$rc" -eq 0 ] || scanner_error python "osv-scanner exited 1 on $req but listed no vulnerability"
    if [ "$lapsed" -eq 1 ]; then
      say "No findings, but a lapsed exception is still in $cfg: remove it or get a new owner decision."
      return 1
    fi
    say "No findings outside the exceptions above."
    return 0
  fi
  say "**FINDINGS: $n**" "" "| Package | Advisories | Max CVSS | Fixed in |" "|---|---|---|---|"
  tee -a "$summary" <"$work/py.rows"
  return 1
}

case ${1:-} in
go) check_candidate_commit go && audit_go ;;
npm) check_candidate_commit npm && audit_npm ;;
python) check_candidate_commit python && audit_python ;;
*)
  echo "usage: $0 go|npm|python" >&2
  exit 2
  ;;
esac
