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
#                                      (an osv-scanner.toml beside a manifest: owner-accepted exceptions only)
#
# Needs jq, plus govulncheck / npm / osv-scanner on PATH (or GOVULNCHECK / OSV_SCANNER naming the binary).
# Exit status: 0 no findings, 1 findings, 2 scanner error. A scanner error is never reported as "no findings".
# A Markdown summary goes to stdout and, in GitHub Actions, to $GITHUB_STEP_SUMMARY.
set -euo pipefail
cd "$(dirname "$0")/.."

summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$@" | tee -a "$summary"; }
scanner_error() {
  say "**SCANNER ERROR** ($1): $2. This is not a clean result."
  echo "::error::$1: $2"
  exit 2
}
need() { command -v "$1" >/dev/null 2>&1 || scanner_error "$2" "$1 not found"; }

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

python_manifest() {
  local req=$1 what=$2 bin=${OSV_SCANNER:-osv-scanner} cfg rc=0
  local args=(scan source --all-packages --format json -L "requirements.txt:$req")
  cfg=$(dirname "$req")/osv-scanner.toml
  [ -f "$cfg" ] && args+=(--config "$cfg")
  say "" "### $req"
  "$bin" "${args[@]}" >"$work/py.json" 2>"$work/py.err" || rc=$?
  # 0 no findings, 1 findings; anything else (127 general error, 128 no packages found) is a scanner error.
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
    cat "$work/py.err" >&2
    scanner_error python "osv-scanner exited $rc on $req"
  fi
  local pinned scanned
  pinned=$(grep -c -E '^[A-Za-z0-9_.-]+==' "$req")
  scanned=$(jq '[.results[]?.packages[]?] | length' "$work/py.json") ||
    scanner_error python "osv-scanner output for $req is not a report"
  if [ "$scanned" -ne "$pinned" ]; then
    scanner_error python "scanned $scanned packages, $req pins $pinned"
  fi
  say "$scanned pinned packages scanned (runtime: $what)."
  if [ -f "$cfg" ] && grep -q -E '^id = ' "$cfg"; then
    say "Owner-accepted exceptions in $cfg (listed, not hidden):"
    grep -E '^(id|effectiveUntil|reason) = ' "$cfg" | sed 's/^/- /' | tee -a "$summary"
  else
    say "Owner-accepted exceptions: none."
  fi
  { grep -h 'filtered out because' "$work/py.err" || true; } | sed 's/^/  - osv-scanner: /' | tee -a "$summary"
  jq -r '
    [.results[].packages[] | select((.vulnerabilities // []) | length > 0) | . as $p | .groups[]
      | {pkg: "\($p.package.name) \($p.package.version)", ids: (.ids | join(", ")), sev: (if (.max_severity // "") == "" then "?" else .max_severity end),
         fixed: ([$p.vulnerabilities[] | .affected[]? | .ranges[]? | .events[]? | .fixed // empty] | unique
                 | if length == 0 then "none" else join(", ") end)}]
    | .[] | "| \(.pkg) | \(.ids) | \(.sev) | \(.fixed) |"' "$work/py.json" >"$work/py.rows" ||
    scanner_error python "osv-scanner output for $req could not be read"
  local n
  n=$(wc -l <"$work/py.rows")
  if [ "$n" -eq 0 ]; then
    [ "$rc" -eq 0 ] || scanner_error python "osv-scanner exited 1 on $req but listed no vulnerability"
    say "No findings outside the exceptions above."
    return 0
  fi
  say "**FINDINGS: $n**" "" "| Package | Advisories | Max CVSS | Fixed in |" "|---|---|---|---|"
  tee -a "$summary" <"$work/py.rows"
  return 1
}

case ${1:-} in
go) audit_go ;;
npm) audit_npm ;;
python) audit_python ;;
*)
  echo "usage: $0 go|npm|python" >&2
  exit 2
  ;;
esac
