#!/usr/bin/env bash
# Partitions of the ./db test binary for the hosted CI job `go` (#559).
#
# go test -timeout applies to each test binary, and ./db is one binary: on shared runners it took
# 1304 s of its 1500 s (plain) and 1353 s of its 1500 s (-race, every test but the upgrade tests).
# Instead of raising the timeout, ci.yml runs ./db as several required steps, one per partition
# below, each with the unchanged 25 minute timeout. This file is the only place the partitions are
# defined: ci.yml calls `run`, and the `check` step proves with `go test -list` that every
# top-level test of ./db belongs to exactly one partition.
#
#   scripts/db-test-partitions.sh check               the proof (no database needed), and that ci.yml
#                                                     runs every partition once plainly and once with -race
#   scripts/db-test-partitions.sh run NAME [FLAGS]    go test FLAGS -run|-skip PATTERN ./db
#   scripts/db-test-partitions.sh others              every package of ./... except ./db, one per line
#
# The named partitions select top-level tests by name prefix with -run. The last partition, `rest`,
# is the catch-all: it runs with -skip and the union of all named patterns, so a new test whose
# name matches no prefix still runs there. A pattern holds no '/': -run and -skip then match the
# top-level name only, and a selected test runs with all its subtests. Every partition is its own
# go test process, so TestMain (database suffix, advisory lock, leftover check) runs in each.
set -euo pipefail
cd "$(dirname "$0")/.."

PKG=./db

# Name and -run pattern of each named partition, in the order ci.yml runs them.
# Measured with -race and -v (local PostgreSQL on tmpfs, whose totals matched the hosted runs within 5%):
#   upgrade     202 s   the schema upgrade tests (unchanged since #727)
#   migration   397 s   the three largest migration test families
#   domain      472 s   the ASM, API inventory, finding and signal tests
#   rest        473 s   everything else
# Rebalance by moving prefixes between named partitions; never remove a test from all of them.
NAMES=(upgrade migration domain)
PATTERNS=(
  '^TestUpgrade'
  '^TestMigration(Detection|ASM|API)'
  '^Test(ASM|API|Finding|Signal)'
)
CATCH_ALL=rest

die() { echo "db-test-partitions: FAIL: $*" >&2; exit 1; }

# union prints the alternation of all named patterns, each in its own group, as the catch-all skips it.
union() {
  local p out=""
  for p in "${PATTERNS[@]}"; do out+="${out:+|}(?:$p)"; done
  echo "$out"
}

# list PATTERN prints the top-level tests, examples and fuzz targets of ./db that -run PATTERN selects.
# go test -list takes the same regular expression and matches it like -run; it ignores -run and -skip.
list() {
  local out
  out=$(go test -list "$1" "$PKG") || die "go test -list '$1' $PKG failed"
  grep -E '^(Test|Example|Fuzz)' <<<"$out" | LC_ALL=C sort || true
}

check() {
  local i all named rest dup total n
  for i in "${!PATTERNS[@]}"; do
    [[ "${PATTERNS[$i]}" != */* ]] || die "pattern of ${NAMES[$i]} contains '/'"
  done
  all=$(list '.*')
  total=$(grep -c . <<<"$all" || true)
  [ "$total" -gt 0 ] || die "go test -list found no tests in $PKG"
  named=""
  for i in "${!NAMES[@]}"; do
    local sel
    sel=$(list "${PATTERNS[$i]}")
    n=$(grep -c . <<<"$sel" || true)
    [ "$n" -gt 0 ] || die "partition ${NAMES[$i]} ('${PATTERNS[$i]}') selects no test"
    printf '%-10s %4d  -run %s\n' "${NAMES[$i]}" "$n" "${PATTERNS[$i]}"
    named+="$sel"$'\n'
  done
  dup=$(grep . <<<"$named" | LC_ALL=C sort | uniq -d)
  [ -z "$dup" ] || die "tests in more than one named partition: $(head -n 10 <<<"$dup" | tr "\n" " ")"
  # The union regex is what the catch-all skips; it must select exactly the named tests.
  [ "$(list "$(union)")" = "$(grep . <<<"$named" | LC_ALL=C sort)" ] ||
    die "the union pattern does not select exactly the tests of the named partitions"
  rest=$(LC_ALL=C comm -23 <(echo "$all") <(grep . <<<"$named" | LC_ALL=C sort))
  n=$(grep -c . <<<"$rest" || true)
  printf '%-10s %4d  -skip %s\n' "$CATCH_ALL" "$n" "$(union)"
  [ $(( $(grep -c . <<<"$named") + n )) -eq "$total" ] || die "partitions do not add up to the $total listed tests"
  # ci.yml must run every partition twice: once plainly and once under -race.
  local wf=.github/workflows/ci.yml name
  for name in "${NAMES[@]}" "$CATCH_ALL"; do
    [ "$(grep -cE "db-test-partitions\.sh run $name -race " "$wf" || true)" -eq 1 ] ||
      die "$wf does not run partition $name exactly once under -race"
    [ "$(grep -cE "db-test-partitions\.sh run $name -timeout " "$wf" || true)" -eq 1 ] ||
      die "$wf does not run partition $name exactly once without -race"
  done
  [ "$(grep -c 'db-test-partitions\.sh run ' "$wf")" -eq $(( 2 * (${#NAMES[@]} + 1) )) ] ||
    die "$wf runs a partition this script does not define, or one twice"
  echo "db-test-partitions: OK: $total tests of $PKG, each in exactly one of $(( ${#NAMES[@]} + 1 )) partitions"
}

run() {
  local name="$1" i
  shift
  if [ "$name" = "$CATCH_ALL" ]; then
    exec go test "$@" -skip "$(union)" "$PKG"
  fi
  for i in "${!NAMES[@]}"; do
    if [ "${NAMES[$i]}" = "$name" ]; then
      exec go test "$@" -run "${PATTERNS[$i]}" "$PKG"
    fi
  done
  die "unknown partition $name (known: ${NAMES[*]} $CATCH_ALL)"
}

others() {
  local all db rest
  all=$(go list ./...)
  db=$(go list "$PKG")
  rest=$(grep -vxF "$db" <<<"$all")
  [ $(( $(grep -c . <<<"$all") - $(grep -c . <<<"$rest") )) -eq 1 ] || die "expected to remove exactly $db from ./..."
  grep -qxF "$db/dbtest" <<<"$rest" || die "$db/dbtest is missing from the remaining packages"
  echo "$rest"
}

case "${1:-}" in
  check) check ;;
  run) [ $# -ge 2 ] || die "usage: $0 run NAME [go test flags]"; shift; run "$@" ;;
  others) others ;;
  *) die "usage: $0 check | run NAME [go test flags] | others" ;;
esac
