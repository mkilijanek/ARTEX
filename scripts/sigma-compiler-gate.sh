#!/usr/bin/env bash
# Runs the TestSigmaScript* tests of ./detectvalidate against the real, pinned Sigma compiler environment and fails
# when any of them was skipped or did not run (a skipped Go test reads as passed).
#
# Usage:
#   scripts/sigma-compiler-gate.sh [VENV_DIR]
#
# Creates VENV_DIR (default: a new temporary directory, removed on exit) with the python3 on PATH, installs
# scripts/detect/requirements.txt with `pip install --require-hashes`, runs `pip check`, then runs
#   go test -count=1 -v ./detectvalidate -run '^TestSigmaScript'
# with ARTEX_TEST_SIGMA_PYTHON set to the venv interpreter and ARTEX_REQUIRE_SIGMA_COMPILER=1 (a missing interpreter
# fails the tests instead of skipping them). It fails unless go test exits 0, no test was skipped, and the number of
# tests that passed equals the number declared in detectvalidate/sigma_script_test.go (at least MIN_SIGMA_TESTS).
# Needs network only for the dependency install (PyPI, hashes verified); the tests themselves run offline.
set -euo pipefail
cd "$(dirname "$0")/.."

MIN_SIGMA_TESTS=10

venv=${1:-}
tmp_venv=
if [ -z "$venv" ]; then
  venv=$(mktemp -d)
  tmp_venv=$venv
fi
out=$(mktemp)
trap 'rm -f "$out"; if [ -n "$tmp_venv" ]; then rm -rf "$tmp_venv"; fi' EXIT

python3 -m venv "$venv"
"$venv/bin/python" -m pip install --require-hashes --only-binary :all: --no-input -r scripts/detect/requirements.txt
"$venv/bin/python" -m pip check
"$venv/bin/python" --version

abs_python=$(cd "$venv/bin" && pwd)/python
rc=0
ARTEX_TEST_SIGMA_PYTHON="$abs_python" ARTEX_REQUIRE_SIGMA_COMPILER=1 \
  go test -count=1 -v ./detectvalidate -run '^TestSigmaScript' 2>&1 | tee "$out" || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "::error::go test failed (exit $rc)"
  exit 1
fi

declared=$(grep -c '^func TestSigmaScript' detectvalidate/sigma_script_test.go || true)
passed=$(grep -c '^--- PASS: TestSigmaScript' "$out" || true)
skipped=$(grep -c -e '^\s*--- SKIP:' -e '^=== SKIP' "$out" || true)
echo "sigma compiler tests: declared=$declared passed=$passed skipped=$skipped (minimum $MIN_SIGMA_TESTS)"
if [ "$skipped" -ne 0 ]; then
  echo "::error::$skipped Sigma compiler test(s) were skipped"
  exit 1
fi
if [ "$declared" -lt "$MIN_SIGMA_TESTS" ] || [ "$passed" -ne "$declared" ]; then
  echo "::error::expected $declared Sigma compiler tests (at least $MIN_SIGMA_TESTS) to pass, $passed did"
  exit 1
fi
echo "sigma compiler gate: PASS"
