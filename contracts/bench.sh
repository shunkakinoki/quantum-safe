#!/usr/bin/env bash
# Gas benchmarks for the contracts, once per compiler.
#
#   ./bench.sh            solc (the version pinned in foundry.toml), then Solar
#   ./bench.sh solc       solc only
#   ./bench.sh solar      Solar only (needs a Forge that ships Solar: run foundryup)
#
# Each line is execution gas for one operation, taken from the BENCH lines the
# tests log. The tests call ../cli/target/release/pqsafe, so it is built first.
set -euo pipefail
cd "$(dirname "$0")"

(cd ../cli && cargo build --release --quiet)
forge --version | head -n 1

run() {
  local label=$1
  shift
  echo
  echo "== $label"
  local out
  if out=$(forge test -vv "$@" 2>&1); then
    echo "$out" | sed -n 's/^ *BENCH //p' | sort | awk '{ printf "%-34s %10d gas\n", $1, $2 }'
    echo "$out" | grep -E 'tests passed' | sed 's/^Ran [0-9]* test suites[^:]*: //'
  else
    echo "did not build or pass with this compiler:"
    echo "$out" | grep -vE '^\s*$' | tail -n 6
  fi
}

case "${1:-all}" in
  solc) run "solc (foundry.toml)" ;;
  solar) run "solar" --use solar ;;
  all)
    run "solc (foundry.toml)"
    run "solar" --use solar
    ;;
  *)
    echo "usage: $0 [solc|solar|all]" >&2
    exit 2
    ;;
esac
