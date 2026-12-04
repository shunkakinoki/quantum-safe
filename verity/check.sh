#!/bin/sh
# Imports ../contracts/src/PQSafeModule.sol, builds every proof about it and
# audits the axioms. Needs Lean (elan), python3 and network access on first run.
set -eu
cd "$(dirname "$0")"

# Dependencies at the revisions of lake-manifest.json.
lake env lean --version

# The solc the importer runs: checksum-pinned, never taken from PATH.
python3 .lake/packages/verity/scripts/setup_solc_import.py \
  --version 0.8.30 --output .lake/solidity-import/solc-0.8.30

# Prebuilt Verity and Mathlib objects. Without them the first build compiles
# both from source, which takes hours.
if [ ! -f .lake/cache-registered ]; then
  if (cd .lake/packages/verity &&
    python3 scripts/lake_cache_evmyul_mappings.py --fetch --mappings-only); then
    touch .lake/cache-registered
  else
    echo "check.sh: no prebuilt cache, building from source" >&2
  fi
fi

export LAKE_CONFIG=.lake/packages/verity/lake-cache.toml
lake build

mkdir -p out
lake env lean Axioms.lean > out/axioms.txt
python3 - <<'PY'
import re
from pathlib import Path

text = Path("out/axioms.txt").read_text()
expected = {
    "PQSafe.execute_target",
    "PQSafe.execute_deadline",
    "PQSafe.rotateKey_deadline",
    "PQSafe.executeRecovery_deadline",
    "PQSafe.execute_configured",
    "PQSafe.rotateKey_configured",
    "PQSafe.executeRecovery_configured",
    "pqsafe.covered",
}
standard = {"propext", "Classical.choice", "Quot.sound"}
seen = set()
for name, axioms in re.findall(r"'([^']+)' depends on axioms: \[([^]]*)\]", text):
    extra = {a.strip() for a in axioms.split(",") if a.strip()} - standard
    assert not extra, (name, extra)
    seen.add(name)
assert seen == expected, ("axiom audit does not match", seen ^ expected)
print(text, end="")
print(f"check.sh: {len(seen)} results, standard axioms only")
PY
