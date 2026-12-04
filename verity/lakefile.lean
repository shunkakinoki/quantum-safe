import Lake
open Lake DSL

package «pqsafe-verity» where
  version := v!"0.1.0"

require verity from git "https://github.com/lfglabs-dev/verity" @
  "eabf47b41d3671c1855500654d48adf0484cc29c"

/-- The Solidity read by `solidity_import`: editing it rebuilds the import. -/
input_dir pqsafeSol where
  path := "../contracts/src"
  filter := .extension "sol"
  text := true

@[default_target]
lean_lib «PQSafe» where
  globs := #[.andSubmodules `PQSafe]
  needs := #[pqsafeSol]
