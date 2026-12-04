import Compiler.SolidityImport.Import

/-!
# The imported contract

`solidity_import` runs the pinned solc on `contracts/src/PQSafeModule.sol` with
the settings of `contracts/foundry.toml` and translates every external function
of `PQSafeModule`, with the internal functions it reaches, into a Verity model:

* `pqsafe.model`   — the model the theorems are about;
* `pqsafe.covered` — a kernel-checked proof that every construct in the model
  has a defined semantics;
* `pqsafe.report`  — what was imported and what was left out, printed below.

The two interfaces the module calls, `IPQVerifier` and `ISafe`, are not
imported: calls to them are external calls whose result the semantics leaves
to the environment.
-/

solidity_import pqsafe from "../contracts" entry "src/PQSafeModule.sol"
  using { solc := "0.8.30+commit.73712a01", evmVersion := "cancun", viaIR := false,
          optimizerRuns := some 200, bytecodeHash := "ipfs" }
  contract PQSafeModule

#eval IO.print pqsafe.report.toText
