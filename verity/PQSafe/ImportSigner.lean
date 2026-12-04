import Compiler.SolidityImport.Import

/-!
# The imported signer

`contracts/src/PQSafeSigner.sol`, imported the same way as the module:
`pqsigner.model`, `pqsigner.covered` and `pqsigner.report`. Its constructor is
not part of the model; the two immutables it sets are parameters of every
theorem.
-/

solidity_import pqsigner from "../contracts" entry "src/PQSafeSigner.sol"
  using { solc := "0.8.30+commit.73712a01", evmVersion := "cancun", viaIR := false,
          optimizerRuns := some 200, bytecodeHash := "ipfs" }
  contract PQSafeSigner

#eval IO.print pqsigner.report.toText
