# Proofs about `PQSafeModule`

Lean 4 proofs about the Safe module, built with [Verity](https://github.com/lfglabs-dev/verity). Verity's `solidity_import` reads `../contracts/src/PQSafeModule.sol`, runs the pinned solc on it and builds a model of every external function. The theorems here are about that model.

**Seven theorems are proved, covering three of the module's checks. Most of the module is not covered.** The sections below say exactly what is and is not.

## What is proved

Each theorem has the form "if the call succeeded, then …". Each holds for every calldata, every storage, every hash oracle and every behaviour of the contracts the module calls, because the three checks run before the module's first external call.

| Solidity | Theorem | In words |
| --- | --- | --- |
| `if (to == safe \|\| to == address(this)) revert ForbiddenTarget();` | `execute_target` | A successful `execute` has `to != safe` and `to != address(module)`. The daily key cannot call the Safe (owners, modules, guard) or the module (keys). |
| `if (block.timestamp > deadline) revert Expired();` | `execute_deadline`, `rotateKey_deadline`, `executeRecovery_deadline` | A successful call ran at or before its deadline. |
| `if (verifier == address(0)) revert NotConfigured();` | `execute_configured`, `rotateKey_configured`, `executeRecovery_configured` | A successful call found a verifier stored for the Safe: the daily one for `execute`, the recovery one for the other two. |

All seven are in [PQSafe/Theorems.lean](PQSafe/Theorems.lean). The first one reads:

```lean
theorem execute_target (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    addressBits (argument world 36) ≠ addressBits (argument world 4) ∧
      addressBits (argument world 36) ≠ addressBits world.thisAddress.val
```

`argument world 4` is the first ABI argument (`safe`) and `argument world 36` the second (`to`). `addressBits` keeps the low 160 bits (`addressBits_eq`).

Also checked by the Lean kernel: `pqsafe.covered`, which says every construct in the imported model has a defined semantics. All 15 external functions and public getters of the module import.

The proofs depend on Lean's three standard axioms only (`propext`, `Classical.choice`, `Quot.sound`). `check.sh` fails on any other axiom and there is no `sorry`.

## What is not proved

- **Signatures.** Nothing here says a successful call carried a valid signature. That needs reasoning through the external call to the verifier, which these proofs do not do.
- **The verifiers.** `MLDSA65Verifier` and the vendored SLH-DSA verifier are not imported. They are hand-written assembly, which the importer does not accept. A call to a verifier is an external call whose answer the model leaves open.
- **Replay.** The nonce increment is not covered.
- **The verifier code-hash pin** (`VerifierChanged`).
- **Key management.** That only the Safe sets its own keys through `configure` and `deconfigure`, and that `rotateKey` writes the key it was given.
- **The EIP-712 digests.**
- **Liveness.** No theorem shows that a call can succeed. The Foundry tests show that.
- **The bytecode.** See the next section.

## What is trusted

- **solc 0.8.30**, checksum-pinned, for the AST and the storage layout. Settings match `contracts/foundry.toml`: `cancun`, optimizer with 200 runs, no `viaIR`.
- **Verity's importer**, which translates the solc AST into the model. It is not formally verified. Verity can test a model against the compiled contract with a differential runner; that was not run for this contract.
- **Verity's semantics** for the model, including `Transactions.executeBody`, which runs one function body as a call frame. Selector dispatch is outside the theorems; the decoding of the arguments is inside.
- **The Lean kernel.**

## Run it

Needs [elan](https://github.com/leanprover/elan) and python3. The first run downloads Mathlib and prebuilt Verity objects (several GB).

```sh
./check.sh
```

It fetches the dependencies at the revisions in `lake-manifest.json`, installs the pinned solc, builds the import and every proof, and audits the axioms.

The proofs are tied to the source. `Functions.lean` cuts each function body at its checks and proves the cut by `rfl` against the imported model, so a Solidity change that moves or alters a check fails the build. Three such changes were tried and each failed it: dropping `to == address(this)` from the target check, comparing against `deadline + 1`, and comparing the verifier against `address(1)`. A change elsewhere in those functions can shift the cut positions; the build then fails until the positions in `Functions.lean` are updated.

## Files

| File | Contents |
| --- | --- |
| `PQSafe/Import.lean` | The `solidity_import` command and the import report. |
| `PQSafe/Frames.lean` | Code that only binds locals, writes memory, loops over that, or reverts leaves storage, calldata and the environment alone. Independent of this contract. |
| `PQSafe/Checks.lean` | Each of the three checks reverts when its condition holds in the state the call started from. |
| `PQSafe/Functions.lean` | `execute`, `rotateKey` and `executeRecovery` cut at their checks. |
| `PQSafe/Theorems.lean` | The seven theorems, stated on call frames. |
| `Axioms.lean` | The axiom audit `check.sh` runs. |

## Changes made to the Solidity

Three, so that every function imports. The Foundry tests pass with them.

- The public key bytes moved out of the `Key` struct into their own mapping, `_publicKeys`. The importer does not accept a storage struct with a `bytes` member.
- `getKey` returns `(verifier, codehash, publicKey)` instead of a struct.
- `_isPlainContract` uses `account.code.length` instead of assembly. **This changes behaviour:** it now rejects every account whose code is exactly 23 bytes, not only those starting with `0xef0100`. An EIP-7702 delegation is 23 bytes and a verifier is thousands, so no real verifier is affected.

`execute` costs 222 gas more and `rotateKey` 209 gas more than before.
