# Proofs about `PQSafeModule`

Lean 4 proofs about the Safe module, built with [Verity](https://github.com/lfglabs-dev/verity). Verity's `solidity_import` reads `../contracts/src/PQSafeModule.sol`, runs the pinned solc on it and builds a model of every external function. The theorems here are about that model.

**Three theorems are proved, all about `execute`. They do not add up to "threshold signers approved this call".** The sections below say exactly what is and is not covered.

## What is proved

Each theorem holds for every calldata, every storage and every hash oracle.

| Theorem | In words |
| --- | --- |
| `execute_deadline` | A successful `execute` ran at or before its deadline. |
| `execute_configured` | A successful `execute` found a non-zero threshold stored for the Safe. |
| `execute_needs_approval` | In an environment where no static call returns `true`, `execute` does not succeed. |

All three are in [PQSafe/Theorems.lean](PQSafe/Theorems.lean). The third is the one about signatures:

```lean
theorem execute_needs_approval (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hnever : NeverApproves calls.adversary)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result) :
    result.success = false
```

`calls.adversary` is Verity's stand-in for every contract the module calls: it answers each external call however it likes. `NeverApproves` says its answer to a static call is never `true`: the call fails, returns malformed data, or returns `false`. The only static calls `execute` makes are `verifier.verify(...)`, so the theorem reads: **if no verifier says yes, nothing is executed.**

The proof follows the code. With a non-zero threshold, every non-empty signature entry reaches the static call, the call does not return `true`, and `InvalidSignature` reverts. So the loop can only finish with `approvals == 0`, and `BelowThreshold` reverts.

Also checked by the Lean kernel: `pqsafe.covered`, which says every construct in the imported model has a defined semantics. All 12 external functions and public getters of the module import.

The proofs depend on Lean's three standard axioms only (`propext`, `Classical.choice`, `Quot.sound`). `check.sh` fails on any other axiom and there is no `sorry`.

## What is not proved

- **The count.** `execute_needs_approval` gives "at least one approval or no execution", not "at least `threshold` approvals". A counting theorem needs a loop invariant that tracks approvals against the calls made.
- **Which call approved.** The theorem does not say the approving call went to the verifier stored for that signer, with that signer's public key and this call's digest.
- **The verifiers.** `MLDSA65Verifier` and the vendored SLH-DSA verifier are not imported. They are hand-written assembly, which the importer does not accept. A call to a verifier is an external call whose answer the model leaves open.
- **Replay.** The nonce increment is not covered.
- **The verifier code-hash pin** (`VerifierChanged`) and the signature count check (`WrongSignatureCount`).
- **Configuration.** That only the Safe sets its own signers through `configure` and `deconfigure`, and that `configure` never stores a zero threshold.
- **The EIP-712 digest.**
- **Liveness.** No theorem shows that a call can succeed. The Foundry tests show that.
- **The bytecode.** See the next section.

## What is trusted

- **solc 0.8.30**, checksum-pinned, for the AST and the storage layout. Settings match `contracts/foundry.toml`: `cancun`, optimizer with 200 runs, no `viaIR`.
- **Verity's importer**, which translates the solc AST into the model. It is not formally verified. Verity can test a model against the compiled contract with a differential runner; that was not run for this contract.
- **Verity's semantics** for the model, including `Transactions.executeBody`, which runs one function body as a call frame, and its model of external calls. Selector dispatch is outside the theorems; the decoding of the arguments is inside.
- **The Lean kernel.**

## Run it

Needs [elan](https://github.com/leanprover/elan) and python3. The first run downloads Mathlib and prebuilt Verity objects (a few GB) and takes about ten minutes.

```sh
./check.sh
```

It fetches the dependencies at the revisions in `lake-manifest.json`, installs the pinned solc, builds the import and every proof, and audits the axioms.

The proofs are tied to the source. `Functions.lean` cuts the body of `execute` at its checks and proves each cut by `rfl` against the imported model, so a Solidity change that moves or alters a check fails the build. Four such changes were tried and each failed it: ignoring the verifier's answer, counting empty entries as approvals, dropping the threshold check, and comparing against `deadline + 1`. A change elsewhere in `execute` can shift the cut positions; the build then fails until the positions in `Functions.lean` are updated.

## Files

| File | Contents |
| --- | --- |
| `PQSafe/Import.lean` | The `solidity_import` command and the import report. |
| `PQSafe/Frames.lean` | Code that only binds locals, writes memory, loops over that, or reverts leaves storage, calldata and the environment alone. Independent of this contract. |
| `PQSafe/Calls.lean` | The two external calls of a signature check: `verifier.codehash` and the static call to `verifier.verify`. |
| `PQSafe/Checks.lean` | Each check reverts when its condition holds in the state the call started from. |
| `PQSafe/Functions.lean` | `execute` cut at its checks, and the three results at statement level. |
| `PQSafe/Theorems.lean` | The three theorems, stated on call frames. |
| `Axioms.lean` | The axiom audit `check.sh` runs. |

## How the Solidity is shaped for the importer

- Public key bytes live in their own mapping, `_publicKeys`, beside the `Signer` struct. The importer does not accept a storage struct with a `bytes` member.
- `getSigner` returns `(verifier, codehash, publicKey)` instead of a struct.
- `_isPlainContract` uses `account.code.length` instead of assembly, so it rejects every account whose code is exactly 23 bytes, not only those starting with `0xef0100`. An EIP-7702 delegation is 23 bytes and a verifier is thousands, so no real verifier is affected.
- The signature loop stays inside `execute`. The importer does not accept `bytes[] calldata` passed to an internal function.
- `execute` tests `threshold[safe] == 0` for an unconfigured Safe, so `execute_configured` and `execute_needs_approval` need no assumption about `configure`.
