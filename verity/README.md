# Proofs about `PQSafeSigner` and `PQSafeModule`

Lean 4 proofs about the two contracts, built with [Verity](https://github.com/lfglabs-dev/verity). Verity's `solidity_import` reads `../contracts/src/PQSafeSigner.sol` and `../contracts/src/PQSafeModule.sol`, runs the pinned solc on them and builds a model of every external function. The theorems here are about those models.

**Five theorems are proved: two about the signer's `isValidSignature`, three about the module's `execute`. For the module they do not add up to "threshold signers approved this call".** The sections below say exactly what is and is not covered.

## What is proved

Each theorem holds for every calldata, every storage and every hash oracle.

| Theorem | In words |
| --- | --- |
| `isValidSignature_needs_approval` | In an environment where no static call returns `true`, `isValidSignature(bytes32, bytes)` reverts or returns `0xffffffff`. |
| `isValidSignatureLegacy_needs_approval` | The same for `isValidSignature(bytes, bytes)`, the form Safe 1.3.0 and 1.4.1 call. |
| `execute_deadline` | A successful module `execute` ran at or before its deadline. |
| `execute_configured` | A successful module `execute` found a non-zero threshold stored for the Safe. |
| `execute_needs_approval` | In an environment where no static call returns `true`, the module's `execute` does not succeed. |

All five are in [PQSafe/Theorems.lean](PQSafe/Theorems.lean). The signer theorems hold for every value of its two immutables; `failed_is_not_magic` adds that `0xffffffff` is neither of the two values a Safe accepts. The module theorem about signatures reads:

```lean
theorem execute_needs_approval (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hnever : NeverApproves calls.adversary)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result) :
    result.success = false
```

`calls.adversary` is Verity's stand-in for every contract the module calls: it answers each external call however it likes. `NeverApproves` says its answer to a static call is never `true`: the call fails, returns malformed data, or returns `false`. The only static calls `execute` and `isValidSignature` make are `verifier.verify(...)`, so the theorems read: **if no verifier says yes, nothing is executed and no signature is called valid.**

The proofs follow the code. In the signer, the static call does not return `true`, so the function takes its `return 0xffffffff` and never reaches `return MAGIC`. In the module, with a non-zero threshold, every non-empty signature entry reaches the static call, the call does not return `true`, and `InvalidSignature` reverts. So the loop can only finish with `approvals == 0`, and `BelowThreshold` reverts.

Also checked by the Lean kernel: `pqsafe.covered` and `pqsigner.covered`, which say every construct in the imported models has a defined semantics. All 12 external functions and public getters of the module import, and all 6 of the signer.

The proofs depend on Lean's three standard axioms only (`propext`, `Classical.choice`, `Quot.sound`). `check.sh` fails on any other axiom and there is no `sorry`.

## What is not proved

- **The module's count.** `execute_needs_approval` gives "at least one approval or no execution", not "at least `threshold` approvals". A counting theorem needs a loop invariant that tracks approvals against the calls made.
- **Which call approved.** No theorem says the approving call went to the pinned verifier, with the stored public key and the hash in question. This is the main gap for the signer.
- **The signer's constructor**, which the importer does not model, and the code-hash check in `isValidSignature`.
- **The verifiers.** `MLDSA65Verifier` and the vendored SLH-DSA verifier are not imported. They are hand-written assembly, which the importer does not accept. A call to a verifier is an external call whose answer the model leaves open.
- **Replay in the module.** The nonce increment is not covered.
- **The module's code-hash pin** (`VerifierChanged`) and signature count check (`WrongSignatureCount`).
- **The module's configuration.** That only the Safe sets its own signers through `configure` and `deconfigure`, and that `configure` never stores a zero threshold.
- **The module's EIP-712 digest.**
- **The Safe.** With `PQSafeSigner`, threshold, owners and replay are the Safe's own code, which is not imported here.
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

The proofs are tied to the source. `Functions.lean` cuts the body of `execute` at its checks and proves each cut by `rfl` against the imported model, so a Solidity change that moves or alters a check fails the build. Seven such changes were tried and each failed it. In the module: ignoring the verifier's answer, counting empty entries as approvals, dropping the threshold check, and comparing against `deadline + 1`. In the signer: ignoring the verifier's answer, returning the magic value when it says no, and inverting the check in the legacy form. A change elsewhere in these functions can shift the cut positions; the build then fails until the positions in `Functions.lean` or `Signer.lean` are updated.

## Files

| File | Contents |
| --- | --- |
| `PQSafe/Import.lean`, `PQSafe/ImportSigner.lean` | The `solidity_import` commands and the import reports. |
| `PQSafe/Frames.lean` | Code that only binds locals, writes memory, loops over that, or reverts leaves storage, calldata and the environment alone. Independent of this contract. |
| `PQSafe/Calls.lean` | The two external calls of a signature check: `verifier.codehash` and the static call to `verifier.verify`. |
| `PQSafe/Checks.lean` | Each check reverts when its condition holds in the state the call started from. |
| `PQSafe/Functions.lean` | The module's `execute` cut at its checks, and its three results at statement level. |
| `PQSafe/Signer.lean` | The signer's two `isValidSignature` forms cut at their checks, and their results at statement level. |
| `PQSafe/Theorems.lean` | The five theorems, stated on call frames. |
| `Axioms.lean` | The axiom audit `check.sh` runs. |

## How the Solidity is shaped for the importer

- Public key bytes live in their own mapping, `_publicKeys`, beside the `Signer` struct. The importer does not accept a storage struct with a `bytes` member.
- `getSigner` returns `(verifier, codehash, publicKey)` instead of a struct.
- `_isPlainContract` uses `account.code.length` instead of assembly, so it rejects every account whose code is exactly 23 bytes, not only those starting with `0xef0100`. An EIP-7702 delegation is 23 bytes and a verifier is thousands, so no real verifier is affected.
- The signature loop stays inside `execute`. The importer does not accept `bytes[] calldata` passed to an internal function.
- `execute` tests `threshold[safe] == 0` for an unconfigured Safe, so `execute_configured` and `execute_needs_approval` need no assumption about `configure`.
- `PQSafeSigner` imports as written.
