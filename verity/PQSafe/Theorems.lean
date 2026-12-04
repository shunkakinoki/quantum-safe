import PQSafe.Functions

/-!
# What is proved about `PQSafeModule`

Every theorem here is about the model `solidity_import` builds from
`contracts/src/PQSafeModule.sol`, run as one call frame by
`Transactions.executeBody`. A frame result has `success = true` when the call
returned and `success = false` when it reverted.

The theorems hold for every oracle (the hash functions), every storage, every
calldata and every behaviour of the contracts the module calls: the checks
below run before the first external call.

| Solidity                                                         | theorem                          |
| ---------------------------------------------------------------- | -------------------------------- |
| `if (to == safe \|\| to == address(this)) revert ForbiddenTarget();` | `execute_target`                 |
| `if (block.timestamp > deadline) revert Expired();`              | `execute_deadline`, `rotateKey_deadline`, `executeRecovery_deadline` |
| `if (verifier == address(0)) revert NotConfigured();`            | `execute_configured`, `rotateKey_configured`, `executeRecovery_configured` |

Nothing here is about signatures, nonces or key management: see
`verity/README.md` for what is not proved and what is trusted.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

set_option maxRecDepth 100000

/-- The calldata word at byte `offset` of a call made in `world`. Offset 4 is
the first argument. -/
def argument (world : Verity.ContractState) (offset : Nat) : Nat :=
  calldataloadWord world.selector world.calldata offset

/-- One call frame running `code` in `world`. -/
abbrev callFrame (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (code : List Stmt) (calls : ByteCallEnvironment) (immutables : String → Uint256) :=
  Transactions.executeBody o fields world bindings code pqsafe.model.errors calls immutables

/-- The state a frame starts in: `world` with fresh memory and transient
storage. -/
structure StartsIn (o : DenoteOracle) (world : Verity.ContractState) (s : DenoteState) : Prop where
  argument : ∀ offset, calldataWord s offset = argument world offset
  thisAddress : s.world.thisAddress = world.thisAddress
  blockTimestamp : s.world.blockTimestamp = world.blockTimestamp
  storedVerifier : ∀ safe role, storedVerifier o s.world safe role = storedVerifier o world safe role

theorem storedVerifier_begin (o : DenoteOracle) (world : Verity.ContractState) (safe role : Nat) :
    storedVerifier o (Transactions.beginTransaction world) safe role =
      storedVerifier o world safe role := by
  rfl

/-- A frame whose body reverts from its initial state did not succeed. -/
theorem not_success_of_fails {o : DenoteOracle} {world : Verity.ContractState}
    {bindings : Denote.Env} {code : List Stmt} {calls : ByteCallEnvironment}
    {immutables : String → Uint256} {result : Transactions.FrameResult}
    (hrun : callFrame o world bindings code calls immutables = .ok result)
    (hfails : ∀ s : DenoteState, StartsIn o world s → Fails (execStmtList o fields s code)) :
    result.success = false := by
  let start : DenoteState :=
    { world := Transactions.beginTransaction world, bindings, errors := pqsafe.model.errors,
      immutable := immutables, selector := (Transactions.beginTransaction world).selector,
      byteCallAdversary := calls.adversary, byteCallGas := calls.gas,
      selfDelegate := calls.selfDelegate }
  have hstart : StartsIn o world start :=
    ⟨fun _ => rfl, rfl, rfl, storedVerifier_begin o world⟩
  have hf := hfails start hstart
  generalize hout : execStmtList o fields start code = out at hf
  have hrun' : Transactions.finishFrame (Transactions.beginTransaction world) out = .ok result := by
    rw [← hout]
    exact hrun
  exact finishFrame_of_fails _ _ hf result hrun'

/-! ## The daily key cannot administer -/

/-- A successful `execute(safe, to, ...)` has `to != safe` and
`to != address(module)`: the daily key can move funds, but it cannot call the
Safe (owners, modules, guard) or the module (keys). -/
theorem execute_target (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    addressBits (argument world 36) ≠ addressBits (argument world 4) ∧
      addressBits (argument world 36) ≠ addressBits world.thisAddress.val := by
  by_contra hno
  have hbad : addressBits (argument world 36) = addressBits (argument world 4) ∨
      addressBits (argument world 36) = addressBits world.thisAddress.val := by
    by_cases h1 : addressBits (argument world 36) = addressBits (argument world 4)
    · exact .inl h1
    · by_cases h2 : addressBits (argument world 36) = addressBits world.thisAddress.val
      · exact .inr h2
      · exact (hno ⟨h1, h2⟩).elim
  have hfail := not_success_of_fails hrun fun s start =>
    execute_fails_on_forbidden_target o s (by
      rw [start.argument, start.argument, start.thisAddress]
      exact hbad)
  simp [hfail] at hok

/-! ## Deadlines -/

/-- A successful `execute` ran at or before its deadline. -/
theorem execute_deadline (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    world.blockTimestamp.val ≤ argument world 132 := by
  by_contra hlate
  have hfail := not_success_of_fails hrun fun s start =>
    execute_fails_when_expired o s (by
      rw [start.argument, start.blockTimestamp]
      exact Nat.lt_of_not_ge hlate)
  simp [hfail] at hok

/-- A successful `rotateKey` ran at or before its deadline. -/
theorem rotateKey_deadline (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings rotateKeyCode calls immutables = .ok result)
    (hok : result.success = true) :
    world.blockTimestamp.val ≤ argument world 100 := by
  by_contra hlate
  have hfail := not_success_of_fails hrun fun s start =>
    rotateKey_fails_when_expired o s (by
      rw [start.argument, start.blockTimestamp]
      exact Nat.lt_of_not_ge hlate)
  simp [hfail] at hok

/-- A successful `executeRecovery` ran at or before its deadline. -/
theorem executeRecovery_deadline (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeRecoveryCode calls immutables = .ok result)
    (hok : result.success = true) :
    world.blockTimestamp.val ≤ argument world 164 := by
  by_contra hlate
  have hfail := not_success_of_fails hrun fun s start =>
    executeRecovery_fails_when_expired o s (by
      rw [start.argument, start.blockTimestamp]
      exact Nat.lt_of_not_ge hlate)
  simp [hfail] at hok

/-! ## Unconfigured Safes -/

/-- A successful `execute` found a daily verifier stored for the Safe. -/
theorem execute_configured (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    storedVerifier o world (argument world 4) 0 ≠ 0 := by
  intro hnone
  have hfail := not_success_of_fails hrun fun s start =>
    execute_fails_when_unconfigured o s (by
      rw [start.argument, start.storedVerifier]
      exact hnone)
  simp [hfail] at hok

/-- A successful `rotateKey` found a recovery verifier stored for the Safe. -/
theorem rotateKey_configured (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings rotateKeyCode calls immutables = .ok result)
    (hok : result.success = true) :
    storedVerifier o world (argument world 4) 1 ≠ 0 := by
  intro hnone
  have hfail := not_success_of_fails hrun fun s start =>
    rotateKey_fails_when_unconfigured o s (by
      rw [start.argument, start.storedVerifier]
      exact hnone)
  simp [hfail] at hok

/-- A successful `executeRecovery` found a recovery verifier stored for the Safe. -/
theorem executeRecovery_configured (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeRecoveryCode calls immutables = .ok result)
    (hok : result.success = true) :
    storedVerifier o world (argument world 4) 1 ≠ 0 := by
  intro hnone
  have hfail := not_success_of_fails hrun fun s start =>
    executeRecovery_fails_when_unconfigured o s (by
      rw [start.argument, start.storedVerifier]
      exact hnone)
  simp [hfail] at hok

end PQSafe
