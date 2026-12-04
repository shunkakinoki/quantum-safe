import PQSafe.Functions

/-!
# What is proved about `PQSafeModule.execute`

Every theorem here is about the model `solidity_import` builds from
`contracts/src/PQSafeModule.sol`, run as one call frame by
`Transactions.executeBody`. A frame result has `success = true` when the call
returned and `success = false` when it reverted.

The theorems hold for every oracle (the hash functions), every storage and
every calldata.

| Solidity                                                    | theorem                  |
| ----------------------------------------------------------- | ------------------------ |
| `if (block.timestamp > deadline) revert Expired();`         | `execute_deadline`       |
| `if (threshold[safe] == 0) revert NotConfigured();`         | `execute_configured`     |
| the signature loop and `if (approvals < threshold[safe]) …` | `execute_needs_approval` |

`execute_needs_approval` is about an environment in which no static call
returns `true`. It does not say which call returned `true` in a successful
run, how many did, or what they were asked: see `verity/README.md` for what
is not proved and what is trusted.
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

/-- One call frame running `code` in `world`. `calls` answers the external
calls the frame makes. -/
abbrev callFrame (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (code : List Stmt) (calls : ByteCallEnvironment) (immutables : String → Uint256) :=
  Transactions.executeBody o fields world bindings code pqsafe.model.errors calls immutables

/-- The state a frame starts in: `world` with fresh memory and transient
storage, and `calls` as its environment. -/
structure StartsIn (o : DenoteOracle) (world : Verity.ContractState) (calls : ByteCallEnvironment)
    (s : DenoteState) : Prop where
  argument : ∀ offset, calldataWord s offset = argument world offset
  blockTimestamp : s.world.blockTimestamp = world.blockTimestamp
  storedThreshold : ∀ safe, storedThreshold o s.world safe = storedThreshold o world safe
  environment : s.byteCallAdversary = calls.adversary

theorem storedThreshold_begin (o : DenoteOracle) (world : Verity.ContractState) (safe : Nat) :
    storedThreshold o (Transactions.beginTransaction world) safe =
      storedThreshold o world safe := by
  rfl

/-- A frame whose body reverts from its initial state did not succeed. -/
theorem not_success_of_fails {o : DenoteOracle} {world : Verity.ContractState}
    {bindings : Denote.Env} {code : List Stmt} {calls : ByteCallEnvironment}
    {immutables : String → Uint256} {result : Transactions.FrameResult}
    (hrun : callFrame o world bindings code calls immutables = .ok result)
    (hfails : ∀ s : DenoteState, StartsIn o world calls s →
      Fails (execStmtList o fields s code)) :
    result.success = false := by
  let start : DenoteState :=
    { world := Transactions.beginTransaction world, bindings, errors := pqsafe.model.errors,
      immutable := immutables, selector := (Transactions.beginTransaction world).selector,
      byteCallAdversary := calls.adversary, byteCallGas := calls.gas,
      selfDelegate := calls.selfDelegate }
  have hstart : StartsIn o world calls start :=
    ⟨fun _ => rfl, rfl, storedThreshold_begin o world, rfl⟩
  have hf := hfails start hstart
  generalize hout : execStmtList o fields start code = out at hf
  have hrun' : Transactions.finishFrame (Transactions.beginTransaction world) out = .ok result := by
    rw [← hout]
    exact hrun
  exact finishFrame_of_fails _ _ hf result hrun'

/-- A successful `execute` ran at or before its deadline. -/
theorem execute_deadline (o : DenoteOracle) (world : Verity.ContractState) (bindings : Denote.Env)
    (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    world.blockTimestamp.val ≤ argument world 164 := by
  by_contra hlate
  have hfail := not_success_of_fails hrun fun s start =>
    execute_fails_when_expired o s (by
      rw [start.argument, start.blockTimestamp]
      exact Nat.lt_of_not_ge hlate)
  simp [hfail] at hok

/-- A successful `execute` found a threshold stored for the Safe. -/
theorem execute_configured (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result)
    (hok : result.success = true) :
    storedThreshold o world (argument world 4) ≠ 0 := by
  intro hnone
  have hfail := not_success_of_fails hrun fun s start =>
    execute_fails_when_unconfigured o s (by
      rw [start.argument, start.storedThreshold]
      exact hnone)
  simp [hfail] at hok

/-- When no static call the environment answers returns `true`, `execute`
does not succeed: without a verifier that says yes, nothing is executed. -/
theorem execute_needs_approval (o : DenoteOracle) (world : Verity.ContractState)
    (bindings : Denote.Env) (calls : ByteCallEnvironment) (immutables : String → Uint256)
    (result : Transactions.FrameResult)
    (hnever : NeverApproves calls.adversary)
    (hrun : callFrame o world bindings executeCode calls immutables = .ok result) :
    result.success = false :=
  not_success_of_fails hrun fun s start =>
    execute_fails_without_approval o s (by
      rw [start.environment]
      exact hnever)

end PQSafe
