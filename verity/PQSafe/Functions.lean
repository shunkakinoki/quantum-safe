import PQSafe.Checks

/-!
# The three signed entry points

`execute`, `rotateKey` and `executeRecovery`, each cut at the checks proved in
`Checks.lean`. The cuts are checked by `rfl` against the imported model, so a
change to the Solidity that moves a check breaks the build here.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000

/-- The body of the function at position `index` of the imported contract. -/
def bodyAt (index : Nat) : List Stmt :=
  match pqsafe.model.functions.drop index with
  | fn :: _ => fn.body
  | [] => []

def executeCode := bodyAt 7
def rotateKeyCode := bodyAt 8
def executeRecoveryCode := bodyAt 9

theorem executeCode_eq : functionBody pqsafe.model "execute" = executeCode := by
  simp [functionBody, executeCode, bodyAt, pqsafe.model]

theorem rotateKeyCode_eq : functionBody pqsafe.model "rotateKey" = rotateKeyCode := by
  simp [functionBody, rotateKeyCode, bodyAt, pqsafe.model]

theorem executeRecoveryCode_eq :
    functionBody pqsafe.model "executeRecovery" = executeRecoveryCode := by
  simp [functionBody, executeRecoveryCode, bodyAt, pqsafe.model]

/-! ## `execute(safe, to, value, data, deadline, signature)` -/

theorem execute_target_parts : executeCode =
    executeCode.take 2 ++ (.letVar "_verity_slice_tmp_8" (.calldataload (.literal 4)) ::
      ((executeCode.drop 3).take 1 ++
        (.letVar "_verity_slice_tmp_9" (.calldataload (.literal 36)) ::
          ((executeCode.drop 5).take 20 ++ (targetCode ++ executeCode.drop 30))))) := by rfl

theorem execute_deadline_parts : executeCode =
    executeCode.take 15 ++ (.letVar "_verity_slice_tmp_11" (.calldataload (.literal 132)) ::
      ((executeCode.drop 16).take 113 ++
        (expiredCode "_verity_slice_tmp_11" "_verity_slice_tmp_60" ++ executeCode.drop 131))) := by
  rfl

theorem execute_configured_parts : executeCode =
    executeCode.take 2 ++ (.letVar "_verity_slice_tmp_8" (.calldataload (.literal 4)) ::
      ((executeCode.drop 3).take 128 ++
        (configuredCode "_verity_slice_tmp_8" "_verity_slice_tmp_61" 0 ++
          executeCode.drop 134))) := by rfl

/-- `execute` reverts when `to` is the Safe or the module. -/
theorem execute_fails_on_forbidden_target (o : DenoteOracle) (s : DenoteState)
    (h : addressBits (calldataWord s 36) = addressBits (calldataWord s 4) ∨
        addressBits (calldataWord s 36) = addressBits s.world.thisAddress.val) :
    Fails (execStmtList o fields s executeCode) := by
  rw [execute_target_parts]
  exact forbidden_target_fails o s _ _ _ _ (by decide) (by decide) (by decide) h

/-- `execute` reverts after its deadline. -/
theorem execute_fails_when_expired (o : DenoteOracle) (s : DenoteState)
    (h : calldataWord s 132 < s.world.blockTimestamp.val) :
    Fails (execStmtList o fields s executeCode) := by
  rw [execute_deadline_parts]
  exact expired_fails o s _ _ _ _ _ 132 (by decide) (by decide) (by decide) h

/-- `execute` reverts when the Safe has no daily key. -/
theorem execute_fails_when_unconfigured (o : DenoteOracle) (s : DenoteState)
    (h : storedVerifier o s.world (calldataWord s 4) 0 = 0) :
    Fails (execStmtList o fields s executeCode) := by
  rw [execute_configured_parts]
  exact unconfigured_fails o s _ _ _ _ _ 0 (by decide) (by decide) (by decide) h

/-! ## `rotateKey(safe, role, newKey, deadline, signature)` -/

theorem rotateKey_deadline_parts : rotateKeyCode =
    rotateKeyCode.take 9 ++ (.letVar "_verity_slice_tmp_7" (.calldataload (.literal 100)) ::
      ((rotateKeyCode.drop 10).take 116 ++
        (expiredCode "_verity_slice_tmp_7" "_verity_slice_tmp_56" ++ rotateKeyCode.drop 128))) := by
  rfl

theorem rotateKey_configured_parts : rotateKeyCode =
    rotateKeyCode.take 2 ++ (.letVar "_verity_slice_tmp_5" (.calldataload (.literal 4)) ::
      ((rotateKeyCode.drop 3).take 125 ++
        (configuredCode "_verity_slice_tmp_5" "_verity_slice_tmp_57" 1 ++
          rotateKeyCode.drop 131))) := by rfl

/-- `rotateKey` reverts after its deadline. -/
theorem rotateKey_fails_when_expired (o : DenoteOracle) (s : DenoteState)
    (h : calldataWord s 100 < s.world.blockTimestamp.val) :
    Fails (execStmtList o fields s rotateKeyCode) := by
  rw [rotateKey_deadline_parts]
  exact expired_fails o s _ _ _ _ _ 100 (by decide) (by decide) (by decide) h

/-- `rotateKey` reverts when the Safe has no recovery key. -/
theorem rotateKey_fails_when_unconfigured (o : DenoteOracle) (s : DenoteState)
    (h : storedVerifier o s.world (calldataWord s 4) 1 = 0) :
    Fails (execStmtList o fields s rotateKeyCode) := by
  rw [rotateKey_configured_parts]
  exact unconfigured_fails o s _ _ _ _ _ 1 (by decide) (by decide) (by decide) h

/-! ## `executeRecovery(safe, to, value, data, operation, deadline, signature)` -/

theorem executeRecovery_deadline_parts : executeRecoveryCode =
    executeRecoveryCode.take 17 ++
      (.letVar "_verity_slice_tmp_12" (.calldataload (.literal 164)) ::
        ((executeRecoveryCode.drop 18).take 110 ++
          (expiredCode "_verity_slice_tmp_12" "_verity_slice_tmp_58" ++
            executeRecoveryCode.drop 130))) := by rfl

theorem executeRecovery_configured_parts : executeRecoveryCode =
    executeRecoveryCode.take 2 ++
      (.letVar "_verity_slice_tmp_8" (.calldataload (.literal 4)) ::
        ((executeRecoveryCode.drop 3).take 127 ++
          (configuredCode "_verity_slice_tmp_8" "_verity_slice_tmp_59" 1 ++
            executeRecoveryCode.drop 133))) := by rfl

/-- `executeRecovery` reverts after its deadline. -/
theorem executeRecovery_fails_when_expired (o : DenoteOracle) (s : DenoteState)
    (h : calldataWord s 164 < s.world.blockTimestamp.val) :
    Fails (execStmtList o fields s executeRecoveryCode) := by
  rw [executeRecovery_deadline_parts]
  exact expired_fails o s _ _ _ _ _ 164 (by decide) (by decide) (by decide) h

/-- `executeRecovery` reverts when the Safe has no recovery key. -/
theorem executeRecovery_fails_when_unconfigured (o : DenoteOracle) (s : DenoteState)
    (h : storedVerifier o s.world (calldataWord s 4) 1 = 0) :
    Fails (execStmtList o fields s executeRecoveryCode) := by
  rw [executeRecovery_configured_parts]
  exact unconfigured_fails o s _ _ _ _ _ 1 (by decide) (by decide) (by decide) h

end PQSafe
