import PQSafe.Checks

/-!
# `execute`, cut at its checks

The body of `execute` is cut at each check proved in `Checks.lean`. The cuts
are checked by `rfl` against the imported model, so a change to the Solidity
that moves or alters a check breaks the build here.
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

/-- `execute(safe, to, value, data, operation, deadline, signatures)`. -/
def executeCode := bodyAt 8

theorem executeCode_eq : functionBody pqsafe.model "execute" = executeCode := by
  simp [functionBody, executeCode, bodyAt, pqsafe.model]

/-! ## The deadline and the threshold -/

theorem execute_deadline_parts : executeCode =
    executeCode.take 17 ++ (.letVar "_verity_slice_tmp_9" (.calldataload (.literal 164)) ::
      ((executeCode.drop 18).take 10 ++
        (expiredCode "_verity_slice_tmp_9" "_verity_slice_tmp_10" ++ executeCode.drop 30))) := by
  rfl

theorem execute_configured_parts : executeCode =
    executeCode.take 2 ++ (.letVar "_verity_slice_tmp_5" (.calldataload (.literal 4)) ::
      ((executeCode.drop 3).take 27 ++
        (configuredCode "_verity_slice_tmp_5" "_verity_slice_tmp_11" ++ executeCode.drop 32))) := by
  rfl

/-- `execute` reverts after its deadline. -/
theorem execute_fails_when_expired (o : DenoteOracle) (s : DenoteState)
    (h : calldataWord s 164 < s.world.blockTimestamp.val) :
    Fails (execStmtList o fields s executeCode) := by
  rw [execute_deadline_parts]
  exact expired_fails o s _ _ _ _ _ 164 (by decide) (by decide) (by decide) h

/-- `execute` reverts when the Safe has no threshold. -/
theorem execute_fails_when_unconfigured (o : DenoteOracle) (s : DenoteState)
    (h : storedThreshold o s.world (calldataWord s 4) = 0) :
    Fails (execStmtList o fields s executeCode) := by
  rw [execute_configured_parts]
  exact unconfigured_fails o s _ _ _ _ _ (by decide) (by decide) h

/-! ## The signature loop -/

/-- The body of `for (uint256 i = 0; i < count; ++i)`. -/
def loopCode : List Stmt :=
  match executeCode.drop 145 with
  | (.forEach _ _ body) :: _ => body
  | _ => []

/-- Decoding `signatures[i]` and testing its length. -/
def turnDecode := loopCode.take 15

/-- `_checkSignature(safe, i, digest, signatures[i]); ++approvals;` -/
def checkCode : List Stmt :=
  match loopCode.drop 15 with
  | (.ite _ yes _) :: _ => yes
  | _ => []

theorem loop_parts :
    loopCode = turnDecode ++ [.ite (.localVar "_verity_slice_tmp_69") checkCode []] := by rfl

theorem check_parts : checkCode =
    checkCode.take 14 ++
      (.ecm (Compiler.ECM.SolidityExtCodeHash.module "_verity_slice_tmp_77") [.localVar "verifier"] ::
        ((checkCode.drop 15).take 66 ++
          (.ecm (Compiler.ECM.SolidityStaticCall.bytesBoolModule "_verity_slice_tmp_82" 38458136)
              [.localVar "_verity_slice_tmp_81", .localVar "_verity_slice_tmp_118",
                .localVar "_verity_slice_tmp_117"] ::
            (rejectedCode "_verity_slice_tmp_82" "_verity_slice_tmp_119" ++ checkCode.drop 84)))) := by
  rfl

theorem execute_approval_parts : executeCode =
    executeCode.take 2 ++ (.letVar "_verity_slice_tmp_5" (.calldataload (.literal 4)) ::
      ((executeCode.drop 3).take 140 ++ (.letVar "approvals" (.literal 0) ::
        ((executeCode.drop 144).take 1 ++
          (.forEach "i" (.localVar "_verity_slice_tmp_122") loopCode ::
            (belowCode "_verity_slice_tmp_5" "_verity_slice_tmp_123" ++ executeCode.drop 148)))))) := by
  rfl

/-- Checking a signature reverts when the environment never approves. -/
theorem check_fails (o : DenoteOracle) (t : DenoteState)
    (hnever : NeverApproves t.byteCallAdversary) :
    Fails (execStmtList o fields t checkCode) := by
  rw [check_parts]
  exact signature_check_fails o t _ _ _ _ _ _ _ "_verity_slice_tmp_77" "_verity_slice_tmp_82"
    "_verity_slice_tmp_119" 38458136 (by decide) (by decide) rfl rfl hnever

/-- `execute` reverts when no static call returns `true`. -/
theorem execute_fails_without_approval (o : DenoteOracle) (s : DenoteState)
    (hnever : NeverApproves s.byteCallAdversary) :
    Fails (execStmtList o fields s executeCode) := by
  by_cases hthreshold : storedThreshold o s.world (calldataWord s 4) = 0
  · exact execute_fails_when_unconfigured o s hthreshold
  rw [execute_approval_parts]
  apply fails_after_quiet o fields s [] _ _ (by decide)
  intro t1 q1
  apply fails_after_let
  intro safe hsafe
  have esafe := read_argument o fields q1 4 safe (by decide) hsafe
  apply fails_after_quiet o fields _ ["_verity_slice_tmp_5"] _ _ (by decide)
  intro t2 q2
  apply fails_after_let
  intro initial hzero
  have ezero : initial = 0 := by
    simp [evalExpr] at hzero
    rw [← hzero]
    decide
  apply fails_after_quiet o fields _ ["_verity_slice_tmp_5", "approvals"] _ _ (by decide)
  intro t3 q3
  have hnever3 : NeverApproves t3.byteCallAdversary := by
    rw [q3.adversary]
    show NeverApproves t2.byteCallAdversary
    rw [q2.adversary]
    show NeverApproves t1.byteCallAdversary
    rw [q1.adversary]
    exact hnever
  apply fails_after_stmt o fields t3 ["_verity_slice_tmp_5", "approvals"]
  · exact forEach_quiet_of o fields t3 (fun st => NeverApproves st.byteCallAdversary) _ "i" _ _
      (by decide) (fun a b ha hq => by rw [hq.adversary]; exact ha) hnever3
      (fun st hst => by
        rw [loop_parts]
        exact signature_turn_quiet o _ _ _ _ (by decide) (check_fails o) st hst)
  intro t4 q4
  have happrovals : lookupValue t4.bindings "approvals" = 0 := by
    rw [q4.lookup (by simp), q3.lookup (by simp), ezero]
    exact lookup_bind_same _ _ _
  have hsafe4 : lookupValue t4.bindings "_verity_slice_tmp_5" = calldataWord s 4 := by
    rw [q4.lookup (by simp), q3.lookup (by simp)]
    show lookupValue (bindValue t2.bindings _ _) _ = _
    rw [lookup_bind_other _ _ _ _ (by decide), q2.lookup (by simp), esafe]
    exact lookup_bind_same _ _ _
  have hworld : MemoryOnly s.world t4.world :=
    ((q1.world.trans q2.world).trans q3.world).trans q4.world
  apply below_fails o t4 _ _ _ happrovals
  rw [hsafe4, storedThreshold_memoryOnly o hworld]
  exact hthreshold

end PQSafe
