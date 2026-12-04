import PQSafe.Import
import PQSafe.Calls

/-!
# The checks of `PQSafeModule.execute`

Each check is a top-level statement of the imported body:

    let flag := <condition>
    if flag { revert Error() }

preceded by ABI decoding and hashing, which `Frames.lean` shows to be quiet.
The lemmas here state, for each check, that the code reverts when the
condition holds in the state the call started from.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000

abbrev fields := pqsafe.model.fields

/-- The calldata word at byte `offset`, as the model reads it. -/
def calldataWord (s : DenoteState) (offset : Nat) : Nat :=
  calldataloadWord s.selector s.world.calldata offset

/-- `threshold[safe]` in `world`, read as the model reads it. -/
def storedThreshold (o : DenoteOracle) (world : Verity.ContractState) (safe : Nat) : Nat :=
  readMember o pqsafe.model world "threshold" [safe] "__solidity_value"

theorem storedThreshold_memoryOnly (o : DenoteOracle) {a b : Verity.ContractState}
    (h : MemoryOnly a b) (safe : Nat) :
    storedThreshold o b safe = storedThreshold o a safe := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

/-- The model's read of `field[a].member`, with the key in the local `a`, is
`readMember` at its value. -/
theorem evalExpr_structMember_local (oracle : DenoteOracle) (model : CompilationModel)
    (state : DenoteState) (field a member : String)
    (h : (findFieldWithResolvedSlot model.fields field).isSome ∧
      (findMember model field member).isSome) :
    evalExpr oracle model.fields state (.structMember field (.localVar a) member) =
      some (readMember oracle model state.world field [lookupValue state.bindings a] member) := by
  obtain ⟨hf, hm⟩ := h
  unfold findMember at hm
  simp only [readMember, evalExpr, bind, Option.bind]
  cases hfs : findFieldWithResolvedSlot model.fields field with
  | none => simp [hfs] at hf
  | some fs =>
    cases hms : findStructMembers model.fields field with
    | none => simp [hms] at hm
    | some ms =>
      cases hmm : findStructMember ms member with
      | none => simp [hms, hmm] at hm
      | some m =>
        simp only [hmm, lookupValue]
        cases m.packed <;> simp

theorem read_threshold (o : DenoteOracle) (t : DenoteState) (safe : String) :
    evalExpr o fields t (.structMember "threshold" (.localVar safe) "__solidity_value") =
      some (storedThreshold o t.world (lookupValue t.bindings safe)) :=
  evalExpr_structMember_local o pqsafe.model t "threshold" safe "__solidity_value"
    ⟨by decide, by decide⟩

theorem evalExpr_eq (o : DenoteOracle) (fs : List Field) (s : DenoteState) (a b : Expr) :
    evalExpr o fs s (.eq a b) =
      (evalExpr o fs s a).bind fun lhs =>
        (evalExpr o fs s b).bind fun rhs => some (boolWord (decide (lhs = rhs))) := by
  simp only [evalExpr, bind, Option.bind, pure]

theorem evalExpr_lt (o : DenoteOracle) (fs : List Field) (s : DenoteState) (a b : Expr) :
    evalExpr o fs s (.lt a b) =
      (evalExpr o fs s a).bind fun lhs =>
        (evalExpr o fs s b).bind fun rhs => some (boolWord (decide (lhs < rhs))) := by
  simp only [evalExpr, bind, Option.bind, pure]

/-- `if (flag) revert Error();` reverts when `flag` is set. -/
theorem fails_of_guard (o : DenoteOracle) (fs : List Field) (t : DenoteState)
    (flag name : String) (rest : List Stmt) (h : lookupValue t.bindings flag ≠ 0) :
    Fails (execStmtList o fs t
      (.ite (.localVar flag) [.requireError (.literal 0) name []] [] :: rest)) := by
  have hz : wordNormalize 0 = 0 := by decide
  simp [execStmtList, execStmt, evalExpr, evalExprList, h, hz]
  cases customErrorBytes o t.errors name [] <;> simp [Fails]

/-- A calldata argument read by quiet code is the word the call started with. -/
theorem read_argument (o : DenoteOracle) (fs : List Field) {keys : List String}
    {s t : DenoteState} (q : Quiet keys s t) (offset v : Nat)
    (hoff : wordNormalize offset = offset)
    (hv : evalExpr o fs t (.calldataload (.literal offset)) = some v) :
    v = calldataWord s offset := by
  simp [evalExpr, hoff] at hv
  rw [← hv, q.selector, q.world.calldata]
  rfl

/-! ## `Expired` -/

/-- `if (block.timestamp > deadline) revert Expired();` -/
def expiredCode (deadline flag : String) : List Stmt :=
  [.letVar flag (.gt .blockTimestamp (.localVar deadline)),
    .ite (.localVar flag) [.requireError (.literal 0) "Expired" []] []]

/-- A body that reads its deadline from calldata, runs quiet code, then checks
the deadline: it reverts when the block time is past the deadline. -/
theorem expired_fails (o : DenoteOracle) (s : DenoteState) (pre mid rest : List Stmt)
    (deadline flag : String) (offset : Nat) (hoff : wordNormalize offset = offset)
    (hpre : quietList [] pre = true) (hmid : quietList [deadline] mid = true)
    (hlate : calldataWord s offset < s.world.blockTimestamp.val) :
    Fails (execStmtList o fields s
      (pre ++ (.letVar deadline (.calldataload (.literal offset)) ::
        (mid ++ (expiredCode deadline flag ++ rest))))) := by
  apply fails_after_quiet o fields s [] _ _ hpre
  intro t1 q1
  apply fails_after_let
  intro v hv
  have ev := read_argument o fields q1 offset v hoff hv
  apply fails_after_quiet o fields _ [deadline] _ _ hmid
  intro t2 q2
  have hd : lookupValue t2.bindings deadline = calldataWord s offset := by
    rw [q2.lookup (by simp), ev]
    exact lookup_bind_same _ _ _
  have ht : t2.world.blockTimestamp = s.world.blockTimestamp := by
    rw [q2.world.blockTimestamp]
    exact q1.world.blockTimestamp
  apply fails_after_let
  intro late hlate'
  apply fails_of_guard
  simp [evalExpr, hd, ht, boolWord, hlate] at hlate'
  simp [lookup_bind_same, ← hlate']

/-! ## `NotConfigured` -/

/-- `if (threshold[safe] == 0) revert NotConfigured();` -/
def configuredCode (safe flag : String) : List Stmt :=
  [.letVar flag (.eq (.structMember "threshold" (.localVar safe) "__solidity_value") (.literal 0)),
    .ite (.localVar flag) [.requireError (.literal 0) "NotConfigured" []] []]

/-- A body that reads the Safe from calldata, runs quiet code, then checks the
threshold: it reverts when the Safe has no threshold. -/
theorem unconfigured_fails (o : DenoteOracle) (s : DenoteState) (pre mid rest : List Stmt)
    (safe flag : String) (hpre : quietList [] pre = true) (hmid : quietList [safe] mid = true)
    (hnone : storedThreshold o s.world (calldataWord s 4) = 0) :
    Fails (execStmtList o fields s
      (pre ++ (.letVar safe (.calldataload (.literal 4)) ::
        (mid ++ (configuredCode safe flag ++ rest))))) := by
  apply fails_after_quiet o fields s [] _ _ hpre
  intro t1 q1
  apply fails_after_let
  intro v hv
  have ev := read_argument o fields q1 4 v (by decide) hv
  apply fails_after_quiet o fields _ [safe] _ _ hmid
  intro t2 q2
  have hsafe : lookupValue t2.bindings safe = calldataWord s 4 := by
    rw [q2.lookup (by simp), ev]
    exact lookup_bind_same _ _ _
  have hworld : MemoryOnly s.world t2.world := q1.world.trans q2.world
  apply fails_after_let
  intro unset hunset
  apply fails_of_guard
  rw [evalExpr_eq, read_threshold, hsafe, storedThreshold_memoryOnly o hworld, hnone] at hunset
  have hz : wordNormalize 0 = 0 := by decide
  simp [evalExpr, boolWord, hz] at hunset
  simp [lookup_bind_same, ← hunset]

/-! ## `InvalidSignature` -/

/-- `if (!verifier.verify(...)) revert InvalidSignature();`, after the call. -/
def rejectedCode (result flag : String) : List Stmt :=
  [.letVar flag (.logicalNot (.localVar result)),
    .ite (.localVar flag) [.requireError (.literal 0) "InvalidSignature" []] []]

theorem rejected_fails (o : DenoteOracle) (t : DenoteState) (result flag : String)
    (rest : List Stmt) (h : lookupValue t.bindings result = 0) :
    Fails (execStmtList o fields t (rejectedCode result flag ++ rest)) := by
  apply fails_after_let
  intro rejected hrejected
  apply fails_of_guard
  simp [evalExpr, h, boolWord] at hrejected
  simp [lookup_bind_same, ← hrejected]

/-- Checking one signature: quiet code, `verifier.codehash`, quiet code, the
static call to `verifier.verify`, and the check of its result. It reverts when
the environment never approves. -/
theorem signature_check_fails (o : DenoteOracle) (t : DenoteState)
    (pre mid rest : List Stmt) (hashModule callModule : Compiler.ECM.ExternalCallModule)
    (hashArgs callArgs : List Expr) (hash result flag : String) (selector : Nat)
    (hpre : quietList [] pre = true) (hmid : quietList [] mid = true)
    (hhash : hashModule.byteTransport = some (.extCodeHash hash))
    (hcall : callModule.byteTransport = some (.staticBytesBool result selector))
    (hnever : NeverApproves t.byteCallAdversary) :
    Fails (execStmtList o fields t
      (pre ++ (.ecm hashModule hashArgs ::
        (mid ++ (.ecm callModule callArgs :: (rejectedCode result flag ++ rest)))))) := by
  apply fails_after_quiet o fields t [] _ _ hpre
  intro t1 q1
  apply fails_after_codehash o fields t1 hashModule hash hashArgs _ hhash
  intro t2 h2
  apply fails_after_quiet o fields t2 [] _ _ hmid
  intro t3 q3
  have hnever3 : NeverApproves t3.byteCallAdversary := by
    rw [q3.adversary, h2, q1.adversary]
    exact hnever
  apply fails_after_static o fields t3 callModule result selector callArgs _ hcall hnever3
  intro t4 h4
  exact rejected_fails o t4 result flag rest h4

/-- One turn of the signature loop: quiet decoding, then the signature check
when the entry is not empty. When the environment never approves it reverts or
leaves the locals in `keys` alone. -/
theorem signature_turn_quiet (o : DenoteOracle) (keys : List String) (pre check : List Stmt)
    (present : String) (hpre : quietList keys pre = true)
    (hcheck : ∀ t, NeverApproves t.byteCallAdversary → Fails (execStmtList o fields t check))
    (st : DenoteState) (hst : NeverApproves st.byteCallAdversary) :
    QuietOutcome keys st
      (execStmtList o fields st (pre ++ [.ite (.localVar present) check []])) := by
  rw [exec_append]
  have hq := list_quiet o fields st pre keys hpre
  cases he : execStmtList o fields st pre with
  | «continue» t =>
    rw [he] at hq
    simp only [exec_singleton, execStmt, evalExpr]
    split
    · exact QuietOutcome.of_fails (hcheck t (by rw [hq.adversary]; exact hst))
    · simpa [execStmtList, QuietOutcome] using hq
  | stop t => rw [he] at hq; exact hq.elim
  | «return» v t => rw [he] at hq; exact hq.elim
  | revert => trivial
  | revertWithData data => trivial

/-! ## `BelowThreshold` -/

/-- `if (approvals < threshold[safe]) revert BelowThreshold();` -/
def belowCode (safe flag : String) : List Stmt :=
  [.letVar flag
      (.lt (.localVar "approvals") (.structMember "threshold" (.localVar safe) "__solidity_value")),
    .ite (.localVar flag) [.requireError (.literal 0) "BelowThreshold" []] []]

/-- With no approvals and a threshold, the threshold check reverts. -/
theorem below_fails (o : DenoteOracle) (t : DenoteState) (safe flag : String) (rest : List Stmt)
    (hnone : lookupValue t.bindings "approvals" = 0)
    (hthreshold : storedThreshold o t.world (lookupValue t.bindings safe) ≠ 0) :
    Fails (execStmtList o fields t (belowCode safe flag ++ rest)) := by
  apply fails_after_let
  intro below hbelow
  apply fails_of_guard
  have hpos : 0 < storedThreshold o t.world (lookupValue t.bindings safe) :=
    Nat.pos_of_ne_zero hthreshold
  rw [evalExpr_lt, read_threshold] at hbelow
  simp [evalExpr, hnone, boolWord, hpos] at hbelow
  simp [lookup_bind_same, ← hbelow]

end PQSafe
