import PQSafe.Frames

/-!
# External calls

What the two external calls made while checking a signature can do to the
frame: `verifier.codehash` and the static call `verifier.verify(...)`.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

/-- The environment that answers external calls. -/
abbrev Environment := Option (ByteExternalCall.Adversary Verity.ContractState Verity.StorageKey)

/-- No static call the environment answers returns `true`: every answer is a
failed call, malformed return data, or `false`. -/
def NeverApproves (environment : Environment) : Prop :=
  ∀ adversary, environment = some adversary →
    ∀ (request : ByteExternalCall.Request) (world : Verity.ContractState)
      (observed : ByteExternalCall.Observation Verity.ContractState Verity.StorageKey) (word : Nat),
      request.kind = .staticcall →
      ByteExternalCall.executeChecked adversary request world = .ok observed →
      classifyStaticBoolCall observed.success observed.returndata = .decoded word → word = 0

/-- `account.codehash` binds its result and changes nothing else. -/
theorem codehash_step (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (mod : Compiler.ECM.ExternalCallModule) (result : String) (args : List Expr)
    (hmod : mod.byteTransport = some (.extCodeHash result)) :
    match execStmt o fs s (.ecm mod args) with
    | .continue t => t.byteCallAdversary = s.byteCallAdversary
    | .revert | .revertWithData _ => True
    | _ => False := by
  simp only [execStmt, hmod]
  cases h : executeByteExtCodeHash o fs s mod result args with
  | error e => trivial
  | ok outcome =>
    unfold executeByteExtCodeHash at h
    simp only [bind, Except.bind, pure, Except.pure] at h
    split at h
    · split at h
      · cases h
        rfl
      · cases h
    · cases h

/-- The request prepared for `verifier.verify(...)` is a static call. -/
theorem prepared_static (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (result : String) (selector : Nat) (args : List Expr) (preparation : ByteStaticPreparation)
    (h : prepareByteStaticBytesCall o fs s result selector args = .ok preparation) :
    preparation.request.kind = .staticcall := by
  unfold prepareByteStaticBytesCall at h
  simp only [bind, Except.bind, pure, Except.pure] at h
  repeat' split at h
  all_goals first
    | (cases h; rfl)
    | cases h

/-- The static call to a verifier binds `false` to its result, or the frame
reverts, when the environment never approves. -/
theorem static_step (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (mod : Compiler.ECM.ExternalCallModule) (result : String) (selector : Nat) (args : List Expr)
    (hmod : mod.byteTransport = some (.staticBytesBool result selector))
    (hnever : NeverApproves s.byteCallAdversary) :
    match execStmt o fs s (.ecm mod args) with
    | .continue t => lookupValue t.bindings result = 0
    | .revert | .revertWithData _ => True
    | _ => False := by
  simp only [execStmt, hmod]
  cases h : executeByteStaticBytesBoolCall o fs s mod result selector args with
  | error e => trivial
  | ok outcome =>
    unfold executeByteStaticBytesBoolCall at h
    simp only [bind, Except.bind, pure, Except.pure] at h
    split at h
    · split at h
      · rename_i adversary hadversary
        split at h
        · cases h
        · rename_i preparation hprepared
          split at h
          · cases h
          · rename_i observed hobserved
            split at h
            · cases h
              trivial
            · cases h
              trivial
            · rename_i word hword
              cases h
              have hzero := hnever adversary hadversary preparation.request preparation.frame.world
                observed word (prepared_static o fs s result selector args preparation hprepared)
                hobserved hword
              subst hzero
              exact lookup_bind_same _ _ _
      · cases h
    · cases h

/-- `account.codehash` followed by code that fails whatever hash it read. -/
theorem fails_after_codehash (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (mod : Compiler.ECM.ExternalCallModule) (result : String) (args : List Expr)
    (rest : List Stmt) (hmod : mod.byteTransport = some (.extCodeHash result))
    (h : ∀ t, t.byteCallAdversary = s.byteCallAdversary → Fails (execStmtList o fs t rest)) :
    Fails (execStmtList o fs s (.ecm mod args :: rest)) := by
  have hstep := codehash_step o fs s mod result args hmod
  simp only [execStmtList]
  cases he : execStmt o fs s (.ecm mod args) with
  | «continue» t => rw [he] at hstep; exact h t hstep
  | stop t => rw [he] at hstep; exact hstep.elim
  | «return» v t => rw [he] at hstep; exact hstep.elim
  | revert => exact .inl rfl
  | revertWithData data => exact .inr ⟨data, rfl⟩

/-- A static call that the environment never approves, followed by code that
fails when the call returned `false`. -/
theorem fails_after_static (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (mod : Compiler.ECM.ExternalCallModule) (result : String) (selector : Nat) (args : List Expr)
    (rest : List Stmt) (hmod : mod.byteTransport = some (.staticBytesBool result selector))
    (hnever : NeverApproves s.byteCallAdversary)
    (h : ∀ t, lookupValue t.bindings result = 0 → Fails (execStmtList o fs t rest)) :
    Fails (execStmtList o fs s (.ecm mod args :: rest)) := by
  have hstep := static_step o fs s mod result selector args hmod hnever
  simp only [execStmtList]
  cases he : execStmt o fs s (.ecm mod args) with
  | «continue» t => rw [he] at hstep; exact h t hstep
  | stop t => rw [he] at hstep; exact hstep.elim
  | «return» v t => rw [he] at hstep; exact hstep.elim
  | revert => exact .inl rfl
  | revertWithData data => exact .inr ⟨data, rfl⟩

/-- The same two steps for any property of outcomes that every revert has. -/
theorem holds_after_codehash (Q : StmtOutcome → Prop) (hQ : HoldsOnRevert Q) (o : DenoteOracle)
    (fs : List Field) (s : DenoteState) (mod : Compiler.ECM.ExternalCallModule) (result : String)
    (args : List Expr) (rest : List Stmt) (hmod : mod.byteTransport = some (.extCodeHash result))
    (h : ∀ t, t.byteCallAdversary = s.byteCallAdversary → Q (execStmtList o fs t rest)) :
    Q (execStmtList o fs s (.ecm mod args :: rest)) := by
  have hstep := codehash_step o fs s mod result args hmod
  simp only [execStmtList]
  cases he : execStmt o fs s (.ecm mod args) with
  | «continue» t => rw [he] at hstep; exact h t hstep
  | stop t => rw [he] at hstep; exact hstep.elim
  | «return» v t => rw [he] at hstep; exact hstep.elim
  | revert => exact hQ.1
  | revertWithData data => exact hQ.2 data

theorem holds_after_static (Q : StmtOutcome → Prop) (hQ : HoldsOnRevert Q) (o : DenoteOracle)
    (fs : List Field) (s : DenoteState) (mod : Compiler.ECM.ExternalCallModule) (result : String)
    (selector : Nat) (args : List Expr) (rest : List Stmt)
    (hmod : mod.byteTransport = some (.staticBytesBool result selector))
    (hnever : NeverApproves s.byteCallAdversary)
    (h : ∀ t, lookupValue t.bindings result = 0 → Q (execStmtList o fs t rest)) :
    Q (execStmtList o fs s (.ecm mod args :: rest)) := by
  have hstep := static_step o fs s mod result selector args hmod hnever
  simp only [execStmtList]
  cases he : execStmt o fs s (.ecm mod args) with
  | «continue» t => rw [he] at hstep; exact h t hstep
  | stop t => rw [he] at hstep; exact hstep.elim
  | «return» v t => rw [he] at hstep; exact hstep.elim
  | revert => exact hQ.1
  | revertWithData data => exact hQ.2 data

end PQSafe
