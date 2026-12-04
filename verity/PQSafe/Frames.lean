import Compiler.SolidityImport.Proofs
import Compiler.SolidityImport.Transactions

/-!
# Frames for memory-only code

Most of an imported function body is ABI decoding and hashing: it binds
locals, writes memory, loops over such writes, and reverts when a check
fails. `quietList` recognises that code syntactically and `list_quiet` proves
what it cannot do: it leaves storage, calldata and the transaction environment
alone, and it does not rebind a protected local.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

/-- `b` is `a` with other memory contents. -/
def MemoryOnly (a b : Verity.ContractState) : Prop :=
  ∃ memory byteMemory, b = { a with memory := memory, byteMemory := byteMemory }

theorem MemoryOnly.refl (a : Verity.ContractState) : MemoryOnly a a :=
  ⟨a.memory, a.byteMemory, rfl⟩

theorem MemoryOnly.trans {a b c : Verity.ContractState}
    (hab : MemoryOnly a b) (hbc : MemoryOnly b c) : MemoryOnly a c := by
  obtain ⟨m, bm, rfl⟩ := hab
  obtain ⟨m', bm', rfl⟩ := hbc
  exact ⟨m', bm', rfl⟩

theorem memoryOnly_write (w : Verity.ContractState) (offset : Nat) (value : Uint256) :
    MemoryOnly w (w.writePhysicalMemoryValue offset value) := by
  cases w
  exact ⟨_, _, rfl⟩

/-- `t` is `s` after binding locals and writing memory; the locals in `keys`
kept their value. -/
def Quiet (keys : List String) (s t : DenoteState) : Prop :=
  ∃ world bindings, t = { s with world := world, bindings := bindings } ∧
    MemoryOnly s.world world ∧
    ∀ k ∈ keys, lookupValue bindings k = lookupValue s.bindings k

theorem Quiet.refl (keys : List String) (s : DenoteState) : Quiet keys s s :=
  ⟨s.world, s.bindings, rfl, MemoryOnly.refl _, fun _ _ => rfl⟩

theorem Quiet.trans {keys : List String} {s t u : DenoteState}
    (hst : Quiet keys s t) (htu : Quiet keys t u) : Quiet keys s u := by
  obtain ⟨w, b, rfl, hw, hb⟩ := hst
  obtain ⟨w', b', rfl, hw', hb'⟩ := htu
  exact ⟨w', b', rfl, hw.trans hw', fun k hk => (hb' k hk).trans (hb k hk)⟩

theorem Quiet.bind (keys : List String) (s : DenoteState) (name : String) (v : Nat)
    (h : keys.contains name = false) :
    Quiet keys s { s with bindings := bindValue s.bindings name v } := by
  refine ⟨s.world, _, rfl, MemoryOnly.refl _, fun k hk => lookup_bind_other _ _ _ _ ?_⟩
  rintro rfl
  simp [hk] at h

theorem Quiet.world {keys : List String} {s t : DenoteState} (h : Quiet keys s t) :
    MemoryOnly s.world t.world := by
  obtain ⟨w, b, rfl, hw, -⟩ := h
  exact hw

theorem Quiet.lookup {keys : List String} {s t : DenoteState} (h : Quiet keys s t)
    {k : String} (hk : k ∈ keys) : lookupValue t.bindings k = lookupValue s.bindings k := by
  obtain ⟨w, b, rfl, -, hb⟩ := h
  exact hb k hk

theorem Quiet.selector {keys : List String} {s t : DenoteState} (h : Quiet keys s t) :
    t.selector = s.selector := by
  obtain ⟨w, b, rfl, -, -⟩ := h
  rfl

theorem Quiet.errors {keys : List String} {s t : DenoteState} (h : Quiet keys s t) :
    t.errors = s.errors := by
  obtain ⟨w, b, rfl, -, -⟩ := h
  rfl

theorem Quiet.adversary {keys : List String} {s t : DenoteState} (h : Quiet keys s t) :
    t.byteCallAdversary = s.byteCallAdversary := by
  obtain ⟨w, b, rfl, -, -⟩ := h
  rfl

theorem MemoryOnly.calldata {a b : Verity.ContractState} (h : MemoryOnly a b) :
    b.calldata = a.calldata := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

theorem MemoryOnly.thisAddress {a b : Verity.ContractState} (h : MemoryOnly a b) :
    b.thisAddress = a.thisAddress := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

theorem MemoryOnly.blockTimestamp {a b : Verity.ContractState} (h : MemoryOnly a b) :
    b.blockTimestamp = a.blockTimestamp := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

theorem MemoryOnly.storageWords {a b : Verity.ContractState} (h : MemoryOnly a b) :
    b.storageWords = a.storageWords := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

/-- What quiet code may end in: it falls through to a quiet successor, or it
reverts. It never stops or returns. -/
def QuietOutcome (keys : List String) (s : DenoteState) : StmtOutcome → Prop
  | .continue t => Quiet keys s t
  | .revert | .revertWithData _ => True
  | _ => False

theorem QuietOutcome.after {keys : List String} {s t : DenoteState} {out : StmtOutcome}
    (hst : Quiet keys s t) (h : QuietOutcome keys t out) : QuietOutcome keys s out := by
  cases out <;> simp_all [QuietOutcome]
  exact hst.trans h

mutual
/-- Statements that bind a local outside `keys`, write memory, loop over such
statements, or revert. -/
def quietStmt (keys : List String) : Stmt → Bool
  | .letVar name _ => !keys.contains name
  | .assignVar name _ => !keys.contains name
  | .mstore _ _ => true
  | .revertEmpty => true
  | .panicCode _ => true
  | .requireError _ _ _ => true
  | .ite _ yes no => quietList keys yes && quietList keys no
  | .forEach name _ body => !keys.contains name && quietList keys body
  | _ => false
def quietList (keys : List String) : List Stmt → Bool
  | [] => true
  | s :: ss => quietStmt keys s && quietList keys ss
end

/-- A bounded loop over a quiet body is quiet. -/
theorem loop_quiet (keys : List String) (name : String) (hname : keys.contains name = false)
    (run : DenoteState → StmtOutcome) (hrun : ∀ st, QuietOutcome keys st (run st))
    (remaining index : Nat) (s : DenoteState) :
    QuietOutcome keys s (execForEachLoop name run s index remaining) := by
  induction remaining generalizing index s with
  | zero => simpa [execForEachLoop, QuietOutcome] using Quiet.refl keys s
  | succ remaining ih =>
    have hbody := hrun { s with bindings := bindValue s.bindings name (wordNormalize index) }
    have hbind := Quiet.bind keys s name (wordNormalize index) hname
    simp only [execForEachLoop]
    cases he : run { s with bindings := bindValue s.bindings name (wordNormalize index) } with
    | «continue» next =>
      rw [he] at hbody
      exact QuietOutcome.after (hbind.trans hbody) (ih (index + 1) next)
    | stop next => rw [he] at hbody; exact hbody.elim
    | «return» value next => rw [he] at hbody; exact hbody.elim
    | revert => trivial
    | revertWithData data => trivial

/-- A bounded loop whose body is quiet from every state where `P` holds, when
quiet steps keep `P`. -/
theorem loop_quiet_of (P : DenoteState → Prop) (keys : List String) (name : String)
    (hname : keys.contains name = false)
    (hP : ∀ s t, P s → Quiet keys s t → P t)
    (run : DenoteState → StmtOutcome) (hrun : ∀ st, P st → QuietOutcome keys st (run st))
    (remaining index : Nat) (s : DenoteState) (hs : P s) :
    QuietOutcome keys s (execForEachLoop name run s index remaining) := by
  induction remaining generalizing index s with
  | zero => simpa [execForEachLoop, QuietOutcome] using Quiet.refl keys s
  | succ remaining ih =>
    have hbind := Quiet.bind keys s name (wordNormalize index) hname
    have hloop := hP _ _ hs hbind
    have hbody := hrun _ hloop
    simp only [execForEachLoop]
    cases he : run { s with bindings := bindValue s.bindings name (wordNormalize index) } with
    | «continue» next =>
      rw [he] at hbody
      exact QuietOutcome.after (hbind.trans hbody) (ih (index + 1) next (hP _ _ hloop hbody))
    | stop next => rw [he] at hbody; exact hbody.elim
    | «return» value next => rw [he] at hbody; exact hbody.elim
    | revert => trivial
    | revertWithData data => trivial

/-- The `for` statement over such a body. -/
theorem forEach_quiet_of (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (P : DenoteState → Prop) (keys : List String) (name : String) (count : Expr)
    (body : List Stmt) (hname : keys.contains name = false)
    (hP : ∀ s t, P s → Quiet keys s t → P t) (hs : P s)
    (hbody : ∀ st, P st → QuietOutcome keys st (execStmtList o fs st body)) :
    QuietOutcome keys s (execStmt o fs s (.forEach name count body)) := by
  cases hc : evalExpr o fs s count with
  | none => simp [execStmt, hc, QuietOutcome]
  | some bound =>
    simp only [execStmt, hc]
    have hbind := Quiet.bind keys s name (wordNormalize 0) hname
    exact QuietOutcome.after hbind
      (loop_quiet_of P keys name hname hP _ hbody _ _ _ (hP _ _ hs hbind))

mutual
 theorem stmt_quiet (o : DenoteOracle) (fs : List Field) (s : DenoteState)
     (stmt : Stmt) (keys : List String) (h : quietStmt keys stmt = true) :
     QuietOutcome keys s (execStmt o fs s stmt) := by
   unfold quietStmt at h
   split at h
   · rename_i name e
     cases hv : evalExpr o fs s e <;> simp [execStmt, hv, QuietOutcome]
     exact Quiet.bind keys s name _ (by simpa using h)
   · rename_i name e
     cases hv : evalExpr o fs s e <;> simp [execStmt, hv, QuietOutcome]
     exact Quiet.bind keys s name _ (by simpa using h)
   · rename_i offset value
     cases ho : evalExpr o fs s offset <;> cases hv : evalExpr o fs s value <;>
       simp [execStmt, ho, hv, QuietOutcome]
     exact ⟨_, s.bindings, rfl, memoryOnly_write _ _ _, fun _ _ => rfl⟩
   · simp [execStmt, QuietOutcome]
   · rename_i code
     cases hv : evalExpr o fs s code <;> simp [execStmt, hv, QuietOutcome]
   · rename_i cond name args
     cases hc : evalExpr o fs s cond with
     | none => simp [execStmt, hc, QuietOutcome]
     | some resolved =>
       simp only [execStmt, hc]
       split
       · exact Quiet.refl keys s
       · cases ha : evalExprList o fs s args with
         | none => trivial
         | some values =>
           cases hb : customErrorBytes o s.errors name values <;> simp [hb, QuietOutcome]
   · rename_i cond yes no
     have hh := Bool.and_eq_true_iff.mp h
     cases hv : evalExpr o fs s cond
     · simp [execStmt, hv, QuietOutcome]
     · simp only [execStmt, hv]
       split
       · exact list_quiet o fs s yes keys hh.1
       · exact list_quiet o fs s no keys hh.2
   · rename_i name count body
     have hh := Bool.and_eq_true_iff.mp h
     have hname : keys.contains name = false := by simpa using hh.1
     cases hc : evalExpr o fs s count with
     | none => simp [execStmt, hc, QuietOutcome]
     | some bound =>
       simp only [execStmt, hc]
       exact QuietOutcome.after (Quiet.bind keys s name _ hname)
         (loop_quiet keys name hname _ (fun st => list_quiet o fs st body keys hh.2) _ _ _)
   · cases h
 theorem list_quiet (o : DenoteOracle) (fs : List Field) (s : DenoteState)
     (ss : List Stmt) (keys : List String) (h : quietList keys ss = true) :
     QuietOutcome keys s (execStmtList o fs s ss) := by
   cases ss with
   | nil => simpa [execStmtList, QuietOutcome] using Quiet.refl keys s
   | cons stmt rest =>
     have hh : quietStmt keys stmt = true ∧ quietList keys rest = true := by
       simpa [quietList] using h
     have hs := stmt_quiet o fs s stmt keys hh.1
     simp only [execStmtList]
     cases he : execStmt o fs s stmt with
     | «continue» t =>
       rw [he] at hs
       exact QuietOutcome.after hs (list_quiet o fs t rest keys hh.2)
     | stop t => rw [he] at hs; exact hs.elim
     | «return» v t => rw [he] at hs; exact hs.elim
     | revert => trivial
     | revertWithData data => trivial
end

/-! ## Failing executions -/

/-- The execution reverted. -/
def Fails (out : StmtOutcome) : Prop :=
  out = .revert ∨ ∃ data, out = .revertWithData data

theorem QuietOutcome.of_fails {keys : List String} {s : DenoteState} {out : StmtOutcome}
    (h : Fails out) : QuietOutcome keys s out := by
  rcases h with rfl | ⟨data, rfl⟩ <;> trivial

/-- A quiet statement followed by code that fails from every state it can reach. -/
theorem fails_after_stmt (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (keys : List String) (stmt : Stmt) (rest : List Stmt)
    (hq : QuietOutcome keys s (execStmt o fs s stmt))
    (h : ∀ t, Quiet keys s t → Fails (execStmtList o fs t rest)) :
    Fails (execStmtList o fs s (stmt :: rest)) := by
  simp only [execStmtList]
  cases he : execStmt o fs s stmt with
  | «continue» t => rw [he] at hq; exact h t hq
  | stop t => rw [he] at hq; exact hq.elim
  | «return» v t => rw [he] at hq; exact hq.elim
  | revert => exact .inl rfl
  | revertWithData data => exact .inr ⟨data, rfl⟩

/-- Quiet code followed by code that fails from every state it can reach. -/
theorem fails_after_quiet (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (keys : List String) (a b : List Stmt) (ha : quietList keys a = true)
    (hb : ∀ t, Quiet keys s t → Fails (execStmtList o fs t b)) :
    Fails (execStmtList o fs s (a ++ b)) := by
  rw [exec_append]
  have hq := list_quiet o fs s a keys ha
  cases he : execStmtList o fs s a with
  | «continue» t => rw [he] at hq; exact hb t hq
  | stop t => rw [he] at hq; exact hq.elim
  | «return» v t => rw [he] at hq; exact hq.elim
  | revert => exact .inl rfl
  | revertWithData data => exact .inr ⟨data, rfl⟩

/-- A `let` followed by code that fails whatever the `let` bound. -/
theorem fails_after_let (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (name : String) (e : Expr) (rest : List Stmt)
    (h : ∀ v, evalExpr o fs s e = some v →
      Fails (execStmtList o fs { s with bindings := bindValue s.bindings name v } rest)) :
    Fails (execStmtList o fs s (.letVar name e :: rest)) := by
  rw [exec_let_cons]
  cases hv : evalExpr o fs s e with
  | none => exact .inl rfl
  | some v => exact h v hv

/-! ## Other endings

The same two steps for any property of outcomes that every revert has. -/

/-- A property of outcomes that holds of every revert. -/
def HoldsOnRevert (Q : StmtOutcome → Prop) : Prop :=
  Q .revert ∧ ∀ data, Q (.revertWithData data)

theorem holds_after_quiet (Q : StmtOutcome → Prop) (hQ : HoldsOnRevert Q) (o : DenoteOracle)
    (fs : List Field) (s : DenoteState) (keys : List String) (a b : List Stmt)
    (ha : quietList keys a = true)
    (hb : ∀ t, Quiet keys s t → Q (execStmtList o fs t b)) :
    Q (execStmtList o fs s (a ++ b)) := by
  rw [exec_append]
  have hq := list_quiet o fs s a keys ha
  cases he : execStmtList o fs s a with
  | «continue» t => rw [he] at hq; exact hb t hq
  | stop t => rw [he] at hq; exact hq.elim
  | «return» v t => rw [he] at hq; exact hq.elim
  | revert => exact hQ.1
  | revertWithData data => exact hQ.2 data

theorem holds_after_let (Q : StmtOutcome → Prop) (hQ : HoldsOnRevert Q) (o : DenoteOracle)
    (fs : List Field) (s : DenoteState) (name : String) (e : Expr) (rest : List Stmt)
    (h : ∀ v, evalExpr o fs s e = some v →
      Q (execStmtList o fs { s with bindings := bindValue s.bindings name v } rest)) :
    Q (execStmtList o fs s (.letVar name e :: rest)) := by
  rw [exec_let_cons]
  cases hv : evalExpr o fs s e with
  | none => exact hQ.1
  | some v => exact h v hv

/-- A frame whose body reverted did not succeed. -/
theorem finishFrame_of_fails (initial : Verity.ContractState) (out : StmtOutcome)
    (h : Fails out) (result : Transactions.FrameResult)
    (hr : Transactions.finishFrame initial out = .ok result) : result.success = false := by
  rcases h with rfl | ⟨data, rfl⟩
  · simp [Transactions.finishFrame] at hr
  · simp [Transactions.finishFrame] at hr
    rw [← hr]

end PQSafe
