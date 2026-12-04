import PQSafe.ImportSigner
import PQSafe.Calls

/-!
# `PQSafeSigner.isValidSignature`

Both forms of `isValidSignature` have the same shape:

    if (VERIFIER.codehash != VERIFIER_CODEHASH) return 0xffffffff;
    if (!IPQVerifier(VERIFIER).verify(publicKey, hash, signature)) return 0xffffffff;
    return MAGIC;

`validation_refuses` follows it: when no static call returns `true`, the call
reverts or returns `0xffffffff`. It never reaches `return MAGIC`.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000

/-- `0xffffffff` as a `bytes4` return word: the answer for "not valid". -/
def failedWord : Nat :=
  115792089210356248756420345214020892766250353992003419616917011526809519390720

/-- The call reverted, or returned `0xffffffff`. -/
def Refuses (out : StmtOutcome) : Prop :=
  Fails out ∨ ∃ t, out = .stop t ∧ t.observedStop = false ∧
    t.observedReturnWords = some [failedWord]

theorem refuses_onRevert : HoldsOnRevert Refuses :=
  ⟨.inl (.inl rfl), fun data => .inl (.inr ⟨data, rfl⟩)⟩

/-- `if (flag) return 0xffffffff;` -/
def refuseCode (flag : String) : Stmt :=
  .ite (.localVar flag) [.returnValues [.literal failedWord]] []

/-- What `if (flag) return 0xffffffff;` does. -/
theorem exec_refuse (o : DenoteOracle) (fs : List Field) (t : DenoteState) (flag : String) :
    execStmt o fs t (refuseCode flag) =
      if lookupValue t.bindings flag = 0 then .continue t
      else .stop { t with observedReturnWords := some [failedWord], observedStop := false } := by
  have hword : wordNormalize (wordNormalize failedWord) = failedWord := by decide
  by_cases hflag : lookupValue t.bindings flag = 0
  · simp [refuseCode, execStmt, execStmtList, evalExpr, hflag]
  · simp [refuseCode, execStmt, execStmtList, evalExpr, evalExprList, hflag, hword]

/-- An early `return 0xffffffff` refuses, and so does skipping it when the
rest refuses. -/
theorem refuses_after_early_return (o : DenoteOracle) (fs : List Field) (t : DenoteState)
    (flag : String) (rest : List Stmt) (hrest : Refuses (execStmtList o fs t rest)) :
    Refuses (execStmtList o fs t (refuseCode flag :: rest)) := by
  simp only [execStmtList, exec_refuse]
  by_cases hflag : lookupValue t.bindings flag = 0
  · simpa [hflag] using hrest
  · simp only [hflag, if_false]
    exact .inr ⟨_, rfl, rfl, rfl⟩

/-- `if (flag) return 0xffffffff;` refuses when `flag` is set. -/
theorem refuses_when_set (o : DenoteOracle) (fs : List Field) (t : DenoteState)
    (flag : String) (rest : List Stmt) (h : lookupValue t.bindings flag ≠ 0) :
    Refuses (execStmtList o fs t (refuseCode flag :: rest)) := by
  simp only [execStmtList, exec_refuse, h, if_false]
  exact .inr ⟨_, rfl, rfl, rfl⟩

/-- The shape both forms share: quiet code, `VERIFIER.codehash`, the code-hash
check, quiet code, the static call to `verify`, and the check of its result.
When the environment never approves, it refuses. -/
theorem validation_refuses (o : DenoteOracle) (fs : List Field) (s : DenoteState)
    (pre compare encode rest : List Stmt)
    (hashModule callModule : Compiler.ECM.ExternalCallModule) (hashArgs callArgs : List Expr)
    (hash result changed rejected : String) (selector : Nat)
    (hpre : quietList [] pre = true) (hcompare : quietList [] compare = true)
    (hencode : quietList [] encode = true)
    (hhash : hashModule.byteTransport = some (.extCodeHash hash))
    (hcall : callModule.byteTransport = some (.staticBytesBool result selector))
    (hnever : NeverApproves s.byteCallAdversary) :
    Refuses (execStmtList o fs s
      (pre ++ (.ecm hashModule hashArgs :: (compare ++ (refuseCode changed ::
        (encode ++ (.ecm callModule callArgs ::
          .letVar rejected (.logicalNot (.localVar result)) ::
            refuseCode rejected :: rest))))))) := by
  apply holds_after_quiet Refuses refuses_onRevert o fs s [] _ _ hpre
  intro t1 q1
  apply holds_after_codehash Refuses refuses_onRevert o fs t1 hashModule hash hashArgs _ hhash
  intro t2 h2
  apply holds_after_quiet Refuses refuses_onRevert o fs t2 [] _ _ hcompare
  intro t3 q3
  apply refuses_after_early_return
  apply holds_after_quiet Refuses refuses_onRevert o fs t3 [] _ _ hencode
  intro t4 q4
  have hnever4 : NeverApproves t4.byteCallAdversary := by
    rw [q4.adversary, q3.adversary, h2, q1.adversary]
    exact hnever
  apply holds_after_static Refuses refuses_onRevert o fs t4 callModule result selector callArgs _
    hcall hnever4
  intro t5 h5
  apply holds_after_let Refuses refuses_onRevert
  intro flag hflag
  apply refuses_when_set
  simp [evalExpr, h5, boolWord] at hflag
  simp [lookup_bind_same, ← hflag]

/-! ## The two functions -/

abbrev signerFields := pqsigner.model.fields

/-- The body of the function at position `index` of the imported signer. -/
def signerBodyAt (index : Nat) : List Stmt :=
  match pqsigner.model.functions.drop index with
  | fn :: _ => fn.body
  | [] => []

/-- `isValidSignature(bytes32 hash, bytes signature)`. -/
def validateCode := signerBodyAt 4

/-- `isValidSignature(bytes data, bytes signature)`. -/
def validateLegacyCode := signerBodyAt 5

/-- Positions 4 and 5 are the two forms, told apart by their first parameter. -/
theorem validate_positions :
    (pqsigner.model.functions.drop 4).map (fun fn => (fn.name, fn.params.map (·.ty))) =
      [("isValidSignature", [.bytes32, .bytes]), ("isValidSignature", [.bytes, .bytes])] := by
  rfl

theorem validate_parts : validateCode =
    validateCode.take 11 ++
      (.ecm (Compiler.ECM.SolidityExtCodeHash.module "_verity_slice_tmp_5") [.immutable "VERIFIER"] ::
        ((validateCode.drop 12).take 2 ++ (refuseCode "_verity_slice_tmp_7" ::
          ((validateCode.drop 15).take 56 ++
            (.ecm (Compiler.ECM.SolidityStaticCall.bytesBoolModule "_verity_slice_tmp_9" 38458136)
                [.localVar "_verity_slice_tmp_8", .localVar "_verity_slice_tmp_43",
                  .localVar "_verity_slice_tmp_42"] ::
              .letVar "_verity_slice_tmp_44" (.logicalNot (.localVar "_verity_slice_tmp_9")) ::
                refuseCode "_verity_slice_tmp_44" :: validateCode.drop 74))))) := by
  rfl

theorem validateLegacy_parts : validateLegacyCode =
    validateLegacyCode.take 19 ++
      (.ecm (Compiler.ECM.SolidityExtCodeHash.module "_verity_slice_tmp_8") [.immutable "VERIFIER"] ::
        ((validateLegacyCode.drop 20).take 2 ++ (refuseCode "_verity_slice_tmp_10" ::
          ((validateLegacyCode.drop 23).take 65 ++
            (.ecm (Compiler.ECM.SolidityStaticCall.bytesBoolModule "_verity_slice_tmp_12" 38458136)
                [.localVar "_verity_slice_tmp_11", .localVar "_verity_slice_tmp_53",
                  .localVar "_verity_slice_tmp_52"] ::
              .letVar "_verity_slice_tmp_54" (.logicalNot (.localVar "_verity_slice_tmp_12")) ::
                refuseCode "_verity_slice_tmp_54" :: validateLegacyCode.drop 91))))) := by
  rfl

/-- `isValidSignature(bytes32, bytes)` refuses when no static call returns `true`. -/
theorem validate_refuses (o : DenoteOracle) (s : DenoteState)
    (hnever : NeverApproves s.byteCallAdversary) :
    Refuses (execStmtList o signerFields s validateCode) := by
  rw [validate_parts]
  exact validation_refuses o signerFields s _ _ _ _ _ _ _ _ "_verity_slice_tmp_5"
    "_verity_slice_tmp_9" _ _ 38458136 (by decide) (by decide) (by decide) rfl rfl hnever

/-- `isValidSignature(bytes, bytes)` refuses when no static call returns `true`. -/
theorem validateLegacy_refuses (o : DenoteOracle) (s : DenoteState)
    (hnever : NeverApproves s.byteCallAdversary) :
    Refuses (execStmtList o signerFields s validateLegacyCode) := by
  rw [validateLegacy_parts]
  exact validation_refuses o signerFields s _ _ _ _ _ _ _ _ "_verity_slice_tmp_8"
    "_verity_slice_tmp_12" _ _ 38458136 (by decide) (by decide) (by decide) rfl rfl hnever

end PQSafe
