import PQSafe.Import
import PQSafe.Frames

/-!
# The checks of `PQSafeModule`

Each check is a top-level statement of the imported body:

    let flag := <condition>
    if flag { revert Error() }

preceded by ABI decoding and hashing, which `Frames.lean` shows to be quiet.
The lemmas here state, for each check, that the body reverts when the
condition holds in the state the call started from.
-/

open Compiler.CompilationModel Compiler.CompilationModel.Denote
open Compiler.CompilationModel.SolidityImport
open Verity.Core

namespace PQSafe

set_option maxRecDepth 100000
set_option maxHeartbeats 4000000

abbrev fields := pqsafe.model.fields

def addressMask : Nat := 1461501637330902918203684832716283019655932542975

/-- The address an ABI word carries: its low 160 bits, as the model masks them. -/
def addressBits (w : Nat) : Nat :=
  ((Uint256.ofNat w).and (Uint256.ofNat (wordNormalize addressMask))).val

/-- `addressBits` keeps the low 160 bits of the word. -/
theorem addressBits_eq (w : Nat) : addressBits w = w % 2 ^ 256 % 2 ^ 160 := by
  have hmask : wordNormalize addressMask = 2 ^ 160 - 1 := by decide
  have hm : (2 ^ 160 - 1) % Uint256.modulus = 2 ^ 160 - 1 := by decide
  have hM : Uint256.modulus = 2 ^ 256 := by decide
  unfold addressBits
  rw [hmask]
  simp only [Uint256.and, Uint256.ofNat]
  rw [hm, Nat.land_eq, Nat.and_two_pow_sub_one_eq_mod, hM]
  exact Nat.mod_eq_of_lt (lt_of_lt_of_le (Nat.mod_lt _ (by decide)) (by decide))

/-- The calldata word at byte `offset`, as the model reads it. -/
def calldataWord (s : DenoteState) (offset : Nat) : Nat :=
  calldataloadWord s.selector s.world.calldata offset

/-- `_keys[safe][role].verifier` in `world`, read as the model reads it. -/
def storedVerifier (o : DenoteOracle) (world : Verity.ContractState) (safe role : Nat) : Nat :=
  readMember o pqsafe.model world "_keys" [safe, role] "verifier"

theorem storedVerifier_memoryOnly (o : DenoteOracle) {a b : Verity.ContractState}
    (h : MemoryOnly a b) (safe role : Nat) :
    storedVerifier o b safe role = storedVerifier o a safe role := by
  obtain ⟨m, bm, rfl⟩ := h
  rfl

/-- The model's read of `field[a][k].member`, with the first key in the local
`a` and the second a literal, is `readMember` at their values. -/
theorem evalExpr_structMember2_local_literal (oracle : DenoteOracle) (model : CompilationModel)
    (state : DenoteState) (field a member : String) (k : Nat)
    (h : (findFieldWithResolvedSlot model.fields field).isSome ∧
      (findMember model field member).isSome) :
    evalExpr oracle model.fields state (.structMember2 field (.localVar a) (.literal k) member) =
      some (readMember oracle model state.world field
        [lookupValue state.bindings a, wordNormalize k] member) := by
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

theorem read_verifier (o : DenoteOracle) (t : DenoteState) (safe : String) (role : Nat) :
    evalExpr o fields t (.structMember2 "_keys" (.localVar safe) (.literal role) "verifier") =
      some (storedVerifier o t.world (lookupValue t.bindings safe) (wordNormalize role)) :=
  evalExpr_structMember2_local_literal o pqsafe.model t "_keys" safe "verifier" role
    ⟨by decide, by decide⟩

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

/-- `address verifier = key.verifier; if (verifier == address(0)) revert NotConfigured();` -/
def configuredCode (safe flag : String) (role : Nat) : List Stmt :=
  [.letVar "verifier" (.structMember2 "_keys" (.localVar safe) (.literal role) "verifier"),
    .letVar flag (.eq (.bitAnd (.localVar "verifier") (.literal addressMask)) (.literal 0)),
    .ite (.localVar flag) [.requireError (.literal 0) "NotConfigured" []] []]

/-- A body that reads the Safe from calldata, runs quiet code, then loads the
verifier of `role`: it reverts when the Safe has no verifier for that role. -/
theorem unconfigured_fails (o : DenoteOracle) (s : DenoteState) (pre mid rest : List Stmt)
    (safe flag : String) (role : Nat) (hrole : wordNormalize role = role)
    (hpre : quietList [] pre = true) (hmid : quietList [safe] mid = true)
    (hnone : storedVerifier o s.world (calldataWord s 4) role = 0) :
    Fails (execStmtList o fields s
      (pre ++ (.letVar safe (.calldataload (.literal 4)) ::
        (mid ++ (configuredCode safe flag role ++ rest))))) := by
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
  intro verifier hverifier
  rw [read_verifier, hsafe, hrole, storedVerifier_memoryOnly o hworld, hnone] at hverifier
  cases hverifier
  apply fails_after_let
  intro unset hunset
  apply fails_of_guard
  simp [evalExpr, lookup_bind_same, boolWord] at hunset
  simp [lookup_bind_same, ← hunset]
  decide

/-! ## `ForbiddenTarget` -/

/-- `if (to == safe || to == address(this)) revert ForbiddenTarget();` -/
def targetCode : List Stmt :=
  [.letVar "_verity_slice_tmp_12"
      (.eq (.bitAnd (.localVar "_verity_slice_tmp_9") (.literal addressMask))
        (.bitAnd (.localVar "_verity_slice_tmp_8") (.literal addressMask))),
    .letVar "_verity_slice_tmp_13" (.localVar "_verity_slice_tmp_12"),
    .ite (.localVar "_verity_slice_tmp_12") []
      [.assignVar "_verity_slice_tmp_13"
        (.eq (.bitAnd (.localVar "_verity_slice_tmp_9") (.literal addressMask))
          (.bitAnd .contractAddress (.literal addressMask)))],
    .letVar "_verity_slice_tmp_14" (.localVar "_verity_slice_tmp_13"),
    .ite (.localVar "_verity_slice_tmp_14")
      [.requireError (.literal 0) "ForbiddenTarget" []] []]

/-- The target check reverts when `to` is the Safe or the module. -/
theorem target_fails (o : DenoteOracle) (t : DenoteState) (rest : List Stmt)
    (h : addressBits (lookupValue t.bindings "_verity_slice_tmp_9") =
          addressBits (lookupValue t.bindings "_verity_slice_tmp_8") ∨
        addressBits (lookupValue t.bindings "_verity_slice_tmp_9") =
          addressBits t.world.thisAddress.val) :
    Fails (execStmtList o fields t (targetCode ++ rest)) := by
  unfold addressBits at h
  have hz : wordNormalize 0 = 0 := by decide
  by_cases hsafe :
      ((Uint256.ofNat (lookupValue t.bindings "_verity_slice_tmp_9")).and
          (Uint256.ofNat (wordNormalize addressMask))).val =
        ((Uint256.ofNat (lookupValue t.bindings "_verity_slice_tmp_8")).and
          (Uint256.ofNat (wordNormalize addressMask))).val
  · simp [targetCode, execStmtList, execStmt, evalExpr, evalExprList, lookup_bind_same,
      lookup_bind_other, boolWord, hsafe]
    cases customErrorBytes o t.errors "ForbiddenTarget" [] <;> simp [Fails, hz]
  · have hthis := h.resolve_left hsafe
    rw [hthis] at hsafe
    simp [targetCode, execStmtList, execStmt, evalExpr, evalExprList, lookup_bind_same,
      lookup_bind_other, boolWord, hsafe, hthis]
    cases customErrorBytes o t.errors "ForbiddenTarget" [] <;> simp [Fails, hz]

/-- A body that reads `safe` and `to` from calldata, runs quiet code, then
checks the target: it reverts when `to` is the Safe or the module. -/
theorem forbidden_target_fails (o : DenoteOracle) (s : DenoteState)
    (pre mid tail rest : List Stmt) (hpre : quietList [] pre = true)
    (hmid : quietList ["_verity_slice_tmp_8"] mid = true)
    (htail : quietList ["_verity_slice_tmp_8", "_verity_slice_tmp_9"] tail = true)
    (h : addressBits (calldataWord s 36) = addressBits (calldataWord s 4) ∨
        addressBits (calldataWord s 36) = addressBits s.world.thisAddress.val) :
    Fails (execStmtList o fields s
      (pre ++ (.letVar "_verity_slice_tmp_8" (.calldataload (.literal 4)) ::
        (mid ++ (.letVar "_verity_slice_tmp_9" (.calldataload (.literal 36)) ::
          (tail ++ (targetCode ++ rest))))))) := by
  apply fails_after_quiet o fields s [] _ _ hpre
  intro t1 q1
  apply fails_after_let
  intro safe hsafe
  have esafe := read_argument o fields q1 4 safe (by decide) hsafe
  apply fails_after_quiet o fields _ ["_verity_slice_tmp_8"] _ _ hmid
  intro t2 q2
  apply fails_after_let
  intro to hto
  have q12 : Quiet [] s t2 := by
    obtain ⟨w, b, rfl, hw, -⟩ := q2
    obtain ⟨w', b', rfl, hw', -⟩ := q1
    exact ⟨w, b, rfl, hw'.trans hw, fun _ hk => by simp at hk⟩
  have eto := read_argument o fields q12 36 to (by decide) hto
  apply fails_after_quiet o fields _ ["_verity_slice_tmp_8", "_verity_slice_tmp_9"] _ _ htail
  intro t3 q3
  apply target_fails
  have l9 : lookupValue t3.bindings "_verity_slice_tmp_9" = calldataWord s 36 := by
    rw [q3.lookup (by simp), eto]
    exact lookup_bind_same _ _ _
  have l8 : lookupValue t3.bindings "_verity_slice_tmp_8" = calldataWord s 4 := by
    rw [q3.lookup (by simp)]
    show lookupValue (bindValue t2.bindings _ _) _ = _
    rw [lookup_bind_other _ _ _ _ (by decide), q2.lookup (by simp), esafe]
    exact lookup_bind_same _ _ _
  have lthis : t3.world.thisAddress = s.world.thisAddress := by
    rw [q3.world.thisAddress]
    exact q12.world.thisAddress
  rw [l9, l8, lthis]
  exact h

end PQSafe
