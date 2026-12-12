import HaligwardLeaseCore.HaligwardLeaseCore

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.Common

abbrev Verdict (α : Type) := core.result.Result α CoreError
abbrev Bytes := Slice Std.U8

theorem result_bind_eq_ok {α β : Type} {r : Result α} {k : α → Result β} {y : β}
    (h : (do let x ← r; k x) = ok y) : ∃ x, r = ok x ∧ k x = ok y := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa using h⟩
  | vis e cont => simp at h
  | div => simp at h

theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

theorem i64_add_ok_val {a b c : Std.I64} (h : a + b = ok c) :
    c.val = a.val + b.val := by
  simp only [HAdd.hAdd, IScalar.add, IScalar.tryMk, ofOption] at h
  have hopt := IScalar.tryMkOpt_eq .I64 (Add.add a.val b.val)
  split at h
  · rename_i y hy
    rw [hy] at hopt
    simp only [Result.ok.injEq] at h
    subst h
    simpa [Add.add] using hopt.1
  · simp at h

theorem i64_sub_ok_val {a b c : Std.I64} (h : a - b = ok c) :
    c.val = a.val - b.val := by
  simp only [HSub.hSub, IScalar.sub, IScalar.tryMk, ofOption] at h
  have hopt := IScalar.tryMkOpt_eq .I64 (Sub.sub a.val b.val)
  split at h
  · rename_i y hy
    rw [hy] at hopt
    simp only [Result.ok.injEq] at h
    subst h
    exact hopt.1
  · simp at h

theorem i64_eq (a b : Std.I64) : a = b ↔ a.val = b.val :=
  ⟨congrArg IScalar.val, IScalar.eq_of_val_eq⟩

theorem max_val : MAX_INT64.val = 9223372036854775807 := by unfold MAX_INT64; decide

theorem i64_bounds (x : Std.I64) :
    -9223372036854775808 ≤ x.val ∧ x.val ≤ 9223372036854775807 := by
  have h := x.hBounds
  simp [IScalarTy.numBits] at h
  omega

theorem spec_result {α : Type} {r : Result α} {p : α → Prop} (h : WP.spec r p) :
    ∃ x, r = ok x ∧ p x := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa using h⟩
  | vis _ _ | div => simp at h

theorem sub_nonnegative (a b : Std.I64) (ha : 0 ≤ a.val) (hb : 0 ≤ b.val) :
    ∃ c, a - b = ok c ∧ c.val = a.val - b.val := by
  have ba := i64_bounds a
  have bb := i64_bounds b
  apply spec_result
  apply IScalar.sub_spec
  all_goals simp [I64.min, I64.max, I64.numBits]; omega

theorem usize_lt (a b : Std.Usize) : a < b ↔ a.val < b.val := Iff.rfl
theorem usize_eq (a b : Std.Usize) : a = b ↔ a.val = b.val :=
  ⟨congrArg UScalar.val, UScalar.eq_of_val_eq⟩

theorem read_byte (s : Bytes) (i : Std.Usize) (h : i.val < s.val.length) :
    Slice.index_usize s i = ok s.val[i.val] := by
  obtain ⟨_, he, rfl⟩ := spec_result (Slice.index_usize_spec s i h)
  exact he

theorem advance (s : Bytes) (i : Std.Usize) (h : i.val < s.val.length) :
    ∃ j, i + 1#usize = ok j ∧ j.val = i.val + 1 := by
  apply spec_result
  apply UScalar.add_spec
  rw [UScalar.max_USize_eq]
  exact Nat.le_trans h (Slice.length_ineq s)

theorem drop_bytes (s : Bytes) (i : Std.Usize) (h : i.val ≤ s.val.length) :
    core.slice.index.Slice.index (core.slice.index.SliceIndexRangeFromUsizeSlice Std.U8)
      s { start := i } = ok (s.drop i) := by
  rw [Slice.index_SliceIndexRangeFromUsizeSliceInst]
  simp [core.slice.index.SliceIndexRangeFromUsizeSlice.index, h]

/-! A successful parse determines the payload uniquely. Each error is exact. -/

theorem NonNegativeI64_parse_iff (x y : Std.I64) :
    (NonNegativeI64.parse x = ok (Ok y) ↔ 0 ≤ x.val ∧ x = y) ∧
    (NonNegativeI64.parse x = ok (Err .InvalidRequest) ↔ x.val < 0) ∧
    (NonNegativeI64.value x = ok y ↔ x = y) := by
  unfold NonNegativeI64.parse NonNegativeI64.value
  split <;> simp_all

theorem PositiveI64_parse_iff (x y : Std.I64) :
    (PositiveI64.parse x = ok (Ok y) ↔ 1 ≤ x.val ∧ x = y) ∧
    (PositiveI64.parse x = ok (Err .InvalidRequest) ↔ x.val < 1) ∧
    (PositiveI64.value x = ok y ↔ x = y) := by
  unfold PositiveI64.parse PositiveI64.value
  split <;> simp_all

theorem FencingToken_parse_iff (x y : Std.I64) :
    (FencingToken.parse x = ok (Ok y) ↔ 0 ≤ x.val ∧ x = y) ∧
    (FencingToken.parse x = ok (Err .InvalidTransition) ↔ x.val < 0) ∧
    (FencingToken.value x = ok y ↔ x = y) := by
  unfold FencingToken.parse FencingToken.value
  split <;> simp_all

theorem LeaseFencingToken_parse_iff (x y : Std.I64) :
    (LeaseFencingToken.parse x = ok (Ok y) ↔ 1 ≤ x.val ∧ x = y) ∧
    (LeaseFencingToken.parse x = ok (Err .InvalidTransition) ↔ x.val < 1) ∧
    (LeaseFencingToken.value x = ok y ↔ x = y) := by
  unfold LeaseFencingToken.parse LeaseFencingToken.value
  split <;> simp_all

theorem parse_wait_spec_iff (m : WaitMode) (has : Bool) (t : Std.I64) (w : WaitSpec) :
    (parse_wait_spec m has t = ok (Ok w) ↔
      (m = .NoWait ∧ has = false ∧ t = 0#i64 ∧ w = .NoWait) ∨
      (m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ w = .Wait t)) ∧
    (parse_wait_spec m has t = ok (Err .InvalidWaitTimeout) ↔
      (m = .NoWait ∧ (has = true ∨ t ≠ 0#i64)) ∨
      (m = .Wait ∧ (has = false ∨ t.val < 1))) ∧
    parse_wait_spec .NoWait true 0#i64 = ok (Err .InvalidWaitTimeout) := by
  cases m <;> cases has <;>
    simp [parse_wait_spec, PositiveI64.parse, bne_iff_ne, eq_comm (a := w)] <;>
    split <;> simp_all [i64_eq]

theorem parse_max_active_cap_iff (has : Bool) (v : Std.I64) (cap : MaxActiveCap) :
    (parse_max_active_cap has v = ok (Ok cap) ↔
      (has = false ∧ cap = .Unlimited) ∨ (has = true ∧ 1 ≤ v.val ∧ cap = .Bounded v)) ∧
    (parse_max_active_cap has v = ok (Err .InvalidRequest) ↔ has = true ∧ v.val < 1) := by
  cases has <;> simp [parse_max_active_cap, PositiveI64.parse, eq_comm (a := cap)]
  split <;> simp_all [try_branch_ok, try_branch_err, from_residual_err]

theorem parse_max_active_patch_iff (clear has : Bool) (v : Std.I64) (p : MaxActivePatch) :
    (parse_max_active_patch clear has v = ok (Ok p) ↔
      (has = false ∧ p = if clear then .Clear else .Unchanged) ∨
      (clear = false ∧ has = true ∧ 1 ≤ v.val ∧ p = .Set v)) ∧
    (parse_max_active_patch clear has v = ok (Err .InvalidRequest) ↔
      has = true ∧ (clear = true ∨ v.val < 1)) := by
  cases clear <;> cases has <;>
    simp [parse_max_active_patch, PositiveI64.parse, eq_comm (a := p)]
  split <;> simp_all [try_branch_ok, try_branch_err, from_residual_err]

/-- The lookahead of a bounded scanner is safe even at the final byte. -/
theorem lookahead (s : Bytes) (i k : Std.Usize) (h : i.val < s.val.length)
    (size : s.val.length ≤ 128) (small : k.val ≤ 3) :
    ∃ j, i + k = ok j ∧ j.val = i.val + k.val := by
  apply spec_result
  apply UScalar.add_spec
  have safe : 131 ≤ UScalar.max .Usize := by scalar_tac
  omega

theorem previous (s : Bytes) (h : 0 < s.val.length) :
    ∃ j, Slice.len s - 1#usize = ok j ∧ j.val = s.val.length - 1 := by
  obtain ⟨j, hj, hv, _⟩ := spec_result
    (UScalar.sub_spec (x := Slice.len s) (y := 1#usize) (by simp; omega))
  exact ⟨j, hj, by simpa using hv⟩

theorem byte_at (s : Bytes) (i : Std.Usize) (h : i.val < s.val.length) :
    Slice.index_usize s i = ok (s.val[i.val]?.getD 0#u8) := by
  rw [read_byte s i h, List.getElem?_eq_getElem h]
  rfl

/-! Shared scanner lemmas for byte validators and matchers. -/
open scope

def alpha (b : Std.U8) : Bool :=
  decide (97 ≤ b.val ∧ b.val ≤ 122 ∨ 48 ≤ b.val ∧ b.val ≤ 57)

def sep (b : Std.U8) : Bool := decide (b.val = 46 ∨ b.val = 95 ∨ b.val = 45)

theorem alpha_eq (b : Std.U8) : alphanumeric b = ok (alpha b) := by
  simp [alphanumeric, alpha]
  split_ifs <;> simp_all

theorem sep_eq (b : Std.U8) : separator b = ok (sep b) := by
  simp [separator, sep]
  split_ifs <;> simp_all
  exact ⟨by rintro rfl; rfl, by intro h; apply UScalar.eq_of_val_eq; exact h⟩

def tagTail : Bool → List Std.U8 → Bool
  | need, [] => !need
  | need, b :: bs =>
    if alpha b then tagTail false bs else !need && sep b && tagTail true bs

theorem tags (s : Bytes) (i : Std.Usize) (need : Bool) :
    valid_tag_bytes_loop s need i = ok (tagTail need (s.val.drop i.val)) := by
  unfold valid_tag_bytes_loop
  rw [loop.eq_def]
  by_cases h : i.val < s.val.length
  · obtain ⟨j, add, hv⟩ := advance s i h
    have ih := tags s j
    unfold valid_tag_bytes_loop at ih
    dsimp only
    rw [valid_tag_bytes_loop.body]
    simp only [usize_lt, Slice.len_val, Slice.length, h, ↓reduceIte,
      read_byte s i h, bind_ok, alpha_eq, sep_eq, add, ← List.getElem_cons_drop h, tagTail]
    cases alpha s.val[i.val] <;> cases need <;> cases sep s.val[i.val] <;> simp [ih, hv]
  · simp [valid_tag_bytes_loop.body, h, List.drop_eq_nil_of_le (not_lt.mp h), tagTail]
termination_by s.val.length - i.val
decreasing_by omega

def prefixTail (bs : List Std.U8) : Bool := bs.all fun b => alpha b || sep b

theorem prefixes (s : Bytes) (i : Std.Usize) :
    valid_scope_prefix_bytes_loop s i = ok (prefixTail (s.val.drop i.val)) := by
  unfold valid_scope_prefix_bytes_loop
  rw [loop.eq_def]
  by_cases h : i.val < s.val.length
  · obtain ⟨j, add, hv⟩ := advance s i h
    have ih := prefixes s j
    unfold valid_scope_prefix_bytes_loop prefixTail at ih
    rw [valid_scope_prefix_bytes_loop.body]
    simp only [usize_lt, Slice.len_val, Slice.length,
      h, ↓reduceIte, read_byte s i h, bind_ok, alpha_eq, sep_eq, add, prefixTail,
      ← List.getElem_cons_drop h, List.all_cons]
    cases alpha s.val[i.val] <;> cases sep s.val[i.val] <;> simp [ih, hv]
  · simp [valid_scope_prefix_bytes_loop.body, h, List.drop_eq_nil_of_le (not_lt.mp h), prefixTail]
termination_by s.val.length - i.val
decreasing_by omega

private theorem startsLoop (s p : Bytes) (i : Std.Usize) (size : p.val.length ≤ s.val.length) :
    starts_with_loop s p i = ok (decide (p.val.drop i.val <+: s.val.drop i.val)) := by
  unfold starts_with_loop
  rw [loop.eq_def]
  by_cases h : i.val < p.val.length
  · have hs := lt_of_lt_of_le h size
    obtain ⟨j, add, hv⟩ := advance p i h
    have ih := startsLoop s p j size
    unfold starts_with_loop at ih
    rw [starts_with_loop.body]
    simp only [usize_lt, Slice.len_val, Slice.length, h, ↓reduceIte,
      read_byte p i h, read_byte s i hs, bind_ok, add, ← List.getElem_cons_drop h,
      ← List.getElem_cons_drop hs, List.cons_prefix_cons, bne_iff_ne]
    by_cases eq : s.val[i.val] = p.val[i.val] <;> simp [eq, Ne.symm, ih, hv]
  · simp [starts_with_loop.body, h, List.drop_eq_nil_of_le (not_lt.mp h)]
termination_by p.val.length - i.val
decreasing_by omega

theorem starts (s p : Bytes) :
    starts_with s p = ok (decide (p.val <+: s.val)) := by
  simp [starts_with]
  split
  · rename_i h
    have hn : ¬ p.val <+: s.val := fun hp => (not_le.mpr h) hp.length_le
    simp [hn]
  · rename_i h
    simpa using startsLoop s p 0#usize (not_lt.mp h)

theorem equal_bytes (a b : Bytes) :
    equal a b = ok (decide (a.val = b.val)) := by
  simp [equal, usize_eq, starts]
  split
  · rename_i h
    rw [Result.ok.injEq]
    apply Bool.eq_iff_iff.mpr
    simp only [decide_eq_true_eq]
    exact ⟨fun p => (p.eq_of_length h.symm).symm, fun e => e ▸ List.prefix_refl _⟩
  · rename_i h
    rw [Result.ok.injEq]
    exact (decide_eq_false (fun e => h (congrArg List.length e))).symm

def byte (s : Bytes) (i : Nat) := (s.val[i]?.getD 0#u8)

def parentSegment (s : Bytes) (i : Nat) : Prop :=
  i + 2 < s.val.length ∧ (byte s (i+1)).val = 46 ∧ (byte s (i+2)).val = 46 ∧
    (i + 3 = s.val.length ∨ (byte s (i+3)).val = 47)

instance (s : Bytes) (i : Nat) : Decidable (parentSegment s i) := by
  unfold parentSegment; infer_instance

def subjectTail (s : Bytes) (i : Nat) : Bool :=
  if i < s.val.length then
    let b := byte s i
    (if b.val = 47 then !decide (parentSegment s i)
     else decide (b.val = 58) || sep b || alpha b) && subjectTail s (i+1)
  else true
termination_by s.val.length - i

private theorem u8eq (a b : Std.U8) : a = b ↔ a.val = b.val :=
  ⟨congrArg UScalar.val, UScalar.eq_of_val_eq⟩

theorem subjects (s : Bytes) (i : Std.Usize) (size : s.val.length ≤ 128) :
    valid_subject_bytes_loop s i = ok (subjectTail s i.val) := by
  unfold valid_subject_bytes_loop
  rw [loop.eq_def, valid_subject_bytes_loop.body, subjectTail]
  by_cases h : i.val < s.val.length
  · obtain ⟨j, add, hj⟩ := advance s i h
    have ih := subjects s j size
    unfold valid_subject_bytes_loop at ih
    simp only [usize_lt, Slice.len_val, Slice.length, h, ↓reduceIte, byte_at s i h, bind_ok,
      alpha_eq, sep_eq, add, byte, u8eq]
    split
    · obtain ⟨k, ak, hk⟩ := lookahead s i 2#usize h size (by simp)
      simp at hk
      have hj' := byte_at s j
      simp [ak, hk, parentSegment, byte]
      by_cases hk' : k.val < s.val.length
      · have h2 : i.val + 2 < s.val.length := by omega
        obtain ⟨m, am, hm⟩ := lookahead s i 3#usize h size (by simp)
        simp at hm
        simp [h2, hj' (by omega), hj, byte_at s k hk', hk, am, hm, usize_eq]
        by_cases last : m.val = s.val.length
        · simp [hm] at last
          simp [last]; split_ifs <;> simp_all
        · have hl : i.val + 3 ≠ s.val.length := by omega
          simp [hl, byte_at s m (by omega), hm]
          split_ifs <;> simp_all
      · have hn : ¬ i.val + 2 < s.val.length := by omega
        simp [hn, ih, hj]
        simp_all
    · rename_i ns
      simp [bne_iff_ne] at ns ⊢
      split_ifs <;> simp_all
  · simp [h]
termination_by s.val.length - i.val
decreasing_by omega

end HaligwardLeaseCore.Proofs.Common
