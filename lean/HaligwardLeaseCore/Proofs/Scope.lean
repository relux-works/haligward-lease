import HaligwardLeaseCore.Proofs.Common

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.Scope

open Common

open scope

def tag (s : Bytes) : Bool := decide (0 < s.val.length ∧ s.val.length ≤ 128) && tagTail true s.val
def pref (s : Bytes) : Bool := decide (0 < s.val.length ∧ s.val.length ≤ 128) &&
  alpha (byte s 0) && prefixTail (s.val.drop 1)
def short (s : Bytes) : Bool := decide (s.val.length ≤ 64) && pref s
def subject (s : Bytes) : Bool := decide (0 < s.val.length ∧ s.val.length ≤ 128) &&
  alpha (byte s 0) && subjectTail s 1

private theorem tag_eq (s : Bytes) : valid_tag_bytes s = ok (tag s) := by
  simp [valid_tag_bytes, tag, tags, List.length_pos_iff]
  split_ifs <;> simp_all

private theorem pref_eq (s : Bytes) : valid_scope_prefix_bytes s = ok (pref s) := by
  simp [valid_scope_prefix_bytes, pref, prefixes]
  split_ifs <;> simp_all
  have h : (0#usize).val < s.val.length := by simp [List.length_pos_iff]; assumption
  simp [byte_at s _ h, byte, alpha_eq]
  split <;> simp_all

private theorem short_eq (s : Bytes) : valid_short_id_bytes s = ok (short s) := by
  simp [valid_short_id_bytes, short, pref_eq]; split <;> simp_all

private theorem subject_eq (s : Bytes) : valid_subject_bytes s = ok (subject s) := by
  simp [valid_subject_bytes, subject]
  split_ifs <;> simp_all
  have h : (0#usize).val < s.val.length := by simp [List.length_pos_iff]; assumption
  simp [byte_at s _ h, byte, alpha_eq, subjects s _ (by omega)]
  split <;> simp_all

def tagKey : Bytes := Array.to_slice (Array.make 4#usize [116#u8, 97#u8, 103#u8, 58#u8])
def prefixKey : Bytes := Array.to_slice (Array.make 7#usize
  [112#u8, 114#u8, 101#u8, 102#u8, 105#u8, 120#u8, 58#u8])
def roleKey : Bytes := Array.to_slice (Array.make 5#usize [114#u8, 111#u8, 108#u8, 101#u8, 58#u8])

def star (s : Bytes) := decide (s.val = [42#u8])
def scopeOK (s : Bytes) : Bool :=
  if star s then true
  else if tagKey.val <+: s.val then tag (s.drop 4#usize)
  else if prefixKey.val <+: s.val then pref (s.drop 7#usize) else false
def patternOK (s : Bytes) : Bool :=
  if roleKey.val <+: s.val then short (s.drop 5#usize) else subject s

private theorem global_eq (s : Bytes) : scope.global s = ok (star s) := by
  simp [scope.global, usize_eq, star]
  split
  · rename_i h
    rw [read_byte s _ (by simp [h])]
    obtain ⟨b, hb⟩ : ∃ b, s.val = [b] := by
      cases hs : s.val <;> simp [hs] at h ⊢
      exact h
    simp [hb]
  · rename_i h
    have ne : s.val ≠ [42#u8] := fun e => h (by simp [e])
    simp [ne]

private theorem scope_eq (s : Bytes) : validate_scope_bytes s = ok (scopeOK s) := by
  simp only [validate_scope_bytes, global_eq, lift, bind_ok, starts, decide_eq_true_eq,
    scopeOK, tagKey, prefixKey]
  by_cases g : star s = true
  · simp [g]
  by_cases ht : tagKey.val <+: s.val
  · have len : (4#usize).val ≤ s.val.length := by simpa [tagKey, Array.to_slice] using ht.length_le
    simp [tagKey] at ht
    simp [g, ht, drop_bytes s _ len, tag_eq]
  simp [tagKey] at ht
  by_cases hp : prefixKey.val <+: s.val
  · have len : (7#usize).val ≤ s.val.length := by simpa [prefixKey, Array.to_slice] using hp.length_le
    simp [prefixKey] at hp
    simp [g, ht, hp, drop_bytes s _ len, pref_eq]
  simp [prefixKey] at hp
  simp [g, ht, hp]

private theorem pattern_eq (s : Bytes) : validate_subject_pattern_bytes s = ok (patternOK s) := by
  simp only [validate_subject_pattern_bytes, lift, bind_ok, starts, decide_eq_true_eq, patternOK, roleKey]
  by_cases hr : roleKey.val <+: s.val
  · have len : (5#usize).val ≤ s.val.length := by simpa [roleKey, Array.to_slice] using hr.length_le
    simp [roleKey] at hr
    simp [hr, drop_bytes s _ len, short_eq]
  · simp [roleKey] at hr
    simp [hr, subject_eq]

theorem scope_validators_sound (s : Bytes) :
    scope.valid_tag_bytes s = ok (tag s) ∧ scope.valid_scope_prefix_bytes s = ok (pref s) ∧
    scope.valid_short_id_bytes s = ok (short s) ∧ scope.valid_subject_bytes s = ok (subject s) ∧
    scope.validate_scope_bytes s = ok (scopeOK s) ∧
    scope.validate_subject_pattern_bytes s = ok (patternOK s) ∧
    (s.val = [] ∨ 128 < s.val.length → scope.valid_tag_bytes s = ok false ∧
      scope.valid_scope_prefix_bytes s = ok false ∧ scope.valid_subject_bytes s = ok false) ∧
    (s.val = [] ∨ 64 < s.val.length → scope.valid_short_id_bytes s = ok false) ∧
    (s.val = [42#u8] → scope.validate_scope_bytes s = ok true) := by
  refine ⟨tag_eq s, pref_eq s, short_eq s, subject_eq s, scope_eq s, pattern_eq s, ?_, ?_, ?_⟩
  · rintro (h | h) <;> simp [tag_eq, pref_eq, subject_eq, tag, pref, subject, h]
  · rintro (h | h) <;> simp [short_eq, short, pref, h]
  · intro h; simp [scope_eq, scopeOK, star, h]

/-- Header bytes do not count towards the payload limit. -/
theorem pattern_bounds (s : Bytes) :
    (s.val = [] → scope.validate_scope_bytes s = ok false ∧
      scope.validate_subject_pattern_bytes s = ok false) ∧
    (roleKey.val <+: s.val → s.val.length ≤ 5 ∨ 69 < s.val.length →
      scope.validate_subject_pattern_bytes s = ok false) ∧
    (128 < s.val.length → scope.validate_subject_pattern_bytes s = ok false) ∧
    (tagKey.val <+: s.val → 132 < s.val.length → scope.validate_scope_bytes s = ok false) ∧
    (135 < s.val.length → scope.validate_scope_bytes s = ok false) := by
  rw [scope_eq, pattern_eq]
  have big (h : 128 < s.val.length) : star s = false := by
    have ne : s.val ≠ [42#u8] := by intro e; simp [e] at h
    simp [star, ne]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro e
    simp [e, scopeOK, patternOK, tagKey, prefixKey, roleKey, star, subject]
  · rintro hr (h | h)
    · have h' : (s.drop 5#usize).val.length = 0 := by simp; omega
      simp only [patternOK, hr, ↓reduceIte, short, pref, h', Nat.lt_irrefl, false_and,
        decide_false, Bool.false_and, Bool.and_false]
    · have h' : 64 < (s.drop 5#usize).val.length := by simp; omega
      simp only [patternOK, hr, ↓reduceIte, short, not_le.mpr h', decide_false, Bool.false_and]
  · intro h
    unfold patternOK
    split <;> simp [short, subject, not_le.mpr h]
    omega
  · intro ht h
    have h' : 128 < (s.drop 4#usize).val.length := by simp; omega
    simp only [scopeOK, big (by omega), ht, Bool.false_eq_true, ↓reduceIte, tag,
      not_le.mpr h', and_false, decide_false, Bool.false_and]
  · intro h
    have h' : 128 < (s.drop 4#usize).val.length := by simp; omega
    have h'' : 128 < (s.drop 7#usize).val.length := by simp; omega
    simp only [scopeOK, big (by omega), Bool.false_eq_true, ↓reduceIte, tag, pref,
      not_le.mpr h', not_le.mpr h'', and_false, decide_false, Bool.false_and, ite_self]

def boundedPrefix (p t : Bytes) : Bool :=
  decide (p.val <+: t.val) &&
    (decide (p.val.length = t.val.length) || sep (byte p (p.val.length - 1)) ||
      sep (byte t p.val.length))

private theorem match_prefix (p t : Bytes) (pos : 0 < p.val.length) :
    (do
      let b ← starts_with t p
      if b then
        let n := Slice.len p
        if n = Slice.len t then ok true else
          let i ← n - 1#usize
          let x ← Slice.index_usize p i
          let ends ← separator x
          if ends then ok true else
            let y ← Slice.index_usize t n
            separator y
      else ok false) = ok (boundedPrefix p t) := by
  simp only [starts, bind_ok, decide_eq_true_eq, boundedPrefix, usize_eq, Slice.len_val, Slice.length]
  by_cases hp : p.val <+: t.val
  · by_cases eq : p.val.length = t.val.length
    · simp [hp, eq]
    have lt := lt_of_le_of_ne hp.length_le eq
    obtain ⟨j, sub, hj⟩ := previous p pos
    have read := byte_at t (Slice.len p) (by simpa using lt)
    simp [hp, eq, sub, byte_at p j (by omega), read, hj, sep_eq, byte]
    split <;> simp_all
  · simp [hp]

def matchesTag (s t : Bytes) : Bool :=
  if !scopeOK s then false else if t.val.isEmpty then star s else if !tag t then false
  else if star s then true else if tagKey.val <+: s.val then decide ((s.drop 4#usize).val = t.val)
  else boundedPrefix (s.drop 7#usize) t

private theorem matches_eq (s t : Bytes) : scope_matches_bytes s t = ok (matchesTag s t) := by
  simp only [scope_matches_bytes, scope_eq, core.slice.Slice.is_empty, tag_eq, global_eq,
    lift, bind_ok, matchesTag]
  cases hs : scopeOK s <;> simp
  by_cases empty : t.val = []
  · simp [empty]
  simp [empty]
  cases tag t <;> simp
  by_cases g : star s = true
  · simp [g]
  by_cases ht : tagKey.val <+: s.val
  · have len : (4#usize).val ≤ s.val.length := by simpa [tagKey, Array.to_slice] using ht.length_le
    simp [tagKey] at ht ⊢
    have cut := drop_bytes s _ len
    rw [Slice.index_SliceIndexRangeFromUsizeSliceInst] at cut
    simp [g, starts, ht, cut, equal_bytes]
  have valid : pref (s.drop 7#usize) = true ∧ prefixKey.val <+: s.val := by
    unfold scopeOK at hs
    split_ifs at hs; simp_all
  have len : (7#usize).val ≤ s.val.length := by simpa [prefixKey, Array.to_slice] using valid.2.length_le
  have pos : 0 < (s.drop 7#usize).val.length := by
    have h := valid.1
    simp only [pref, Bool.and_eq_true, decide_eq_true_eq] at h
    exact h.1.1.1
  simp [tagKey] at ht ⊢
  have cut := drop_bytes s _ len
  rw [Slice.index_SliceIndexRangeFromUsizeSliceInst] at cut
  simp [g, starts, ht, cut]
  simpa [starts] using match_prefix _ t pos

theorem scope_matches_sound (s t : Bytes) :
    scope.scope_matches_bytes s t = ok (matchesTag s t) ∧
    (scope.validate_scope_bytes s = ok false → scope.scope_matches_bytes s t = ok false) ∧
    (t.val ≠ [] → scope.valid_tag_bytes t = ok false → scope.scope_matches_bytes s t = ok false) ∧
    (t.val = [] → (scope.scope_matches_bytes s t = ok true ↔ s.val = [42#u8])) ∧
    (scopeOK s = true → star s = false → tag t = true →
      (tagKey.val <+: s.val → (scope.scope_matches_bytes s t = ok true ↔
        (s.drop 4#usize).val = t.val)) ∧
      (¬ tagKey.val <+: s.val → scope.scope_matches_bytes s t = ok (boundedPrefix (s.drop 7#usize) t))) ∧
    (tag t = true → scopeOK s = true → star s = false →
      (tagKey.val <+: s.val ∧ (s.drop 4#usize).val = t.val) ∨
      (¬ tagKey.val <+: s.val ∧ (s.drop 7#usize).val = t.val) →
      scope.scope_matches_bytes s t = ok true) := by
  have ne (h : tag t = true) : t.val ≠ [] := by intro e; simp [tag, e] at h
  rw [matches_eq, scope_eq, tag_eq]
  refine ⟨rfl, ?_, ?_, ?_, ?_, ?_⟩
  · simp +contextual [matchesTag]
  · intro h e
    rw [Result.ok.injEq] at e
    cases hs : scopeOK s <;> simp [matchesTag, h, e, hs]
  · intro e
    by_cases g : s.val = [42#u8]
    · simp [matchesTag, e, scopeOK, star, g]
    · simp [matchesTag, e, scopeOK, star, g]
  · intro h g v
    by_cases ht : tagKey.val <+: s.val <;> simp [matchesTag, h, g, v, ne v, ht]
  · rintro v h g (⟨ht, he⟩ | ⟨ht, he⟩) <;>
      simp [matchesTag, h, g, v, ne v, ht, boundedPrefix, he]

def matchesSubject (s caller profile : Bytes) : Bool :=
  subject caller && patternOK s &&
    (if roleKey.val <+: s.val then decide ((s.drop 5#usize).val = profile.val)
     else decide (s.val = caller.val))

private theorem subject_match_eq (s caller profile : Bytes) :
    subject_matches_bytes s caller profile = ok (matchesSubject s caller profile) := by
  unfold matchesSubject
  simp only [subject_matches_bytes, subject_eq, pattern_eq, bind_ok, lift, starts, decide_eq_true_eq]
  by_cases hr : roleKey.val <+: s.val
  · have len : (5#usize).val ≤ s.val.length := by simpa [roleKey, Array.to_slice] using hr.length_le
    simp [roleKey] at hr
    cases subject caller <;> cases patternOK s <;> simp [roleKey, hr, drop_bytes s _ len, equal_bytes]
  · simp [roleKey] at hr
    cases subject caller <;> cases patternOK s <;> simp [roleKey, hr, equal_bytes]

theorem subject_matches_sound (s caller profile : Bytes) :
    (scope.valid_subject_bytes caller = ok false ∨ scope.validate_subject_pattern_bytes s = ok false →
      scope.subject_matches_bytes s caller profile = ok false) ∧
    (scope.subject_matches_bytes s caller profile = ok true ↔
      subject caller = true ∧ patternOK s = true ∧
      if roleKey.val <+: s.val then (s.drop 5#usize).val = profile.val else s.val = caller.val) := by
  simp only [subject_match_eq, subject_eq, pattern_eq, Result.ok.injEq, matchesSubject]
  split <;> cases subject caller <;> cases patternOK s <;> simp

/-- A proper extension of a prefix ending in a letter or digit must begin
with a separator. This distinguishes, for instance, gpu.a from gpu2. -/
theorem prefix_boundary (s t : Bytes) (hs : scopeOK s = true) (g : star s = false)
    (v : tag t = true) (nt : ¬ tagKey.val <+: s.val)
    (hp : (s.drop 7#usize).val <+: t.val)
    (lt : (s.drop 7#usize).val.length < t.val.length)
    (last : sep (byte (s.drop 7#usize) ((s.drop 7#usize).val.length - 1)) = false) :
    scope.scope_matches_bytes s t = ok (sep (byte t (s.drop 7#usize).val.length)) := by
  rw [((scope_matches_sound s t).2.2.2.2.1 hs g v).2 nt]
  simp only [boundedPrefix, hp, decide_true, Bool.true_and, last, ne_of_lt lt,
    decide_false, Bool.false_or, Bool.or_false]

def rank : EffectiveRole → Nat
  | .None => 0
  | .Watcher => 1
  | .Consumer => 2
  | .Admin => 3

def joinRole (a b : EffectiveRole) := if rank a < rank b then b else a

private theorem role_eq (a b : EffectiveRole) : role_max a b = ok (joinRole a b) := by
  cases a <;> cases b <;> rfl

def aggregate (r : EffectiveRole) (gs : List (Bool × EffectiveRole)) : Result EffectiveRole :=
  gs.foldlM (fun a g => effective_role_step a g.1 g.2) r

private theorem fold_roles (gs : List (Bool × EffectiveRole)) (a : EffectiveRole) :
    aggregate a gs = ok (((gs.filter Prod.fst).map Prod.snd).foldl joinRole a) := by
  unfold aggregate
  induction gs generalizing a with
  | nil => rfl
  | cons g gs ih =>
    rcases g with ⟨b, r⟩
    simp only [effective_role_step, role_eq] at ih
    cases b <;> simp [effective_role_step, role_eq, ih]

def level (n : Nat) : EffectiveRole :=
  if n = 1 then .Watcher else if n = 2 then .Consumer else if n = 3 then .Admin else .None

private theorem level_eq (c : Std.U8) : translate_seallink_level_code c = ok (level c.val) := by
  unfold translate_seallink_level_code level
  split <;> try rfl
  rename_i _ h1 h2 h3
  have h₁ : c.val ≠ 1 := fun e => h1 (by apply UScalar.eq_of_val_eq; exact e)
  have h₂ : c.val ≠ 2 := fun e => h2 (by apply UScalar.eq_of_val_eq; exact e)
  have h₃ : c.val ≠ 3 := fun e => h3 (by apply UScalar.eq_of_val_eq; exact e)
  simp [h₁, h₂, h₃]

structure GrantRecord where
  subject : Slice Std.U8
  scope : Slice Std.U8
  role : EffectiveRole

/-- Left fold with the wire caller's short-circuit subject check. -/
def foldGrants (sub profile target : Bytes) (acc : EffectiveRole) :
    List GrantRecord → Result EffectiveRole
  | [] => ok acc
  | g :: gs => do
    let hit ← scope.subject_matches_bytes g.subject sub profile
    let matched ← if hit then scope.scope_matches_bytes g.scope target else ok false
    let next ← scope.effective_role_step acc matched g.role
    foldGrants sub profile target next gs

def evalGrants (caller_sub caller_role_profile target_tag : Slice Std.U8)
    (grants : List GrantRecord) : Result EffectiveRole :=
  foldGrants caller_sub caller_role_profile target_tag .None grants

def applies (sub profile target : Bytes) (g : GrantRecord) : Prop :=
  scope.subject_matches_bytes g.subject sub profile = ok true ∧
  scope.scope_matches_bytes g.scope target = ok true

private theorem rank_join (a b : EffectiveRole) : rank (joinRole a b) = max (rank a) (rank b) := by
  cases a <;> cases b <;> rfl

private theorem ranks_unique {a b : EffectiveRole} (h : rank a = rank b) : a = b := by
  cases a <;> cases b <;> simp [rank] at *

/-- Characterize the maximum by all its upper bounds, including the initial role. -/
private theorem fold_max (sub profile target : Bytes) (gs : List GrantRecord) (a : EffectiveRole) :
    ∃ r, foldGrants sub profile target a gs = ok r ∧
      ∀ k, rank r ≤ k ↔ rank a ≤ k ∧
        ∀ g ∈ gs, applies sub profile target g → rank g.role ≤ k := by
  induction gs generalizing a with
  | nil => exact ⟨a, rfl, by simp⟩
  | cons g gs ih =>
    have step : ∃ b, foldGrants sub profile target a (g :: gs) =
        foldGrants sub profile target b gs ∧
        ∀ k, rank b ≤ k ↔ rank a ≤ k ∧ (applies sub profile target g → rank g.role ≤ k) := by
      rw [foldGrants, subject_match_eq]
      cases hs : matchesSubject g.subject sub profile
      · exact ⟨a, by simp [effective_role_step], by simp [applies, subject_match_eq, hs]⟩
      · cases ht : matchesTag g.scope target
        · exact ⟨a, by simp [matches_eq, ht, effective_role_step], by simp [applies, matches_eq, ht]⟩
        · exact ⟨joinRole a g.role, by simp [matches_eq, ht, effective_role_step, role_eq],
            by simp [applies, subject_match_eq, hs, matches_eq, ht, rank_join]⟩
    obtain ⟨b, hb, bk⟩ := step
    obtain ⟨r, hr, hk⟩ := ih b
    exact ⟨r, hb.trans hr, by simp [hk, bk, and_assoc]⟩

private theorem grants_max (sub profile target : Bytes) (gs : List GrantRecord) :
    ∃ r, evalGrants sub profile target gs = ok r ∧
      ∀ k, rank r ≤ k ↔ ∀ g ∈ gs, applies sub profile target g → rank g.role ≤ k := by
  simpa [evalGrants, rank] using fold_max sub profile target gs .None

theorem role_aggregation_and_seallink_level_sound (a b c : EffectiveRole) (hit : Bool)
    (code : Std.U8) (gs : List (Bool × EffectiveRole)) :
    scope.role_max a b = ok (joinRole a b) ∧ rank (joinRole a b) = max (rank a) (rank b) ∧
    scope.role_max a a = ok a ∧ scope.role_max a b = scope.role_max b a ∧
    scope.role_max (joinRole a b) c = scope.role_max a (joinRole b c) ∧
    scope.role_max .None a = ok a ∧ scope.role_max .Admin a = ok .Admin ∧
    scope.effective_role_step a hit b = ok (if hit then joinRole a b else a) ∧
    aggregate a gs = ok (((gs.filter Prod.fst).map Prod.snd).foldl joinRole a) ∧
    scope.translate_seallink_level_code code = ok (level code.val) ∧
    (∀ (sub profile target : Bytes) (grants : List GrantRecord), ∃ r,
      evalGrants sub profile target grants = ok r ∧
      (∀ k, rank r ≤ k ↔ ∀ g ∈ grants,
        scope.subject_matches_bytes g.subject sub profile = ok true →
        scope.scope_matches_bytes g.scope target = ok true → rank g.role ≤ k) ∧
      ((∀ g ∈ grants, ¬ applies sub profile target g) → r = .None) ∧
      (∀ more, ∃ r', evalGrants sub profile target (grants ++ more) = ok r' ∧ rank r ≤ rank r') ∧
      (∀ perm, grants.Perm perm → evalGrants sub profile target perm = ok r)) := by
  refine ⟨role_eq a b, rank_join a b, ?_, ?_, ?_, ?_, rfl, ?_, fold_roles gs a, level_eq code, ?_⟩
  · cases a <;> rfl
  · cases a <;> cases b <;> rfl
  · cases a <;> cases b <;> cases c <;> rfl
  · cases a <;> rfl
  · cases hit <;> simp [effective_role_step, role_eq]
  · intro sub profile target grants
    obtain ⟨r, hr, bound⟩ := grants_max sub profile target grants
    refine ⟨r, hr, by simpa only [applies, and_imp] using bound, ?_, ?_, ?_⟩
    · intro none
      apply ranks_unique
      exact Nat.eq_zero_of_le_zero ((bound 0).2 fun g mem h => (none g mem h).elim)
    · intro more
      obtain ⟨s, hs, bs⟩ := grants_max sub profile target (grants ++ more)
      exact ⟨s, hs, (bound _).2 fun g mem => (bs _).1 le_rfl g (List.mem_append_left _ mem)⟩
    · intro perm hp
      obtain ⟨s, hs, bs⟩ := grants_max sub profile target perm
      have eq : s = r := ranks_unique (le_antisymm
        ((bs _).2 fun g mem => (bound _).1 le_rfl g (hp.mem_iff.mpr mem))
        ((bound _).2 fun g mem => (bs _).1 le_rfl g (hp.mem_iff.mp mem)))
      exact eq ▸ hs

def withinSkew (iat exp now skew : Std.I64) : Prop :=
  0 < iat.val ∧ iat.val < exp.val ∧ 0 ≤ skew.val ∧
    iat.val - skew.val ≤ now.val ∧ now.val ≤ exp.val + skew.val

theorem claim_times_skew_sound (iat exp now skew : Std.I64) :
    (scope.check_claim_times iat exp now skew = ok (Ok ()) ↔ withinSkew iat exp now skew) ∧
    (scope.check_claim_times iat exp now skew = ok (Err .Unauthenticated) ↔
      ¬withinSkew iat exp now skew) ∧
    (scope.check_claim_times iat exp now skew = ok (Ok ()) ∨
      scope.check_claim_times iat exp now skew = ok (Err .Unauthenticated)) := by
  unfold withinSkew
  simp [check_claim_times]
  split
  · simp_all
  split
  · simp_all
  split
  · simp_all
  obtain ⟨low, sub, hv⟩ := sub_nonnegative iat skew (by omega) (by omega)
  simp [sub]
  split
  · simp_all; omega
  split
  · obtain ⟨delta, diff, hd⟩ := sub_nonnegative now exp (by omega) (by omega)
    simp [diff]
    omega
  · simp_all; omega

end HaligwardLeaseCore.Proofs.Scope
