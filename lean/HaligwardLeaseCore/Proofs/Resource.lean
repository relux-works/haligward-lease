import HaligwardLeaseCore.Proofs.SpecModel

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.Resource

open Common SpecModel

open resource policy

private theorem fence_check (t : Std.I64) :
    check_fencing_below_max t =
      ok (if 0 ≤ t.val ∧ t.val < MAX_INT64.val then Ok () else Err .InvalidTransition) := by
  have h := i64_bounds t
  simp [check_fencing_below_max, FencingToken.parse]
  split <;> simp [try_branch_ok, try_branch_err, from_residual_err, FencingToken.value,
    i64_eq, max_val]
  · omega
  split_ifs <;> first | rfl | omega

theorem fencing_strictly_monotonic (r out : ResourceSnapshot)
    (h : resource.grant_resource r = ok (Ok out)) :
    r.mode = .Manual ∧ r.state = .Available ∧ out.mode = .Manual ∧ out.state = .Leased ∧
    0 ≤ r.fencing_token.val ∧ r.fencing_token.val < MAX_INT64.val ∧
    out.fencing_token.val = r.fencing_token.val + 1 ∧
    r.fencing_token.val < out.fencing_token.val := by
  rcases r with ⟨m, s, t⟩
  cases m <;> cases s <;>
    simp [grant_resource, check_pool_mode_manual, check_resource_available, fence_check,
      try_branch_ok, try_branch_err, from_residual_err] at h ⊢
  split at h <;> simp [try_branch_ok, try_branch_err, from_residual_err] at h
  obtain ⟨v, hv, ho⟩ := result_bind_eq_ok h
  simp at ho
  subst out
  have hi := i64_add_ok_val hv
  simp at hi
  dsimp
  exact ⟨rfl, rfl, (by omega), (by omega), hi, by omega⟩

private theorem enable_iff (r out : ResourceSnapshot) :
    enable_resource r = ok (Ok out) ↔
      0 ≤ r.fencing_token.val ∧ r.fencing_token.val < MAX_INT64.val ∧
      (r.state = .Available ∨ r.state = .Disabled) ∧ out = {r with state := .Available} := by
  rcases r with ⟨m, s, t⟩
  simp only [enable_resource, fence_check, bind_ok]
  split <;> cases s <;> simp_all [try_branch_ok, try_branch_err, from_residual_err,
    eq_comm (a := out)]

theorem fencing_saturation_disables (r out : ResourceSnapshot) :
    (resource.end_resource_lease r = ok (Ok out) ↔
      r.state = .Leased ∧ 1 ≤ r.fencing_token.val ∧ out =
        match r.mode with
        | .Command => {r with state := .CleanupPending}
        | .Manual => reusable r) ∧
    (resource.enable_resource r = ok (Ok out) ↔
      0 ≤ r.fencing_token.val ∧ r.fencing_token.val < MAX_INT64.val ∧
      (r.state = .Available ∨ r.state = .Disabled) ∧ out = {r with state := .Available}) ∧
    (r.fencing_token.val < 0 → resource.enable_resource r = ok (Err .InvalidTransition)) ∧
    (r.fencing_token = MAX_INT64 →
      resource.enable_resource r = ok (Err .InvalidTransition) ∧
      (r.mode = .Manual → resource.grant_resource r = ok (Err .InvalidTransition)) ∧
      (r.mode = .Manual → r.state = .Leased →
        resource.end_resource_lease r = ok (Ok {r with state := .Disabled}))) := by
  refine ⟨?_, enable_iff r out, ?_, ?_⟩
  · rw [finish_refines]
    rcases r with ⟨m, s, t⟩
    cases s <;> cases m <;> simp [finish, eq_comm (a := out)] <;>
      split <;> simp_all
  · intro ht
    simp [enable_resource, fence_check, not_le.mpr ht, try_branch_err, from_residual_err]
  · rcases r with ⟨m, s, t⟩
    intro ht
    change t = MAX_INT64 at ht
    subst t
    cases m <;> cases s <;>
      simp [enable_resource, fence_check, grant_resource, check_pool_mode_manual,
        check_resource_available, finish_refines, finish, reusable, max_val,
        try_branch_ok, try_branch_err, from_residual_err]

theorem disable_if_saturated_sound (r : ResourceSnapshot) :
    (r.state = .Available → r.fencing_token = MAX_INT64 →
      resource.disable_if_saturated r = ok {r with state := .Disabled}) ∧
    (r.state ≠ .Available ∨ r.fencing_token ≠ MAX_INT64 →
      resource.disable_if_saturated r = ok r) := by
  rcases r with ⟨m, s, t⟩
  cases s <;> simp [disable_if_saturated]
  grind

theorem manual_single_active_lease_exclusion (r out : ResourceSnapshot) :
    (r.mode = .Manual → r.state = .Leased →
      resource.grant_resource r = ok (Err .InvalidTransition) ∧
      resource.disable_resource r = ok (Err .InvalidTransition)) ∧
    (resource.grant_resource r = ok (Ok out) →
      resource.grant_resource out = ok (Err .InvalidTransition) ∧
      resource.disable_resource out = ok (Err .InvalidTransition)) := by
  have blocked (x : ResourceSnapshot) (m : x.mode = .Manual) (s : x.state = .Leased) :
      grant_resource x = ok (Err .InvalidTransition) ∧ disable_resource x = ok (Err .InvalidTransition) := by
    simp [grant_resource, disable_resource, m, s, check_pool_mode_manual,
      check_resource_available, try_branch_ok, try_branch_err, from_residual_err]
  refine ⟨blocked r, fun h => ?_⟩
  obtain ⟨_, _, hm, hs, _⟩ := fencing_strictly_monotonic r out h
  exact blocked out hm hs

def inputsAccepted (x : AcquirePolicyInput) : Prop :=
  durationCheck x.duration_ns x.effective_max_lease_ns = Ok () ∧
  waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns = Ok () ∧
  x.tag_exists = true

private theorem recovery_iff (r out : ResourceSnapshot) (confirmation : StopConfirmation) :
    recover_resource r confirmation = ok (Ok out) ↔
      confirmation = .Confirmed ∧ r.mode = .Command ∧ r.state = .Quarantined ∧
      0 ≤ r.fencing_token.val ∧ out = reusable r := by
  rcases r with ⟨m, s, t⟩
  cases confirmation <;> cases m <;> cases s <;> simp [recover_resource, FencingToken.parse]
  split <;> simp_all [try_branch_ok, try_branch_err, from_residual_err, FencingToken.value,
    reusable, eq_comm (a := out)]
  split <;> simp_all

theorem command_pool_fail_closed (x : AcquirePolicyInput) (r out : ResourceSnapshot)
    (confirmation : StopConfirmation) :
    (x.pool_mode = .Command →
      (∀ v, policy.evaluate_acquire_policy x ≠ ok (Ok v)) ∧
      (inputsAccepted x → policy.evaluate_acquire_policy x = ok (Err .AdapterRequired))) ∧
    (r.mode = .Command → resource.grant_resource r = ok (Err .AdapterRequired)) ∧
    (resource.recover_resource r confirmation = ok (Ok out) ↔
      confirmation = .Confirmed ∧ r.mode = .Command ∧ r.state = .Quarantined ∧
      0 ≤ r.fencing_token.val ∧ out = reusable r) ∧
    (resource.recover_resource r .Confirmed = ok (Err .InvalidTransition) ↔
      r.mode ≠ .Command ∨ r.state ≠ .Quarantined ∨ r.fencing_token.val < 0) ∧
    (resource.recover_resource r .Unconfirmed = ok (Err .InvalidRequest)) ∧
    (r.mode = .Command → r.state = .Quarantined → 0 ≤ r.fencing_token.val →
      resource.recover_resource r .Confirmed = ok (Ok (reusable r)) ∧
      (r.fencing_token ≠ MAX_INT64 → (reusable r).state = .Available) ∧
      (r.fencing_token = MAX_INT64 → (reusable r).state = .Disabled) ∧
      (r.fencing_token.val < MAX_INT64.val →
        resource.recover_resource r .Confirmed = ok (Ok {r with state := .Available})) ∧
      (r.fencing_token = MAX_INT64 →
        resource.recover_resource r .Confirmed = ok (Ok {r with state := .Disabled}))) := by
  refine ⟨?_, ?_, recovery_iff r out confirmation, ?_, rfl, ?_⟩
  · intro hm
    constructor
    · intro v
      rw [evaluate_acquire_policy_refines_spec]
      unfold evalAcquire
      cases durationCheck x.duration_ns x.effective_max_lease_ns <;>
        cases waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns <;>
        cases x.tag_exists <;> simp [after, hm]
    · rintro ⟨hd, hw, ht⟩
      simp [evaluate_acquire_policy_refines_spec, evalAcquire, hd, hw, ht, hm, after]
  · intro hm
    simp [grant_resource, check_pool_mode_manual, hm, try_branch_err, from_residual_err]
  · rcases r with ⟨m, s, t⟩
    cases m <;> cases s <;> simp [recover_resource, FencingToken.parse]
    split <;> simp_all [try_branch_ok, try_branch_err, from_residual_err, FencingToken.value]
    split <;> simp <;> assumption
  · intro hm hs ht
    have recovers := (recovery_iff r (reusable r) .Confirmed).2 ⟨rfl, hm, hs, ht, rfl⟩
    refine ⟨recovers, ?_, ?_, ?_, ?_⟩
    · intro h; simp [reusable, h]
    · intro h; simp [reusable, h]
    · intro h
      have ne : r.fencing_token ≠ MAX_INT64 := fun e => ne_of_lt h (congrArg IScalar.val e)
      simpa [reusable, ne] using recovers
    · intro h; simpa [reusable, h] using recovers

def Preserves (x y : Coupled) : Prop :=
  CoupledValid y ∧ x.resource.fencing_token.val ≤ y.resource.fencing_token.val ∧
  (x.lease_state ≠ .Active → x.resource.fencing_token = y.resource.fencing_token →
    y.lease_state = x.lease_state ∧ y.request_state = x.request_state ∧ y.lease_token = x.lease_token)

private theorem admin_preserves {x : Coupled} {r : ResourceSnapshot} (valid : CoupledValid x)
    (idle : x.resource.state ≠ .Leased) (same : r.fencing_token = x.resource.fencing_token) :
    Preserves x {x with resource := r} := by
  have terminal : x.lease_state ≠ .Active := fun ha => idle (valid.owns.mp ha).1
  have settled : x.request_state ≠ .Leased := by
    rw [valid.linked]
    cases hs : x.lease_state <;> simp [hs, paired] at terminal ⊢
  exact ⟨⟨valid.linked, by simpa [same] using valid.bound, by simp [terminal, settled]⟩,
    by simp [same], fun _ _ => ⟨rfl, rfl, rfl⟩⟩

private theorem step_preserves {x y : Coupled} (valid : CoupledValid x) (step : LinkedStep x y) :
    Preserves x y := by
  cases step with
  | grant n d _ h =>
    obtain ⟨_, _, _, leased, lo, _, inc, lt⟩ := fencing_strictly_monotonic _ _ h
    refine ⟨⟨rfl, le_rfl, by simp [fresh, leased, inc]; omega⟩, lt.le, ?_⟩
    exact fun _ eq => (ne_of_lt lt (congrArg IScalar.val eq)).elim
  | endLease op n d h =>
    obtain ⟨v, same, token, _⟩ := end_preserves valid op n d h
    refine ⟨v, le_of_eq (congrArg IScalar.val same.symm), fun terminal _ => ?_⟩
    obtain ⟨hl, hq⟩ := terminal_pair x valid terminal op (companion op) x.lease_boot n d
    simp only [runCoupled, hl, hq, bind_ok] at h
    cases hs : x.lease_state <;> simp [hs] at terminal h <;> subst y <;> simp
  | disable h =>
    apply admin_preserves valid
    · intro leased; simp [disable_resource, leased] at h
    · cases hs : x.resource.state <;> simp [disable_resource, hs] at h <;> subst_vars <;> rfl
  | enable h =>
    obtain ⟨_, _, idle, rfl⟩ := (enable_iff _ _).mp h
    exact admin_preserves valid (by rcases idle with h | h <;> simp [h]) rfl
  | recover c h =>
    obtain ⟨_, _, hs, _, rfl⟩ := (recovery_iff _ _ _).mp h
    exact admin_preserves valid (by simp [hs]) rfl
  | refused => exact ⟨valid, le_rfl, fun _ _ => ⟨rfl, rfl, rfl⟩⟩

theorem history_preserves {x z : Coupled} (valid : CoupledValid x) (trace : LinkedHistory x z) :
    Preserves x z := by
  induction trace with
  | nil => exact ⟨valid, le_rfl, fun _ _ => ⟨rfl, rfl, rfl⟩⟩
  | @cons x y z step _ ih =>
    obtain ⟨vy, le, stable⟩ := step_preserves valid step
    obtain ⟨vz, le', stable'⟩ := ih vy
    refine ⟨vz, le_trans le le', fun terminal eq => ?_⟩
    have same : x.resource.fencing_token = y.resource.fencing_token := by
      apply IScalar.eq_of_val_eq
      rw [← eq] at le'
      exact le_antisymm le le'
    obtain ⟨hl, hq, ht⟩ := stable terminal same
    obtain ⟨hl', hq', ht'⟩ := stable' (hl ▸ terminal) (same.symm.trans eq)
    exact ⟨hl'.trans hl, hq'.trans hq, ht'.trans ht⟩

/-- Grant generation two, reject a competing grant and release the same pair. -/
theorem linked_witness :
    ∃ x y z : Coupled, CoupledValid x ∧ LinkedStep x y ∧ y.lease_state = .Active ∧
      grant_resource y.resource = ok (Err .InvalidTransition) ∧ LinkedStep y y ∧
      LinkedStep y z ∧ z.lease_state = .Released ∧ z.request_state = .Released ∧
      y.lease_token = z.lease_token ∧ LinkedHistory x z := by
  let x : Coupled := ⟨⟨.Manual, .Available, 1#i64⟩, .Released, 1#i64, .SameBoot, .Released⟩
  let y := fresh ⟨.Manual, .Leased, 2#i64⟩
  let z : Coupled := ⟨⟨.Manual, .Available, 2#i64⟩, .Released, 2#i64, .SameBoot, .Released⟩
  have grant : LinkedStep x y := by
    apply LinkedStep.grant 0#i64 1#i64
    · simp [request_refines, requestNext, due]
    · have add : 1#i64 + 1#i64 = ok 2#i64 := by
        obtain ⟨v, hv, val⟩ := spec_result
          (IScalar.add_spec (x := 1#i64) (y := 1#i64)
            (by simp [I64.min, I64.numBits]) (by simp [I64.max, I64.numBits]))
        have eq : v = 2#i64 := IScalar.eq_of_val_eq (by simpa using val)
        exact eq ▸ hv
      simp [x, grant_resource, check_pool_mode_manual, check_resource_available, fence_check,
        max_val, try_branch_ok, add]
  have denied : grant_resource y.resource = ok (Err .InvalidTransition) := by
    simp [y, fresh, grant_resource, check_pool_mode_manual, check_resource_available,
      try_branch_ok, try_branch_err, from_residual_err]
  have refused : LinkedStep y y := .refused (.inl denied)
  have release : LinkedStep y z := by
    apply LinkedStep.endLease .Release 0#i64 1#i64
    rw [coupled_fsm_refines_spec]
    simp [coupledStep, y, z, fresh, due, leaseNext, requestNext, companion,
      finish, reusable, max_val]
  exact ⟨x, y, z, ⟨rfl, le_rfl, by simp [x]⟩, grant, rfl, denied, refused, release,
    rfl, rfl, rfl, .cons grant (.cons refused (.cons release (.nil _)))⟩

end HaligwardLeaseCore.Proofs.Resource
