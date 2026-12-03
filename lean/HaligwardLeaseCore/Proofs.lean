import HaligwardLeaseCore.HaligwardLeaseCore

open Aeneas Aeneas.Std Result haligward_lease_core

namespace HaligwardLeaseCore.Proofs

/-! ## Core Combinator Lemmas for Aeneas `Result` & Rust `?` -/

private theorem result_bind_eq_ok {α β : Type} {r : Result α} {k : α → Result β} {y : β}
    (h : (do let x ← r; k x) = ok y) : ∃ x, r = ok x ∧ k x = ok y := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa using h⟩
  | vis e cont => simp at h
  | div => simp at h

private theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

private theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

private theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

private theorem i64_add_ok_val {a b c : Std.I64} (h : a + b = ok c) :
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

private theorem i64_sub_ok_val {a b c : Std.I64} (h : a - b = ok c) :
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

/-! ## 1. `fencing_strictly_monotonic` (`HL-THM-001`) -/

/-- Every accepted `grant_resource` requires `Manual`, `Available`, and `0 <= token < MAX_INT64`,
    transitions to `Leased`, and strictly increments `fencing_token` by 1 without wrap. -/
theorem fencing_strictly_monotonic (res res' : resource.ResourceSnapshot)
    (h : resource.grant_resource res = ok (core.result.Result.Ok res')) :
    res.mode = types.PoolMode.Manual ∧
    res.state = types.ResourceState.Available ∧
    res'.state = types.ResourceState.Leased ∧
    0 ≤ res.fencing_token.val ∧
    res.fencing_token.val < types.MAX_INT64.val ∧
    res'.fencing_token.val = res.fencing_token.val + 1 ∧
    res.fencing_token.val < res'.fencing_token.val := by
  unfold resource.grant_resource at h
  obtain ⟨rm, hrm, h⟩ := result_bind_eq_ok h
  cases rm with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok _ =>
    simp only [try_branch_ok, bind_ok] at h
    have h_man : res.mode = types.PoolMode.Manual := by
      unfold resource.check_pool_mode_manual at hrm
      cases hm : res.mode <;> simp [hm] at hrm ⊢
    obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok _ =>
      simp only [try_branch_ok, bind_ok] at h
      have h_avail : res.state = types.ResourceState.Available := by
        unfold resource.check_resource_available at hr0
        cases hs : res.state <;> simp [hs] at hr0 ⊢
      obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
      cases r1 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at h
        have h_bounds : 0 ≤ res.fencing_token.val ∧ res.fencing_token.val < types.MAX_INT64.val := by
          unfold resource.check_fencing_below_max at hr1
          split at hr1
          · simp at hr1
          · split at hr1
            · simp at hr1
            · rename_i h_nlt h_neq
              have h_lt_bound : res.fencing_token.val < 2 ^ (IScalarTy.I64.numBits - 1) := res.fencing_token.hBounds.2
              simp [IScalarTy.numBits] at h_lt_bound
              have h_max_val : types.MAX_INT64.val = 9223372036854775807 := by
                unfold types.MAX_INT64; decide
              have h_ne_val : res.fencing_token.val ≠ 9223372036854775807 := by
                intro heq
                apply h_neq
                apply IScalar.eq_of_val_eq
                rw [h_max_val]
                exact heq
              have h_ge : 0 ≤ res.fencing_token.val := by
                have : ¬ (res.fencing_token.val < 0) := fun hlt => h_nlt hlt
                omega
              rw [h_max_val]
              omega
        obtain ⟨tok', htok, h⟩ := result_bind_eq_ok h
        simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
        subst h
        have hval := i64_add_ok_val htok
        have h1 : (1#i64).val = 1 := by decide
        rw [h1] at hval
        refine ⟨h_man, h_avail, rfl, h_bounds.1, h_bounds.2, hval, ?_⟩
        dsimp only
        omega

/-! ## 2. `fencing_saturation_disables` (`HL-THM-002`) -/

/-- Ending a manual lease at `MAX_INT64` transitions the resource to `Disabled` (never `Available`),
    `enable_resource` refuses `InvalidTransition` at `MAX_INT64`, and `grant_resource` NEVER succeeds
    at `MAX_INT64` (refusing `InvalidTransition` on manual pools). -/
theorem fencing_saturation_disables (res : resource.ResourceSnapshot)
    (h_max : res.fencing_token = types.MAX_INT64) :
    (res.mode = types.PoolMode.Manual → res.state = types.ResourceState.Leased →
      resource.end_resource_lease res =
        ok (core.result.Result.Ok { res with state := types.ResourceState.Disabled })) ∧
    resource.enable_resource res =
      ok (core.result.Result.Err types.CoreError.InvalidTransition) ∧
    (∀ res', resource.grant_resource res ≠ ok (core.result.Result.Ok res')) ∧
    (res.mode = types.PoolMode.Manual →
      resource.grant_resource res =
        ok (core.result.Result.Err types.CoreError.InvalidTransition)) := by
  have h_not_lt_zero : ¬ (types.MAX_INT64 < 0#i64) := by
    unfold types.MAX_INT64; decide
  have h_not_lt_one : ¬ (types.MAX_INT64 < 1#i64) := by
    unfold types.MAX_INT64; decide
  have h_check_max : resource.check_fencing_below_max res.fencing_token =
      ok (core.result.Result.Err types.CoreError.InvalidTransition) := by
    unfold resource.check_fencing_below_max
    rw [h_max]
    simp [h_not_lt_zero]
  have h_manual_err : res.mode = types.PoolMode.Manual →
      resource.grant_resource res =
        ok (core.result.Result.Err types.CoreError.InvalidTransition) := by
    intro hmode
    unfold resource.grant_resource
    cases hs : res.state with
    | Available =>
      simp [hmode, resource.check_pool_mode_manual, resource.check_resource_available,
        try_branch_ok, bind_ok, h_check_max, try_branch_err, from_residual_err]
    | Leased | Disabled | CleanupPending | Quarantined =>
      simp [hmode, resource.check_pool_mode_manual, resource.check_resource_available,
        try_branch_ok, try_branch_err, bind_ok, from_residual_err]
  refine ⟨?_, ?_, ?_, h_manual_err⟩
  · intro hmode hstate
    unfold resource.end_resource_lease
    simp [hstate, hmode, h_max, h_not_lt_one]
  · unfold resource.enable_resource
    simp [h_check_max, try_branch_err, from_residual_err, bind_ok]
  · intro res' hok
    have hmono := fencing_strictly_monotonic res res' hok
    rw [h_max] at hmono
    omega

/-! ## 3. `manual_single_active_lease_exclusion` (`HL-THM-003`) -/

/-- Single-active-lease exclusion (state-level and two-contender atomic-grant trace):
    (1) Any `Leased` manual resource refuses both `grant_resource` and `disable_resource`;
    (2) After any committed `grant_resource r0 = ok (Ok r1)`, a second `grant_resource r1`
        ALWAYS fails with `InvalidTransition` and `r1` has strictly incremented `fencing_token`. -/
theorem manual_single_active_lease_exclusion (res r0 r1 : resource.ResourceSnapshot) :
    (res.mode = types.PoolMode.Manual → res.state = types.ResourceState.Leased →
      resource.grant_resource res =
        ok (core.result.Result.Err types.CoreError.InvalidTransition) ∧
      resource.disable_resource res =
        ok (core.result.Result.Err types.CoreError.InvalidTransition)) ∧
    (resource.grant_resource r0 = ok (core.result.Result.Ok r1) →
      resource.grant_resource r1 =
        ok (core.result.Result.Err types.CoreError.InvalidTransition) ∧
      r1.fencing_token.val = r0.fencing_token.val + 1) := by
  constructor
  · intro hmode h_leased
    constructor
    · unfold resource.grant_resource
      simp [hmode, h_leased, resource.check_pool_mode_manual, resource.check_resource_available,
        try_branch_ok, try_branch_err, bind_ok, from_residual_err]
    · unfold resource.disable_resource
      simp [h_leased]
  · intro hgrant
    have hmono := fencing_strictly_monotonic r0 r1 hgrant
    have hmode1 : r1.mode = types.PoolMode.Manual := by
      unfold resource.grant_resource at hgrant
      obtain ⟨rm, _, hgrant⟩ := result_bind_eq_ok hgrant
      cases rm with
      | Err _ => simp [try_branch_err, from_residual_err] at hgrant
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at hgrant
        obtain ⟨r_av, _, hgrant⟩ := result_bind_eq_ok hgrant
        cases r_av with
        | Err _ => simp [try_branch_err, from_residual_err] at hgrant
        | Ok _ =>
          simp only [try_branch_ok, bind_ok] at hgrant
          obtain ⟨r_f, _, hgrant⟩ := result_bind_eq_ok hgrant
          cases r_f with
          | Err _ => simp [try_branch_err, from_residual_err] at hgrant
          | Ok _ =>
            simp only [try_branch_ok, bind_ok] at hgrant
            obtain ⟨_, _, hgrant⟩ := result_bind_eq_ok hgrant
            simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at hgrant
            subst hgrant
            exact hmono.1
    refine ⟨?_, hmono.2.2.2.2.2.1⟩
    unfold resource.grant_resource
    simp [hmode1, hmono.2.2.1, resource.check_pool_mode_manual, resource.check_resource_available,
      try_branch_ok, try_branch_err, bind_ok, from_residual_err]

/-! ## 4. `command_pool_fail_closed` (`HL-THM-004`) -/

/-- Both `evaluate_acquire_policy` AND raw `grant_resource` fail closed on `Command`-mode pools
    (`grant_resource` unconditionally returns `AdapterRequired`), and `recover_resource` accepts
    ONLY `Command` + `Quarantined` with `confirm_stopped = true`. -/
theorem command_pool_fail_closed
    (inp : policy.AcquirePolicyInput) (v : policy.AcquireVerdict)
    (res res' : resource.ResourceSnapshot) (confirm : Bool) :
    (inp.pool_mode = types.PoolMode.Command →
      policy.evaluate_acquire_policy inp ≠ ok (core.result.Result.Ok v)) ∧
    (res.mode = types.PoolMode.Command →
      resource.grant_resource res =
        ok (core.result.Result.Err types.CoreError.AdapterRequired)) ∧
    (resource.recover_resource res confirm = ok (core.result.Result.Ok res') →
      confirm = true ∧ res.mode = types.PoolMode.Command ∧
      res.state = types.ResourceState.Quarantined) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hcmd h
    unfold policy.evaluate_acquire_policy at h
    obtain ⟨r0, _, h⟩ := result_bind_eq_ok h
    cases r0 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok _ =>
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r1, _, h⟩ := result_bind_eq_ok h
      cases r1 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at h
        obtain ⟨r2, _, h⟩ := result_bind_eq_ok h
        cases r2 with
        | Err e => simp [try_branch_err, from_residual_err] at h
        | Ok _ =>
          simp only [try_branch_ok, bind_ok] at h
          simp [hcmd, policy.check_pool_mode_admissible, try_branch_err, from_residual_err] at h
  · intro hcmd
    unfold resource.grant_resource
    simp [hcmd, resource.check_pool_mode_manual, try_branch_err, bind_ok, from_residual_err]
  · intro h
    unfold resource.recover_resource at h
    cases hconf : confirm with
    | false => simp [hconf] at h
    | true =>
      simp only [hconf, ↓reduceIte] at h
      cases hmode : res.mode with
      | Manual => simp [hmode] at h
      | Command =>
        simp only [hmode] at h
        cases hst : res.state with
        | Quarantined => exact ⟨rfl, rfl, rfl⟩
        | Available | Leased | Disabled | CleanupPending => simp [hst] at h

/-! ## 5. `terminal_states_irreversible` (`HL-THM-005`) -/

/-- Executable lease trace runner over Aeneas-extracted `lease_fsm.step_lease`. -/
def run_lease_trace (s : types.LeaseState) :
    List (lease_fsm.LeaseStepOp × Std.I64 × Std.I64) → Result types.LeaseState
  | [] => ok s
  | (op, now, deadline) :: rest => do
    let s' ← lease_fsm.step_lease s op now deadline
    run_lease_trace s' rest

/-- Executable request trace runner over Aeneas-extracted `lease_fsm.step_request`. -/
def run_request_trace (s : types.RequestState) :
    List (lease_fsm.RequestStepOp × Std.I64 × Std.I64) → Result types.RequestState
  | [] => ok s
  | (op, now, deadline) :: rest => do
    let s' ← lease_fsm.step_request s op now deadline
    run_request_trace s' rest

private theorem step_lease_preserves_terminal (s : types.LeaseState)
    (ht : lease_fsm.is_lease_terminal s = ok true)
    (op : lease_fsm.LeaseStepOp) (now deadline : Std.I64) :
    lease_fsm.step_lease s op now deadline = ok s := by
  cases s with
  | Active => simp [lease_fsm.is_lease_terminal] at ht
  | Released | Expired | Evicted =>
    cases op <;> simp [lease_fsm.step_lease, lease_fsm.evaluate_release, lease_fsm.evaluate_evict]

private theorem step_request_preserves_terminal (s : types.RequestState)
    (ht : lease_fsm.is_request_terminal s = ok true)
    (op : lease_fsm.RequestStepOp) (now deadline : Std.I64) :
    lease_fsm.step_request s op now deadline = ok s := by
  cases s with
  | Queued | Leased => simp [lease_fsm.is_request_terminal] at ht
  | Released | Expired | Evicted | Cancelled | TimedOut | Refused =>
    simp [lease_fsm.step_request]

/-- Once a lease or request enters any terminal state, no sequence of lifecycle steps
    can ever leave that terminal state. -/
theorem terminal_states_irreversible
    (ls : types.LeaseState) (hlt : lease_fsm.is_lease_terminal ls = ok true)
    (ltrace : List (lease_fsm.LeaseStepOp × Std.I64 × Std.I64))
    (rs : types.RequestState) (hrt : lease_fsm.is_request_terminal rs = ok true)
    (rtrace : List (lease_fsm.RequestStepOp × Std.I64 × Std.I64)) :
    run_lease_trace ls ltrace = ok ls ∧
    run_request_trace rs rtrace = ok rs := by
  constructor
  · induction ltrace with
    | nil => rfl
    | cons head tail ih =>
      rcases head with ⟨op, now, deadline⟩
      simp [run_lease_trace, step_lease_preserves_terminal ls hlt op now deadline, ih]
  · induction rtrace with
    | nil => rfl
    | cons head tail ih =>
      rcases head with ⟨op, now, deadline⟩
      simp [run_request_trace, step_request_preserves_terminal rs hrt op now deadline, ih]

/-! ## 6. `monotonic_deadline_inclusive_expiry` (`HL-THM-006`) -/

/-- Inclusive deadline boundary: at `monotonic_now >= deadline`, `is_deadline_reached` is `true`,
    `can_promote_waiter` is `false`, and `evaluate_renew` refuses an overdue active lease with
    `LeaseExpired` (assuming positive duration and non-negative clocks). -/
theorem monotonic_deadline_inclusive_expiry
    (req_state : types.RequestState) (now deadline : Std.I64)
    (h_due : now ≥ deadline)
    (inp : lease_fsm.RenewInput)
    (h_dur : inp.duration_ns > 0#i64)
    (h_now : ¬ (inp.monotonic_now < 0#i64))
    (h_granted : ¬ (inp.granted_monotonic_ns < 0#i64))
    (h_active : inp.lease_state = types.LeaseState.Active)
    (h_lease_due : inp.monotonic_now ≥ inp.current_hard_end_monotonic_ns) :
    lease_fsm.is_deadline_reached now deadline = ok true ∧
    lease_fsm.can_promote_waiter req_state now deadline = ok false ∧
    lease_fsm.evaluate_renew inp =
      ok (core.result.Result.Err types.CoreError.LeaseExpired) := by
  have h_dr : lease_fsm.is_deadline_reached now deadline = ok true := by
    unfold lease_fsm.is_deadline_reached
    simp [h_due]
  have h_lease_dr : lease_fsm.is_deadline_reached inp.monotonic_now inp.current_hard_end_monotonic_ns =
      ok true := by
    unfold lease_fsm.is_deadline_reached
    simp [h_lease_due]
  have h_not_le : ¬ (inp.duration_ns ≤ 0#i64) := by
    intro hle
    have h1 : inp.duration_ns.val > 0 := h_dur
    have h2 : inp.duration_ns.val ≤ 0 := hle
    omega
  refine ⟨h_dr, ?_, ?_⟩
  · unfold lease_fsm.can_promote_waiter
    cases req_state <;> simp [h_dr]
  · unfold lease_fsm.evaluate_renew
    simp [lease_fsm.check_renew_duration_positive, lease_fsm.check_renew_clocks_non_negative,
      lease_fsm.check_lease_active_for_renew, lease_fsm.check_lease_not_overdue,
      h_not_le, h_now, h_granted, h_active, h_lease_dr,
      try_branch_ok, try_branch_err, from_residual_err, bind_ok]

/-! ## 7. `renewal_bounded_by_caps` (`HL-THM-007`) -/

/-- Every accepted `evaluate_renew` satisfies: positive `duration_ns <= max_lease_ns`,
    active non-overdue lease, monotonic non-decreasing `new_hard_end >= current_hard_end`,
    and cumulative `new_duration_ns = new_hard_end - granted_monotonic_ns <= max_total_lease_ns`. -/
theorem renewal_bounded_by_caps (inp : lease_fsm.RenewInput) (v : lease_fsm.RenewVerdict)
    (h : lease_fsm.evaluate_renew inp = ok (core.result.Result.Ok v)) :
    0 < inp.duration_ns.val ∧
    inp.duration_ns.val ≤ inp.max_lease_ns.val ∧
    inp.lease_state = types.LeaseState.Active ∧
    inp.monotonic_now.val < inp.current_hard_end_monotonic_ns.val ∧
    inp.current_hard_end_monotonic_ns.val ≤ v.new_hard_end_monotonic_ns.val ∧
    v.new_duration_ns.val = v.new_hard_end_monotonic_ns.val - inp.granted_monotonic_ns.val ∧
    v.new_duration_ns.val ≤ inp.max_total_lease_ns.val := by
  unfold lease_fsm.evaluate_renew at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err e => simp [try_branch_err, from_residual_err] at h
  | Ok _ =>
    simp only [try_branch_ok, bind_ok] at h
    have h_pos : 0 < inp.duration_ns.val := by
      unfold lease_fsm.check_renew_duration_positive at hr0
      split at hr0
      · simp at hr0
      · rename_i hnotle
        have : ¬ (inp.duration_ns.val ≤ 0) := fun hle => hnotle hle
        omega
    obtain ⟨r1, _, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err e => simp [try_branch_err, from_residual_err] at h
    | Ok _ =>
      simp only [try_branch_ok, bind_ok] at h
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err e => simp [try_branch_err, from_residual_err] at h
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at h
        have h_act : inp.lease_state = types.LeaseState.Active := by
          unfold lease_fsm.check_lease_active_for_renew at hr2
          cases hs : inp.lease_state <;> simp [hs] at hr2 ⊢
        obtain ⟨r3, hr3, h⟩ := result_bind_eq_ok h
        cases r3 with
        | Err e => simp [try_branch_err, from_residual_err] at h
        | Ok _ =>
          simp only [try_branch_ok, bind_ok] at h
          have h_not_due : inp.monotonic_now.val < inp.current_hard_end_monotonic_ns.val := by
            unfold lease_fsm.check_lease_not_overdue lease_fsm.is_deadline_reached at hr3
            simp only [bind_ok] at hr3
            split at hr3
            · simp at hr3
            · rename_i hnotge
              have : ¬ (inp.monotonic_now.val ≥ inp.current_hard_end_monotonic_ns.val) :=
                fun hge => hnotge (by simpa using hge)
              omega
          obtain ⟨r4, hr4, h⟩ := result_bind_eq_ok h
          cases r4 with
          | Err e => simp [try_branch_err, from_residual_err] at h
          | Ok _ =>
            simp only [try_branch_ok, bind_ok] at h
            have h_single : inp.duration_ns.val ≤ inp.max_lease_ns.val := by
              unfold lease_fsm.check_renew_single_cap at hr4
              split at hr4
              · simp at hr4
              · rename_i hnotgt
                have : ¬ (inp.duration_ns.val > inp.max_lease_ns.val) := fun hgt => hnotgt hgt
                omega
            obtain ⟨cand, _, h⟩ := result_bind_eq_ok h
            obtain ⟨nh, hnh, h⟩ := result_bind_eq_ok h
            have h_nh_ge : inp.current_hard_end_monotonic_ns.val ≤ nh.val := by
              split at hnh
              · rename_i hgt
                simp only [Result.ok.injEq] at hnh
                subst hnh
                have : cand.val > inp.current_hard_end_monotonic_ns.val := hgt
                omega
              · simp only [Result.ok.injEq] at hnh
                subst hnh
                omega
            split at h
            · simp at h
            · obtain ⟨nd, hnd, h⟩ := result_bind_eq_ok h
              split at h
              · simp at h
              · rename_i hnotgt_total
                simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
                subst h
                have hnd_val := i64_sub_ok_val hnd
                have h_le_total : nd.val ≤ inp.max_total_lease_ns.val := by
                  have : ¬ (nd.val > inp.max_total_lease_ns.val) := fun hgt => hnotgt_total hgt
                  omega
                exact ⟨h_pos, h_single, h_act, h_not_due, h_nh_ge, hnd_val, h_le_total⟩

/-! ## 8. `cancel_vs_grant_mutual_exclusion` (`HL-THM-008`) -/

/-- Mutual exclusion across BOTH grant-vs-cancel race orders:
    (1) `evaluate_cancel` succeeds ONLY on non-overdue `Queued` requests -> `Cancelled`,
        and any resulting cancelled request can NEVER be promoted (`can_promote_waiter = false`);
    (2) Any `Leased`/`Released`/`Expired`/`Evicted` request is ALWAYS refused `RequestNotCancellable`;
    (3) `evaluate_cancel_with_outcome` replays the exact stored refusal code for `Refused` requests. -/
theorem cancel_vs_grant_mutual_exclusion
    (s s' : types.RequestState) (now deadline now2 deadline2 : Std.I64) (stored : types.CoreError) :
    (lease_fsm.evaluate_cancel s now deadline = ok (core.result.Result.Ok s') →
      s = types.RequestState.Queued ∧
      s' = types.RequestState.Cancelled ∧
      now.val < deadline.val ∧
      lease_fsm.can_promote_waiter s' now2 deadline2 = ok false) ∧
    ((s = types.RequestState.Leased ∨ s = types.RequestState.Released ∨
      s = types.RequestState.Expired ∨ s = types.RequestState.Evicted) →
      lease_fsm.evaluate_cancel s now deadline =
        ok (core.result.Result.Err types.CoreError.RequestNotCancellable)) ∧
    (lease_fsm.evaluate_cancel_with_outcome types.RequestState.Refused now deadline stored =
      ok (core.result.Result.Err stored)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h
    unfold lease_fsm.evaluate_cancel lease_fsm.evaluate_cancel_with_outcome at h
    cases s with
    | Queued =>
      unfold lease_fsm.is_deadline_reached at h
      simp only [bind_ok] at h
      split at h
      · simp at h
      · rename_i hnotge
        simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
        have hlt : now.val < deadline.val := by
          have : ¬ (now.val ≥ deadline.val) := fun hge => hnotge (by simpa using hge)
          omega
        subst h
        exact ⟨rfl, rfl, hlt, rfl⟩
    | Leased | Released | Expired | Evicted | Cancelled | TimedOut | Refused =>
      simp at h
  · intro hgr
    rcases hgr with rfl | rfl | rfl | rfl <;> rfl
  · rfl

/-! ## 9. `rbac_default_deny_and_ownership_isolation` (`HL-THM-009`) -/

/-- Strict default-deny, missing-target existence-oracle closure, and ownership isolation:
    (1) `guest` or disabled callers are ALWAYS refused `Forbidden`;
    (2) mismatched `requester_id != sub` is ALWAYS refused `Forbidden`;
    (3) zero-role callers on a found target are ALWAYS refused `Forbidden`;
    (4) `Watcher` on a found target is ALWAYS refused `Forbidden` on every mutating action;
    (5) `Consumer` on `LeaseRenew`/`LeaseCancel`/`LeaseRelease` with `is_owner = false`
        is ALWAYS refused `Forbidden`;
    (6) callers with `global_role = None` on a missing target are ALWAYS refused `Forbidden`. -/
theorem rbac_default_deny_and_ownership_isolation (inp : rbac.RbacEvalInput) :
    (inp.is_guest_or_disabled = true →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.requester_matches_sub = false →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = true →
      inp.global_role = types.EffectiveRole.None →
      inp.scoped_role = types.EffectiveRole.None →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = true →
      inp.global_role = types.EffectiveRole.Watcher →
      inp.scoped_role = types.EffectiveRole.Watcher →
      rbac.is_mutating_action inp.action = ok true →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = true →
      inp.scoped_role = types.EffectiveRole.Consumer →
      inp.is_owner = false →
      (inp.action = types.LeaseAction.LeaseRenew ∨
       inp.action = types.LeaseAction.LeaseCancel ∨
       inp.action = types.LeaseAction.LeaseRelease) →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = false →
      inp.global_role = types.EffectiveRole.None →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hg
    unfold rbac.evaluate_rbac
    simp [hg, rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]
  · intro hreq
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled <;>
      simp [hreq, rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
        try_branch_ok, try_branch_err, from_residual_err, bind_ok]
  · intro htf hgr hsr
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, hgr, hsr, rbac.check_not_guest_or_disabled,
          rbac.check_requester_bound, Bool.false_eq_true, ↓reduceIte,
          try_branch_ok, bind_ok, rbac.check_found_target_authority]
        cases inp.has_target_tag <;> cases inp.action <;> simp [bind_ok]
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]
  · intro htf hgr hsr hmut
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, hgr, hsr, rbac.check_not_guest_or_disabled,
          rbac.check_requester_bound, Bool.false_eq_true, ↓reduceIte,
          try_branch_ok, bind_ok, rbac.check_found_target_authority]
        cases hact : inp.action <;> simp [hact, rbac.is_mutating_action] at hmut ⊢ <;>
          cases inp.has_target_tag <;> simp [bind_ok]
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]
  · intro htf hsr hno hact
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, hsr, hno, rbac.check_not_guest_or_disabled,
          rbac.check_requester_bound, Bool.false_eq_true, ↓reduceIte,
          try_branch_ok, bind_ok, rbac.check_found_target_authority]
        rcases hact with ha | ha | ha <;> cases inp.has_target_tag <;> simp [ha, bind_ok]
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]
  · intro htf hgr
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp [htf, hgr, rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          rbac.check_missing_target_authority, try_branch_ok, bind_ok]
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]

/-! ## 10. `last_global_admin_self_lockout_guard` (`HL-THM-010`) -/

/-- Revoking an existing global `admin` grant when `<= 1` global admin remains ALWAYS refuses
    `InvalidTransition`, while revoking a nonexistent grant is idempotently `Ok(false)` even
    when `<= 1` global admin remains (SPEC-002 HL-RBAC-004). -/
theorem last_global_admin_self_lockout_guard (is_admin : Bool) (remaining : Std.I64)
    (h : remaining ≤ 1#i64) :
    rbac.evaluate_rbac_revoke true remaining =
      ok (core.result.Result.Err types.CoreError.InvalidTransition) ∧
    rbac.evaluate_rbac_revoke_checked true true remaining =
      ok (core.result.Result.Err types.CoreError.InvalidTransition) ∧
    rbac.evaluate_rbac_revoke_checked false is_admin remaining =
      ok (core.result.Result.Ok false) := by
  refine ⟨?_, ?_, ?_⟩
  · unfold rbac.evaluate_rbac_revoke rbac.evaluate_rbac_revoke_checked
    simp [h, try_branch_err, from_residual_err, bind_ok]
  · unfold rbac.evaluate_rbac_revoke_checked
    simp [h]
  · rfl

#print axioms fencing_strictly_monotonic
#print axioms fencing_saturation_disables
#print axioms manual_single_active_lease_exclusion
#print axioms command_pool_fail_closed
#print axioms terminal_states_irreversible
#print axioms monotonic_deadline_inclusive_expiry
#print axioms renewal_bounded_by_caps
#print axioms cancel_vs_grant_mutual_exclusion
#print axioms rbac_default_deny_and_ownership_isolation
#print axioms last_global_admin_self_lockout_guard

end HaligwardLeaseCore.Proofs
