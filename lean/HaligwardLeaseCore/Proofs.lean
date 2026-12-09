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

/-- Both `evaluate_acquire_policy` AND raw `grant_resource` fail closed on `Command`-mode pools,
    and `recover_resource` satisfies exact postconditions & refusals for every token range:
    (1) `evaluate_acquire_policy` NEVER succeeds (`≠ ok (Ok v)`) on any `Command` pool;
    (2) Once duration, wait, and tag guards pass, `evaluate_acquire_policy` on a `Command` pool
        returns exact `CoreError.AdapterRequired`;
    (3) `grant_resource` on a `Command` pool unconditionally returns `CoreError.AdapterRequired`;
    (4) `recover_resource` returns exact `Ok { res with state := Available }` for `0 <= token < MAX_INT64`,
        exact `Ok { res with state := Disabled }` at `token = MAX_INT64`, exact `Err InvalidRequest`
        when `confirm = false`, exact `Err InvalidTransition` for wrong mode/state/negative token,
        and succeeds ONLY when `confirm = true ∧ Command ∧ Quarantined ∧ 0 <= token`. -/
theorem command_pool_fail_closed
    (inp : policy.AcquirePolicyInput) (v : policy.AcquireVerdict)
    (res res' : resource.ResourceSnapshot) (confirm : Bool) :
    (inp.pool_mode = types.PoolMode.Command →
      policy.evaluate_acquire_policy inp ≠ ok (core.result.Result.Ok v)) ∧
    (inp.pool_mode = types.PoolMode.Command →
      0 < inp.duration_ns.val →
      inp.duration_ns.val ≤ inp.effective_max_lease_ns.val →
      ((inp.wait_mode = types.WaitMode.NoWait ∧ inp.wait_timeout_ns = 0#i64) ∨
       (inp.wait_mode = types.WaitMode.Wait ∧ 0 < inp.wait_timeout_ns.val ∧
        inp.wait_timeout_ns.val ≤ inp.effective_max_wait_ns.val)) →
      inp.tag_exists = true →
      policy.evaluate_acquire_policy inp =
        ok (core.result.Result.Err types.CoreError.AdapterRequired)) ∧
    (res.mode = types.PoolMode.Command →
      resource.grant_resource res =
        ok (core.result.Result.Err types.CoreError.AdapterRequired)) ∧
    (confirm = true → res.mode = types.PoolMode.Command →
      res.state = types.ResourceState.Quarantined →
      0 ≤ res.fencing_token.val → res.fencing_token ≠ types.MAX_INT64 →
      resource.recover_resource res confirm =
        ok (core.result.Result.Ok { res with state := types.ResourceState.Available })) ∧
    (confirm = true → res.mode = types.PoolMode.Command →
      res.state = types.ResourceState.Quarantined →
      res.fencing_token = types.MAX_INT64 →
      resource.recover_resource res confirm =
        ok (core.result.Result.Ok { res with state := types.ResourceState.Disabled })) ∧
    (confirm = false →
      resource.recover_resource res confirm =
        ok (core.result.Result.Err types.CoreError.InvalidRequest)) ∧
    (confirm = true →
      (res.mode = types.PoolMode.Manual ∨
       res.state ≠ types.ResourceState.Quarantined ∨
       res.fencing_token < 0#i64) →
      resource.recover_resource res confirm =
        ok (core.result.Result.Err types.CoreError.InvalidTransition)) ∧
    (resource.recover_resource res confirm = ok (core.result.Result.Ok res') →
      confirm = true ∧ res.mode = types.PoolMode.Command ∧
      res.state = types.ResourceState.Quarantined ∧
      0 ≤ res.fencing_token.val ∧
      res'.fencing_token = res.fencing_token ∧
      (res.fencing_token = types.MAX_INT64 → res'.state = types.ResourceState.Disabled) ∧
      (res.fencing_token ≠ types.MAX_INT64 → res'.state = types.ResourceState.Available)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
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
  · intro hcmd hdur_pos hdur_max hwait htag
    have h_not_le0 : ¬ (inp.duration_ns ≤ 0#i64) := by
      intro hle; have : inp.duration_ns.val ≤ 0 := hle; omega
    have h_not_gt_max : ¬ (inp.duration_ns > inp.effective_max_lease_ns) := by
      intro hgt; have : inp.duration_ns.val > inp.effective_max_lease_ns.val := hgt; omega
    have h_dur_ok : policy.check_acquire_duration inp.duration_ns inp.effective_max_lease_ns =
        ok (core.result.Result.Ok ()) := by
      unfold policy.check_acquire_duration
      simp [h_not_le0, h_not_gt_max]
    have h_wait_ok : policy.check_acquire_wait inp.wait_mode inp.wait_timeout_ns
        inp.effective_max_wait_ns = ok (core.result.Result.Ok ()) := by
      unfold policy.check_acquire_wait
      rcases hwait with ⟨hwm, hwt0⟩ | ⟨hwm, hwt_pos, hwt_max⟩
      · simp [hwm, hwt0]
      · have h_w_not_le0 : ¬ (inp.wait_timeout_ns ≤ 0#i64) := by
          intro hle; have : inp.wait_timeout_ns.val ≤ 0 := hle; omega
        have h_w_not_gt : ¬ (inp.wait_timeout_ns > inp.effective_max_wait_ns) := by
          intro hgt; have : inp.wait_timeout_ns.val > inp.effective_max_wait_ns.val := hgt; omega
        simp [hwm, h_w_not_le0, h_w_not_gt]
    unfold policy.evaluate_acquire_policy
    simp [h_dur_ok, h_wait_ok, htag, hcmd, policy.check_tag_exists,
      policy.check_pool_mode_admissible, try_branch_ok, try_branch_err,
      from_residual_err, bind_ok]
  · intro hcmd
    unfold resource.grant_resource
    simp [hcmd, resource.check_pool_mode_manual, try_branch_err, bind_ok, from_residual_err]
  · intro hconf hmode hst hge hne
    have hnotlt : ¬ (res.fencing_token < 0#i64) := by
      intro hlt; have : res.fencing_token.val < 0 := hlt; omega
    unfold resource.recover_resource
    simp [hconf, hmode, hst, hnotlt, hne]
  · intro hconf hmode hst hmax
    have hnotlt : ¬ (types.MAX_INT64 < 0#i64) := by
      unfold types.MAX_INT64; decide
    unfold resource.recover_resource
    simp [hconf, hmode, hst, hmax, hnotlt]
  · intro hconf
    unfold resource.recover_resource
    simp [hconf]
  · intro hconf hbad
    unfold resource.recover_resource
    simp only [hconf, ↓reduceIte]
    cases hmode : res.mode with
    | Manual => rfl
    | Command =>
      cases hst : res.state with
      | Available | Leased | Disabled | CleanupPending => rfl
      | Quarantined =>
        rcases hbad with hm | hs | hneg
        · rw [hmode] at hm; cases hm
        · exact absurd hst hs
        · simp [hneg]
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
        | Quarantined =>
          simp only [hst] at h
          split at h
          · simp at h
          · rename_i hnotlt
            have hge : 0 ≤ res.fencing_token.val := by
              have : ¬ (res.fencing_token.val < 0) := fun hlt => hnotlt hlt
              omega
            split at h
            · rename_i hmax
              simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
              subst h
              exact ⟨rfl, rfl, rfl, hge, rfl, fun _ => rfl, fun hne => absurd hmax hne⟩
            · rename_i hne
              simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at h
              subst h
              exact ⟨rfl, rfl, rfl, hge, rfl, fun hmax => absurd hmax hne, fun _ => rfl⟩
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

/-- Explicit constructor characterization AND trace-level irreversibility (no circular
    trust in `is_lease_terminal`/`is_request_terminal`):
    (1) `is_lease_terminal ls = ok true` iff `ls ∈ {Released, Expired, Evicted}`;
    (2) `is_request_terminal rs = ok true` iff `rs ∈ {Released, Expired, Evicted, Cancelled, TimedOut, Refused}`;
    (3) For every explicit terminal lease constructor, every trace of `step_lease` stays at `ls`;
    (4) For every explicit terminal request constructor, every trace of `step_request` stays at `rs`. -/
theorem terminal_states_irreversible
    (ls : types.LeaseState)
    (ltrace : List (lease_fsm.LeaseStepOp × Std.I64 × Std.I64))
    (rs : types.RequestState)
    (rtrace : List (lease_fsm.RequestStepOp × Std.I64 × Std.I64)) :
    (lease_fsm.is_lease_terminal ls = ok true ↔
      (ls = types.LeaseState.Released ∨
       ls = types.LeaseState.Expired ∨
       ls = types.LeaseState.Evicted)) ∧
    (lease_fsm.is_request_terminal rs = ok true ↔
      (rs = types.RequestState.Released ∨
       rs = types.RequestState.Expired ∨
       rs = types.RequestState.Evicted ∨
       rs = types.RequestState.Cancelled ∨
       rs = types.RequestState.TimedOut ∨
       rs = types.RequestState.Refused)) ∧
    ((ls = types.LeaseState.Released ∨
      ls = types.LeaseState.Expired ∨
      ls = types.LeaseState.Evicted) →
      run_lease_trace ls ltrace = ok ls) ∧
    ((rs = types.RequestState.Released ∨
      rs = types.RequestState.Expired ∨
      rs = types.RequestState.Evicted ∨
      rs = types.RequestState.Cancelled ∨
      rs = types.RequestState.TimedOut ∨
      rs = types.RequestState.Refused) →
      run_request_trace rs rtrace = ok rs) := by
  have hlt_iff : lease_fsm.is_lease_terminal ls = ok true ↔
      (ls = types.LeaseState.Released ∨
       ls = types.LeaseState.Expired ∨
       ls = types.LeaseState.Evicted) := by
    cases ls <;> simp [lease_fsm.is_lease_terminal]
  have hrt_iff : lease_fsm.is_request_terminal rs = ok true ↔
      (rs = types.RequestState.Released ∨
       rs = types.RequestState.Expired ∨
       rs = types.RequestState.Evicted ∨
       rs = types.RequestState.Cancelled ∨
       rs = types.RequestState.TimedOut ∨
       rs = types.RequestState.Refused) := by
    cases rs <;> simp [lease_fsm.is_request_terminal]
  refine ⟨hlt_iff, hrt_iff, ?_, ?_⟩
  · intro hls
    have hlt := hlt_iff.mpr hls
    induction ltrace with
    | nil => rfl
    | cons head tail ih =>
      rcases head with ⟨op, now, deadline⟩
      simp [run_lease_trace, step_lease_preserves_terminal ls hlt op now deadline, ih]
  · intro hrs
    have hrt := hrt_iff.mpr hrs
    induction rtrace with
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
    active non-overdue lease, exact `new_hard_end = max(current_hard_end, monotonic_now + duration_ns)`,
    monotonic non-decreasing `new_hard_end >= current_hard_end`, and cumulative
    `new_duration_ns = new_hard_end - granted_monotonic_ns <= max_total_lease_ns`. -/
theorem renewal_bounded_by_caps (inp : lease_fsm.RenewInput) (v : lease_fsm.RenewVerdict)
    (h : lease_fsm.evaluate_renew inp = ok (core.result.Result.Ok v)) :
    0 < inp.duration_ns.val ∧
    inp.duration_ns.val ≤ inp.max_lease_ns.val ∧
    inp.lease_state = types.LeaseState.Active ∧
    inp.monotonic_now.val < inp.current_hard_end_monotonic_ns.val ∧
    v.new_hard_end_monotonic_ns.val =
      max inp.current_hard_end_monotonic_ns.val (inp.monotonic_now.val + inp.duration_ns.val) ∧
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
            obtain ⟨cand, hcand, h⟩ := result_bind_eq_ok h
            have hcand_val := i64_add_ok_val hcand
            obtain ⟨nh, hnh, h⟩ := result_bind_eq_ok h
            have h_nh_max : nh.val =
                max inp.current_hard_end_monotonic_ns.val
                  (inp.monotonic_now.val + inp.duration_ns.val) ∧
                inp.current_hard_end_monotonic_ns.val ≤ nh.val := by
              split at hnh
              · rename_i hgt
                simp only [Result.ok.injEq] at hnh
                subst hnh
                have hgt_val : cand.val > inp.current_hard_end_monotonic_ns.val := hgt
                omega
              · rename_i hnotgt
                simp only [Result.ok.injEq] at hnh
                subst hnh
                have hle_val : ¬ (cand.val > inp.current_hard_end_monotonic_ns.val) :=
                  fun hgt => hnotgt hgt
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
                exact ⟨h_pos, h_single, h_act, h_not_due, h_nh_max.1, h_nh_max.2, hnd_val, h_le_total⟩

/-! ## 8. `cancel_vs_grant_mutual_exclusion` (`HL-THM-008`) -/

/-- Exact cancellation soundness, completeness, deadline refusal, and terminal replay directly
    on production-called `evaluate_cancel_with_outcome` for EVERY `stored : CoreError`,
    deriving the `evaluate_cancel` wrapper afterward:
    (1) `evaluate_cancel_with_outcome` succeeds iff `Queued ∧ now < deadline`, producing `Cancelled`
        (which is never promotable);
    (2) `Queued` at or past deadline (`now >= deadline`) refuses `RequestTimedOut`;
    (3) `Leased`/`Released`/`Expired`/`Evicted` always refuse `RequestNotCancellable`;
    (4) `Cancelled`, `TimedOut`, and `Refused` replay `RequestCancelled`, `RequestTimedOut`, and `stored`;
    (5) `evaluate_cancel` equals `evaluate_cancel_with_outcome` with `InvalidTransition`. -/
theorem cancel_vs_grant_mutual_exclusion
    (s s' : types.RequestState) (now deadline now2 deadline2 : Std.I64) (stored : types.CoreError) :
    (lease_fsm.evaluate_cancel_with_outcome s now deadline stored = ok (core.result.Result.Ok s') ↔
      (s = types.RequestState.Queued ∧
       s' = types.RequestState.Cancelled ∧
       now.val < deadline.val)) ∧
    (s' = types.RequestState.Cancelled →
      lease_fsm.can_promote_waiter s' now2 deadline2 = ok false) ∧
    (now ≥ deadline →
      lease_fsm.evaluate_cancel_with_outcome types.RequestState.Queued now deadline stored =
        ok (core.result.Result.Err types.CoreError.RequestTimedOut)) ∧
    ((s = types.RequestState.Leased ∨ s = types.RequestState.Released ∨
      s = types.RequestState.Expired ∨ s = types.RequestState.Evicted) →
      lease_fsm.evaluate_cancel_with_outcome s now deadline stored =
        ok (core.result.Result.Err types.CoreError.RequestNotCancellable)) ∧
    (lease_fsm.evaluate_cancel_with_outcome types.RequestState.Cancelled now deadline stored =
      ok (core.result.Result.Err types.CoreError.RequestCancelled)) ∧
    (lease_fsm.evaluate_cancel_with_outcome types.RequestState.TimedOut now deadline stored =
      ok (core.result.Result.Err types.CoreError.RequestTimedOut)) ∧
    (lease_fsm.evaluate_cancel_with_outcome types.RequestState.Refused now deadline stored =
      ok (core.result.Result.Err stored)) ∧
    (lease_fsm.evaluate_cancel s now deadline =
      lease_fsm.evaluate_cancel_with_outcome s now deadline types.CoreError.InvalidTransition) := by
  refine ⟨?_, ?_, ?_, ?_, rfl, rfl, rfl, rfl⟩
  · constructor
    · intro h
      unfold lease_fsm.evaluate_cancel_with_outcome at h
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
          exact ⟨rfl, rfl, hlt⟩
      | Leased | Released | Expired | Evicted | Cancelled | TimedOut | Refused =>
        simp at h
    · rintro ⟨rfl, rfl, hlt⟩
      have hnotge : ¬ (now ≥ deadline) := by
        intro hge; have : now.val ≥ deadline.val := hge; omega
      unfold lease_fsm.evaluate_cancel_with_outcome lease_fsm.is_deadline_reached
      simp [hnotge]
  · intro hc; subst hc; rfl
  · intro hdue
    unfold lease_fsm.evaluate_cancel_with_outcome lease_fsm.is_deadline_reached
    simp [hdue]
  · intro hgr
    rcases hgr with rfl | rfl | rfl | rfl <;> rfl

/-! ## 9. `rbac_default_deny_and_ownership_isolation` (`HL-THM-009`) -/

/-- Strict default-deny, missing-target existence-oracle closure, explicit mutating-action
    characterization, and ownership isolation:
    (1) `guest` or disabled callers are ALWAYS refused `Forbidden`;
    (2) mismatched `requester_id != sub` is ALWAYS refused `Forbidden`;
    (3) zero-role callers on a found target are ALWAYS refused `Forbidden`;
    (4) `is_mutating_action` matches the exact 13 mutating `LeaseAction` constructors;
    (5) ANY found-target caller with `global_role ∈ {None, Watcher}` and `scoped_role ∈ {None, Watcher}`
        (including scoped-only watcher `(None, Watcher)`, global-only watcher `(Watcher, None)`,
        and dual watcher `(Watcher, Watcher)`) is ALWAYS refused `Forbidden` on every mutating action;
    (6) `Consumer` on `LeaseRenew`/`LeaseCancel`/`LeaseRelease` with `is_owner = false`
        is ALWAYS refused `Forbidden`;
    (7) callers with `global_role = None` on a missing target are ALWAYS refused `Forbidden`. -/
theorem rbac_default_deny_and_ownership_isolation (inp : rbac.RbacEvalInput) :
    (inp.is_guest_or_disabled = true →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.requester_matches_sub = false →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = true →
      inp.global_role = types.EffectiveRole.None →
      inp.scoped_role = types.EffectiveRole.None →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (rbac.is_mutating_action inp.action = ok true ↔
      (inp.action = types.LeaseAction.ResourceAdd ∨
       inp.action = types.LeaseAction.ResourceDisable ∨
       inp.action = types.LeaseAction.ResourceEnable ∨
       inp.action = types.LeaseAction.ResourceRecover ∨
       inp.action = types.LeaseAction.PoolConfigure ∨
       inp.action = types.LeaseAction.LeaseAcquire ∨
       inp.action = types.LeaseAction.LeaseWait ∨
       inp.action = types.LeaseAction.LeaseRenew ∨
       inp.action = types.LeaseAction.LeaseCancel ∨
       inp.action = types.LeaseAction.LeaseRelease ∨
       inp.action = types.LeaseAction.LeaseEvict ∨
       inp.action = types.LeaseAction.RbacGrant ∨
       inp.action = types.LeaseAction.RbacRevoke)) ∧
    (inp.target_found = true →
      (inp.global_role = types.EffectiveRole.None ∨ inp.global_role = types.EffectiveRole.Watcher) →
      (inp.scoped_role = types.EffectiveRole.None ∨ inp.scoped_role = types.EffectiveRole.Watcher) →
      (inp.action = types.LeaseAction.ResourceAdd ∨
       inp.action = types.LeaseAction.ResourceDisable ∨
       inp.action = types.LeaseAction.ResourceEnable ∨
       inp.action = types.LeaseAction.ResourceRecover ∨
       inp.action = types.LeaseAction.PoolConfigure ∨
       inp.action = types.LeaseAction.LeaseAcquire ∨
       inp.action = types.LeaseAction.LeaseWait ∨
       inp.action = types.LeaseAction.LeaseRenew ∨
       inp.action = types.LeaseAction.LeaseCancel ∨
       inp.action = types.LeaseAction.LeaseRelease ∨
       inp.action = types.LeaseAction.LeaseEvict ∨
       inp.action = types.LeaseAction.RbacGrant ∨
       inp.action = types.LeaseAction.RbacRevoke) →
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
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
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
  · cases inp.action <;> simp [rbac.is_mutating_action]
  · intro htf hgr hsr hact
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, rbac.check_not_guest_or_disabled,
          rbac.check_requester_bound, Bool.false_eq_true, ↓reduceIte,
          try_branch_ok, bind_ok, rbac.check_found_target_authority]
        rcases hgr with hgr | hgr <;> rcases hsr with hsr | hsr <;>
          rcases hact with ha | ha | ha | ha | ha | ha | ha | ha | ha | ha | ha | ha | ha <;>
          cases inp.has_target_tag <;> simp [hgr, hsr, ha, bind_ok]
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
    `InvalidTransition`, revoking a nonexistent grant is idempotently `Ok(false)` for ALL
    admin counts, and revoking a non-last or non-global-admin existing grant succeeds with `Ok(true)`
    (SPEC-002 HL-RBAC-004, FSPEC-001 HL-FCORE-020). -/
theorem last_global_admin_self_lockout_guard (is_admin : Bool) (remaining : Std.I64) :
    (remaining ≤ 1#i64 →
      rbac.evaluate_rbac_revoke true remaining =
        ok (core.result.Result.Err types.CoreError.InvalidTransition)) ∧
    (remaining ≤ 1#i64 →
      rbac.evaluate_rbac_revoke_checked true true remaining =
        ok (core.result.Result.Err types.CoreError.InvalidTransition)) ∧
    rbac.evaluate_rbac_revoke_checked false is_admin remaining =
      ok (core.result.Result.Ok false) ∧
    ((is_admin = false ∨ 1 < remaining.val) →
      rbac.evaluate_rbac_revoke_checked true is_admin remaining =
        ok (core.result.Result.Ok true)) := by
  refine ⟨?_, ?_, rfl, ?_⟩
  · intro h
    unfold rbac.evaluate_rbac_revoke rbac.evaluate_rbac_revoke_checked
    simp [h, try_branch_err, from_residual_err, bind_ok]
  · intro h
    unfold rbac.evaluate_rbac_revoke_checked
    simp [h]
  · intro hok
    unfold rbac.evaluate_rbac_revoke_checked
    rcases hok with rfl | hgt
    · simp
    · have hnotle : ¬ (remaining ≤ 1#i64) := by
        intro hle
        have h1 : remaining.val ≤ (1#i64).val := hle
        have h2 : (1#i64).val = 1 := by decide
        omega
      cases is_admin <;> simp [hnotle]

/-! ## 11. `pool_policy_bounds_sound` (`HL-CORE-003`) -/

/-- Every accepted `validate_pool_policy` guarantees strictly positive `max_lease_ns` and
    `max_wait_ns`, `max_total_lease_ns >= max_lease_ns`, non-negative `priority`, and
    `max_active >= 1` whenever `has_max_active = true` (`SPEC-001 HL-CORE-003`). -/
theorem pool_policy_bounds_sound (p : policy.PoolPolicyBounds)
    (h : policy.validate_pool_policy p = ok (core.result.Result.Ok ())) :
    0 < p.max_lease_ns.val ∧
    p.max_lease_ns.val ≤ p.max_total_lease_ns.val ∧
    0 < p.max_wait_ns.val ∧
    0 ≤ p.priority.val ∧
    (p.has_max_active = true → 1 ≤ p.max_active.val) := by
  unfold policy.validate_pool_policy at h
  obtain ⟨r0, hr0, h⟩ := result_bind_eq_ok h
  cases r0 with
  | Err _ => simp [try_branch_err, from_residual_err] at h
  | Ok _ =>
    simp only [try_branch_ok, bind_ok] at h
    have h_ml : 0 < p.max_lease_ns.val := by
      unfold policy.check_policy_max_lease at hr0
      split at hr0
      · simp at hr0
      · rename_i hnotle
        have : ¬ (p.max_lease_ns.val ≤ 0) := fun hle => hnotle hle
        omega
    obtain ⟨r1, hr1, h⟩ := result_bind_eq_ok h
    cases r1 with
    | Err _ => simp [try_branch_err, from_residual_err] at h
    | Ok _ =>
      simp only [try_branch_ok, bind_ok] at h
      have h_mt : p.max_lease_ns.val ≤ p.max_total_lease_ns.val := by
        unfold policy.check_policy_max_total at hr1
        split at hr1
        · simp at hr1
        · rename_i hnotlt
          have : ¬ (p.max_total_lease_ns.val < p.max_lease_ns.val) := fun hlt => hnotlt hlt
          omega
      obtain ⟨r2, hr2, h⟩ := result_bind_eq_ok h
      cases r2 with
      | Err _ => simp [try_branch_err, from_residual_err] at h
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at h
        have h_mw : 0 < p.max_wait_ns.val := by
          unfold policy.check_policy_max_wait at hr2
          split at hr2
          · simp at hr2
          · rename_i hnotle
            have : ¬ (p.max_wait_ns.val ≤ 0) := fun hle => hnotle hle
            omega
        obtain ⟨r3, hr3, h⟩ := result_bind_eq_ok h
        cases r3 with
        | Err _ => simp [try_branch_err, from_residual_err] at h
        | Ok _ =>
          simp only [try_branch_ok, bind_ok] at h
          have h_pr : 0 ≤ p.priority.val := by
            unfold policy.check_policy_priority at hr3
            split at hr3
            · simp at hr3
            · rename_i hnotlt
              have : ¬ (p.priority.val < 0) := fun hlt => hnotlt hlt
              omega
          obtain ⟨r4, hr4, h⟩ := result_bind_eq_ok h
          cases r4 with
          | Err _ => simp [try_branch_err, from_residual_err] at h
          | Ok _ =>
            have h_ma : p.has_max_active = true → 1 ≤ p.max_active.val := by
              intro hhas
              unfold policy.check_policy_max_active at hr4
              simp only [hhas, ↓reduceIte] at hr4
              split at hr4
              · simp at hr4
              · rename_i hnotlt
                have : ¬ (p.max_active.val < 1) := fun hlt => hnotlt hlt
                omega
            exact ⟨h_ml, h_mt, h_mw, h_pr, h_ma⟩

/-! ## 12. `waiter_outranks_strict_order` (`HL-CORE-004`) -/

private theorem waiter_outranks_iff (pa sa pb sb : Std.I64) :
    policy.waiter_outranks pa sa pb sb = ok true ↔
      (pa.val > pb.val ∨ (pa.val = pb.val ∧ sa.val < sb.val)) := by
  unfold policy.waiter_outranks
  by_cases hpeq : pa = pb
  · subst hpeq
    simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Result.ok.injEq,
      decide_eq_true_eq, true_and]
    constructor
    · intro hlt; exact Or.inr hlt
    · intro h
      rcases h with hgt | hlt
      · omega
      · exact hlt
  · have hne_val : pa.val ≠ pb.val := fun hv => hpeq (IScalar.eq_of_val_eq hv)
    have hbne : (pa != pb) = true := by
      simp [bne_iff_ne, hpeq]
    simp only [hbne, ↓reduceIte, Result.ok.injEq, decide_eq_true_eq]
    constructor
    · intro hgt; exact Or.inl hgt
    · intro h
      rcases h with hgt | ⟨heq, _⟩
      · exact hgt
      · exact absurd heq hne_val

private theorem waiter_outranks_eq_false_of_not_true (pa sa pb sb : Std.I64)
    (h : policy.waiter_outranks pa sa pb sb ≠ ok true) :
    policy.waiter_outranks pa sa pb sb = ok false := by
  unfold policy.waiter_outranks at h ⊢
  split at h <;> split <;> rename_i h1 h2
  · cases hb : decide (pa > pb)
    · rfl
    · rw [hb] at h; exact absurd rfl h
  · exact absurd h1 h2
  · exact absurd h2 h1
  · cases hb : decide (sa < sb)
    · rfl
    · rw [hb] at h; exact absurd rfl h

/-- `waiter_outranks` is a strict total order (irreflexive, asymmetric, transitive)
    ordering waiters by priority descending and FIFO queue sequence ascending (`SPEC-001 HL-CORE-004`). -/
theorem waiter_outranks_strict_order (pa sa pb sb pc sc : Std.I64) :
    policy.waiter_outranks pa sa pa sa = ok false ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pa sa = ok false) ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pc sc = ok true →
      policy.waiter_outranks pa sa pc sc = ok true) ∧
    (pa.val > pb.val → policy.waiter_outranks pa sa pb sb = ok true) ∧
    (pa = pb → sa.val < sb.val → policy.waiter_outranks pa sa pb sb = ok true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · apply waiter_outranks_eq_false_of_not_true
    intro htrue
    rw [waiter_outranks_iff] at htrue
    omega
  · intro hab
    rw [waiter_outranks_iff] at hab
    apply waiter_outranks_eq_false_of_not_true
    intro htrue
    rw [waiter_outranks_iff] at htrue
    omega
  · intro hab hbc
    rw [waiter_outranks_iff] at hab hbc ⊢
    omega
  · intro hgt
    rw [waiter_outranks_iff]
    exact Or.inl hgt
  · intro hpeq hlt
    subst hpeq
    rw [waiter_outranks_iff]
    exact Or.inr ⟨rfl, hlt⟩

/-! ## 13. `queue_sequence_exhaustion_fail_closed` (`HL-CORE-010`) -/

/-- Queue sequence saturation (`next_queue_sequence == MAX_INT64`) ALWAYS refuses
    `QueueSequenceExhausted` in `check_queue_capacity`, prevents `evaluate_acquire_policy`
    from enqueueing a waiter, AND causes the outer `evaluate_acquire_policy` to return exact
    `Err CoreError.QueueSequenceExhausted` under valid admission guards (`SPEC-001 HL-CORE-010`). -/
theorem queue_sequence_exhaustion_fail_closed
    (tag_seq class_seq : Std.I64) (has_class : Bool)
    (inp : policy.AcquirePolicyInput) :
    (tag_seq = types.MAX_INT64 →
      policy.check_queue_capacity tag_seq has_class class_seq =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted)) ∧
    (has_class = true → class_seq = types.MAX_INT64 →
      policy.check_queue_capacity tag_seq has_class class_seq =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted)) ∧
    (inp.can_grant_now = false → inp.wait_mode = types.WaitMode.Wait →
      (inp.tag_next_queue_seq = types.MAX_INT64 ∨
        (inp.has_class = true ∧ inp.class_next_queue_seq = types.MAX_INT64)) →
      policy.evaluate_acquire_policy inp ≠
        ok (core.result.Result.Ok policy.AcquireVerdict.Enqueue)) ∧
    (0 < inp.duration_ns.val →
      inp.duration_ns.val ≤ inp.effective_max_lease_ns.val →
      inp.wait_mode = types.WaitMode.Wait →
      0 < inp.wait_timeout_ns.val →
      inp.wait_timeout_ns.val ≤ inp.effective_max_wait_ns.val →
      inp.tag_exists = true →
      inp.pool_mode = types.PoolMode.Manual →
      inp.all_resources_disabled = false →
      inp.can_grant_now = false →
      (inp.tag_next_queue_seq = types.MAX_INT64 ∨
        (inp.has_class = true ∧ inp.class_next_queue_seq = types.MAX_INT64)) →
      policy.evaluate_acquire_policy inp =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted)) := by
  have h_not_lt_one : ¬ (types.MAX_INT64 < 1#i64) := by
    unfold types.MAX_INT64; decide
  have h_tag_max : ∀ t hc cs, t = types.MAX_INT64 →
      policy.check_queue_capacity t hc cs =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted) := by
    intro t hc cs ht
    subst ht
    unfold policy.check_queue_capacity
    simp [h_not_lt_one]
  have h_cls_max : ∀ t hc cs, hc = true → cs = types.MAX_INT64 →
      policy.check_queue_capacity t hc cs =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted) := by
    intro t hc cs hhc hcs
    subst hhc hcs
    unfold policy.check_queue_capacity
    by_cases h1 : t < 1#i64
    · simp [h1]
    · by_cases h2 : t = types.MAX_INT64
      · simp [h2]
      · simp [h1, h2, h_not_lt_one]
  refine ⟨h_tag_max tag_seq has_class class_seq, h_cls_max tag_seq has_class class_seq, ?_, ?_⟩
  · intro hno hwait hsat hok
    have hcap : policy.check_queue_capacity inp.tag_next_queue_seq inp.has_class inp.class_next_queue_seq =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted) := by
      rcases hsat with ht | ⟨hhc, hcs⟩
      · exact h_tag_max _ _ _ ht
      · exact h_cls_max _ _ _ hhc hcs
    unfold policy.evaluate_acquire_policy at hok
    obtain ⟨r0, _, hok⟩ := result_bind_eq_ok hok
    cases r0 with
    | Err _ => simp [try_branch_err, from_residual_err] at hok
    | Ok _ =>
      simp only [try_branch_ok, bind_ok] at hok
      obtain ⟨r1, _, hok⟩ := result_bind_eq_ok hok
      cases r1 with
      | Err _ => simp [try_branch_err, from_residual_err] at hok
      | Ok _ =>
        simp only [try_branch_ok, bind_ok] at hok
        obtain ⟨r2, _, hok⟩ := result_bind_eq_ok hok
        cases r2 with
        | Err _ => simp [try_branch_err, from_residual_err] at hok
        | Ok _ =>
          simp only [try_branch_ok, bind_ok] at hok
          obtain ⟨r3, _, hok⟩ := result_bind_eq_ok hok
          cases r3 with
          | Err _ => simp [try_branch_err, from_residual_err] at hok
          | Ok _ =>
            simp only [try_branch_ok, bind_ok] at hok
            obtain ⟨r4, _, hok⟩ := result_bind_eq_ok hok
            cases r4 with
            | Err _ => simp [try_branch_err, from_residual_err] at hok
            | Ok _ =>
              simp [try_branch_ok, bind_ok, hno, hwait, hcap, try_branch_err, from_residual_err] at hok
  · intro hdur_pos hdur_max hwait hwt_pos hwt_max htag hman hnotdis hno hsat
    have h_dur_not_le0 : ¬ (inp.duration_ns ≤ 0#i64) := by
      intro hle; have : inp.duration_ns.val ≤ 0 := hle; omega
    have h_dur_not_gt : ¬ (inp.duration_ns > inp.effective_max_lease_ns) := by
      intro hgt; have : inp.duration_ns.val > inp.effective_max_lease_ns.val := hgt; omega
    have h_dur_ok : policy.check_acquire_duration inp.duration_ns inp.effective_max_lease_ns =
        ok (core.result.Result.Ok ()) := by
      unfold policy.check_acquire_duration
      simp [h_dur_not_le0, h_dur_not_gt]
    have h_wt_not_le0 : ¬ (inp.wait_timeout_ns ≤ 0#i64) := by
      intro hle; have : inp.wait_timeout_ns.val ≤ 0 := hle; omega
    have h_wt_not_gt : ¬ (inp.wait_timeout_ns > inp.effective_max_wait_ns) := by
      intro hgt; have : inp.wait_timeout_ns.val > inp.effective_max_wait_ns.val := hgt; omega
    have h_wait_ok : policy.check_acquire_wait types.WaitMode.Wait inp.wait_timeout_ns
        inp.effective_max_wait_ns = ok (core.result.Result.Ok ()) := by
      unfold policy.check_acquire_wait
      simp [h_wt_not_le0, h_wt_not_gt]
    have hcap : policy.check_queue_capacity inp.tag_next_queue_seq inp.has_class inp.class_next_queue_seq =
        ok (core.result.Result.Err types.CoreError.QueueSequenceExhausted) := by
      rcases hsat with ht | ⟨hhc, hcs⟩
      · exact h_tag_max _ _ _ ht
      · exact h_cls_max _ _ _ hhc hcs
    unfold policy.evaluate_acquire_policy
    simp [h_dur_ok, h_wait_ok, htag, hman, hnotdis, hno, hwait, hcap,
      policy.check_tag_exists, policy.check_pool_mode_admissible, policy.check_pool_not_disabled,
      try_branch_ok, try_branch_err, from_residual_err, bind_ok]

/-! ## 14. `rbac_admin_tier_isolation` (`HL-RBAC-001`) -/

/-- Strict 3-role admin-tier isolation (`SPEC-002 HL-RBAC-001`):
    (1) Any found-target caller without `scoped_role = Admin` is ALWAYS refused `Forbidden`
        on all 6 pool/resource administration mutations (`ResourceAdd`, `ResourceDisable`,
        `ResourceEnable`, `ResourceRecover`, `PoolConfigure`, `LeaseEvict`);
    (2) Any found-target caller without `global_role = Admin` is ALWAYS refused `Forbidden`
        on all 3 RBAC administration operations (`RbacGrant`, `RbacRevoke`, `RbacList`). -/
theorem rbac_admin_tier_isolation (inp : rbac.RbacEvalInput) :
    (inp.target_found = true →
      inp.scoped_role ≠ types.EffectiveRole.Admin →
      (inp.action = types.LeaseAction.ResourceAdd ∨
       inp.action = types.LeaseAction.ResourceDisable ∨
       inp.action = types.LeaseAction.ResourceEnable ∨
       inp.action = types.LeaseAction.ResourceRecover ∨
       inp.action = types.LeaseAction.PoolConfigure ∨
       inp.action = types.LeaseAction.LeaseEvict) →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) ∧
    (inp.target_found = true →
      inp.global_role ≠ types.EffectiveRole.Admin →
      (inp.action = types.LeaseAction.RbacGrant ∨
       inp.action = types.LeaseAction.RbacRevoke ∨
       inp.action = types.LeaseAction.RbacList) →
      rbac.evaluate_rbac inp = ok (core.result.Result.Err types.CoreError.Forbidden)) := by
  constructor
  · intro htf hsr hact
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          Bool.false_eq_true, ↓reduceIte, try_branch_ok, bind_ok, rbac.check_found_target_authority]
        rcases hact with ha | ha | ha | ha | ha | ha <;>
          cases hsr_v : inp.scoped_role <;> cases inp.has_target_tag <;>
          simp [ha, hsr_v] at hsr ⊢
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]
  · intro htf hgr hact
    unfold rbac.evaluate_rbac
    cases hg : inp.is_guest_or_disabled
    · cases hreq : inp.requester_matches_sub
      · simp [rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          try_branch_ok, try_branch_err, from_residual_err, bind_ok]
      · simp only [htf, rbac.check_not_guest_or_disabled, rbac.check_requester_bound,
          Bool.false_eq_true, ↓reduceIte, try_branch_ok, bind_ok, rbac.check_found_target_authority]
        rcases hact with ha | ha | ha <;>
          cases hgr_v : inp.global_role <;> cases inp.has_target_tag <;>
          simp [ha, hgr_v] at hgr ⊢
    · simp [rbac.check_not_guest_or_disabled, try_branch_err, from_residual_err, bind_ok]

/-! ## 15. `disable_if_saturated_sound` (`HL-FCORE-004`) -/

/-- `disable_if_saturated` transitions any `Available` resource at `MAX_INT64` to `Disabled`
    and leaves every non-`Available` or non-saturated resource unchanged (`FSPEC-001 HL-FCORE-004`). -/
theorem disable_if_saturated_sound (res : resource.ResourceSnapshot) :
    (res.state = types.ResourceState.Available →
      res.fencing_token = types.MAX_INT64 →
      resource.disable_if_saturated res =
        ok { res with state := types.ResourceState.Disabled }) ∧
    ((res.state ≠ types.ResourceState.Available ∨ res.fencing_token ≠ types.MAX_INT64) →
      resource.disable_if_saturated res = ok res) := by
  constructor
  · intro hst hmax
    unfold resource.disable_if_saturated
    simp [hst, hmax]
  · intro hcond
    unfold resource.disable_if_saturated
    cases hst : res.state with
    | Available =>
      rcases hcond with hne_st | hne_tok
      · exact absurd hst hne_st
      · simp [hne_tok]
    | Leased | Disabled | CleanupPending | Quarantined => rfl

/-! ## 16. `acquire_wait_strict_bounds_sound` (`HL-FCORE-015`, `HL-FCORE-021`) -/

/-- Exact biconditional admission and refusal soundness for `check_acquire_wait_strict` and
    `check_acquire_duration`, including positive `Ok(())` conclusions at the boundary caps
    (`FSPEC-001 HL-FCORE-015`, `HL-FCORE-021`). -/
theorem acquire_wait_strict_bounds_sound
    (has_wt : Bool) (wt max_w dur max_d : Std.I64) :
    (policy.check_acquire_wait_strict types.WaitMode.NoWait has_wt wt max_w =
        ok (core.result.Result.Ok ()) ↔
      has_wt = false ∧ wt = 0#i64) ∧
    ((has_wt = true ∨ wt ≠ 0#i64) →
      policy.check_acquire_wait_strict types.WaitMode.NoWait has_wt wt max_w =
        ok (core.result.Result.Err types.CoreError.InvalidWaitTimeout)) ∧
    (policy.check_acquire_wait_strict types.WaitMode.Wait has_wt wt max_w =
        ok (core.result.Result.Ok ()) ↔
      has_wt = true ∧ 0 < wt.val ∧ wt.val ≤ max_w.val) ∧
    ((has_wt = false ∨ wt ≤ 0#i64) →
      policy.check_acquire_wait_strict types.WaitMode.Wait has_wt wt max_w =
        ok (core.result.Result.Err types.CoreError.InvalidWaitTimeout)) ∧
    (has_wt = true → 0 < wt.val → wt.val > max_w.val →
      policy.check_acquire_wait_strict types.WaitMode.Wait has_wt wt max_w =
        ok (core.result.Result.Err types.CoreError.WaitExceedsMax)) ∧
    (policy.check_acquire_duration dur max_d = ok (core.result.Result.Ok ()) ↔
      0 < dur.val ∧ dur.val ≤ max_d.val) ∧
    (dur ≤ 0#i64 →
      policy.check_acquire_duration dur max_d =
        ok (core.result.Result.Err types.CoreError.InvalidDuration)) ∧
    (0 < dur.val → dur.val > max_d.val →
      policy.check_acquire_duration dur max_d =
        ok (core.result.Result.Err types.CoreError.DurationExceedsMax)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · constructor
    · intro h
      unfold policy.check_acquire_wait_strict at h
      cases hwt : has_wt with
      | true => simp [hwt] at h
      | false =>
        simp only [hwt, Bool.false_eq_true, ↓reduceIte] at h
        by_cases hz : wt = 0#i64
        · exact ⟨rfl, hz⟩
        · have hbne : (wt != 0#i64) = true := by simp [bne_iff_ne, hz]
          simp [hbne] at h
    · rintro ⟨rfl, rfl⟩
      unfold policy.check_acquire_wait_strict
      simp
  · intro h
    unfold policy.check_acquire_wait_strict
    rcases h with ht | hne
    · simp [ht]
    · cases has_wt with
      | true => simp
      | false =>
        have hbne : (wt != 0#i64) = true := by simp [bne_iff_ne, hne]
        simp [hbne]
  · constructor
    · intro h
      unfold policy.check_acquire_wait_strict at h
      cases hwt : has_wt with
      | false => simp [hwt] at h
      | true =>
        simp only [hwt, ↓reduceIte] at h
        split at h
        · simp at h
        · rename_i hnotle
          split at h
          · simp at h
          · rename_i hnotgt
            have h1 : ¬ (wt.val ≤ 0) := fun hle => hnotle hle
            have h2 : ¬ (wt.val > max_w.val) := fun hgt => hnotgt hgt
            exact ⟨rfl, by omega, by omega⟩
    · rintro ⟨rfl, hpos, hle⟩
      have hnotle : ¬ (wt ≤ 0#i64) := by
        intro h0; have : wt.val ≤ 0 := h0; omega
      have hnotgt : ¬ (wt > max_w) := by
        intro hgt; have : wt.val > max_w.val := hgt; omega
      unfold policy.check_acquire_wait_strict
      simp [hnotle, hnotgt]
  · intro h
    unfold policy.check_acquire_wait_strict
    rcases h with hf | hle
    · simp [hf]
    · cases has_wt with
      | false => simp
      | true => simp [hle]
  · intro ht hpos hgt
    unfold policy.check_acquire_wait_strict
    have hnotle : ¬ (wt ≤ 0#i64) := by
      intro hle; have : wt.val ≤ 0 := hle; omega
    have hgt' : wt > max_w := hgt
    simp [ht, hnotle, hgt']
  · constructor
    · intro h
      unfold policy.check_acquire_duration at h
      split at h
      · simp at h
      · rename_i hnotle
        split at h
        · simp at h
        · rename_i hnotgt
          have h1 : ¬ (dur.val ≤ 0) := fun hle => hnotle hle
          have h2 : ¬ (dur.val > max_d.val) := fun hgt => hnotgt hgt
          exact ⟨by omega, by omega⟩
    · rintro ⟨hpos, hle⟩
      have hnotle : ¬ (dur ≤ 0#i64) := by
        intro h0; have : dur.val ≤ 0 := h0; omega
      have hnotgt : ¬ (dur > max_d) := by
        intro hgt; have : dur.val > max_d.val := hgt; omega
      unfold policy.check_acquire_duration
      simp [hnotle, hnotgt]
  · intro hle
    unfold policy.check_acquire_duration
    simp [hle]
  · intro hpos hgt
    unfold policy.check_acquire_duration
    have hnotle : ¬ (dur ≤ 0#i64) := by
      intro hle; have : dur.val ≤ 0 := hle; omega
    have hgt' : dur > max_d := hgt
    simp [hnotle, hgt']

/-! ## 17. `release_evict_and_renew_input_sound` (`HL-FCORE-022`, `HL-FCORE-023`, `HL-FCORE-024`) -/

/-- Exact constructor-level transition soundness for `evaluate_release`, `evaluate_evict`, and
    biconditional soundness for `check_renew_duration_positive` (`FSPEC-001 HL-FCORE-022..024`). -/
theorem release_evict_and_renew_input_sound
    (ls : types.LeaseState) (now dl dur : Std.I64) :
    ((ls = types.LeaseState.Released ∨
      ls = types.LeaseState.Expired ∨
      ls = types.LeaseState.Evicted) →
      lease_fsm.evaluate_release ls now dl = ok ls ∧
      lease_fsm.evaluate_evict ls now dl = ok ls) ∧
    (now ≥ dl →
      lease_fsm.evaluate_release types.LeaseState.Active now dl = ok types.LeaseState.Expired ∧
      lease_fsm.evaluate_evict types.LeaseState.Active now dl = ok types.LeaseState.Expired) ∧
    (now.val < dl.val →
      lease_fsm.evaluate_release types.LeaseState.Active now dl = ok types.LeaseState.Released ∧
      lease_fsm.evaluate_evict types.LeaseState.Active now dl = ok types.LeaseState.Evicted) ∧
    (lease_fsm.check_renew_duration_positive dur = ok (core.result.Result.Ok ()) ↔
      0 < dur.val) ∧
    (dur ≤ 0#i64 →
      lease_fsm.check_renew_duration_positive dur =
        ok (core.result.Result.Err types.CoreError.InvalidRequest)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hterm
    rcases hterm with rfl | rfl | rfl <;>
      simp [lease_fsm.evaluate_release, lease_fsm.evaluate_evict]
  · intro hdue
    unfold lease_fsm.evaluate_release lease_fsm.evaluate_evict lease_fsm.is_deadline_reached
    simp [hdue]
  · intro hlt
    have hnotge : ¬ (now ≥ dl) := by
      intro hge; have : now.val ≥ dl.val := hge; omega
    unfold lease_fsm.evaluate_release lease_fsm.evaluate_evict lease_fsm.is_deadline_reached
    simp [hnotge]
  · constructor
    · intro h
      unfold lease_fsm.check_renew_duration_positive at h
      split at h
      · simp at h
      · rename_i hnotle
        have : ¬ (dur.val ≤ 0) := fun hle => hnotle hle
        omega
    · intro hpos
      have hnotle : ¬ (dur ≤ 0#i64) := by
        intro hle; have : dur.val ≤ 0 := hle; omega
      unfold lease_fsm.check_renew_duration_positive
      simp [hnotle]
  · intro hle
    unfold lease_fsm.check_renew_duration_positive
    simp [hle]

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
#print axioms pool_policy_bounds_sound
#print axioms waiter_outranks_strict_order
#print axioms queue_sequence_exhaustion_fail_closed
#print axioms rbac_admin_tier_isolation
#print axioms disable_if_saturated_sound
#print axioms acquire_wait_strict_bounds_sound
#print axioms release_evict_and_renew_input_sound

end HaligwardLeaseCore.Proofs
