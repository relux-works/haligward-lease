import HaligwardLeaseCore.Proofs.SpecModel

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result

namespace HaligwardLeaseCore.Proofs.LeaseFsm

open Common SpecModel

open lease_fsm

abbrev Event (α : Type) := α × BootEpochMatch × Std.I64 × Std.I64

def run {α β : Type} (step : α → β → BootEpochMatch → Std.I64 → Std.I64 → Result α)
    (s : α) : List (Event β) → Result α
  | [] => ok s
  | (op, e, n, d) :: rest => do
    let next ← step s op e n d
    run step next rest

private theorem stable {α β : Type} (step : α → β → BootEpochMatch → Std.I64 → Std.I64 → Result α)
    (s : α) (h : ∀ op e n d, step s op e n d = ok s) (events : List (Event β)) :
    run step s events = ok s := by
  induction events with
  | nil => rfl
  | cons a _ ih => rcases a with ⟨op, e, n, d⟩; simp [run, h, ih]

theorem terminal_states_irreversible (s : LeaseState) (q : RequestState) :
    (is_lease_terminal s = ok true ↔ s = .Expired ∨ s = .Released ∨ s = .Evicted) ∧
    (is_request_terminal q = ok true ↔ q = .Released ∨ q = .Expired ∨ q = .Evicted ∨
      q = .Cancelled ∨ q = .TimedOut ∨ q = .Refused) ∧
    (is_lease_terminal s = ok true → ∀ xs, run lease_fsm.step_lease s xs = ok s) ∧
    (is_request_terminal q = ok true → ∀ xs, run lease_fsm.step_request q xs = ok q) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases s <;> simp [is_lease_terminal]
  · cases q <;> simp [is_request_terminal]
  · intro h
    apply stable
    intro op e n d
    cases s <;> simp [is_lease_terminal] at h <;> cases op <;> rfl
  · intro h
    apply stable
    intro op e n d
    cases q <;> simp [is_request_terminal] at h <;> rfl

/-- The standalone helper checks the policy cap before inspecting the clock.
The full renewal path has already validated both clocks when it calls this. -/
private theorem single_cap (d limit now : Std.I64) :
    check_renew_single_cap d limit now = ok (
      if d.val > limit.val then Err .DurationExceedsMax
      else if now.val < 0 then Err .ClockUnavailable
      else if d.val > MAX_INT64.val - now.val then Err .DurationExceedsMax else Ok ()) := by
  by_cases over : d.val > limit.val
  · simp [check_renew_single_cap, over]
  by_cases neg : now.val < 0
  · simp [check_renew_single_cap, over, neg]
  obtain ⟨room, sub, hv⟩ := sub_nonnegative MAX_INT64 now (by rw [max_val]; decide) (not_lt.mp neg)
  simp [check_renew_single_cap, over, neg, sub, hv, apply_ite ok]

private theorem renew_duration (x : RenewInput) (hd : x.duration_ns.val ≤ 0) :
    evaluate_renew x = ok (Err .InvalidRequest) := by
  simp [evaluate_renew, check_renew_duration_positive, hd, try_branch_err, from_residual_err]

private theorem renew_clock (x : RenewInput) (hd : 0 < x.duration_ns.val)
    (hc : x.monotonic_now.val < 0 ∨ x.granted_monotonic_ns.val < 0) :
    evaluate_renew x = ok (Err .ClockUnavailable) := by
  rcases hc with h | h <;>
    simp [evaluate_renew, check_renew_duration_positive, check_renew_clocks_non_negative,
      not_le.mpr hd, h, try_branch_ok, try_branch_err, from_residual_err]

private theorem renew_terminal (x : RenewInput) (hd : 0 < x.duration_ns.val)
    (hn : 0 ≤ x.monotonic_now.val) (hg : 0 ≤ x.granted_monotonic_ns.val) :
    (x.lease_state = .Released → evaluate_renew x = ok (Err .LeaseReleased)) ∧
    (x.lease_state = .Expired → evaluate_renew x = ok (Err .LeaseExpired)) ∧
    (x.lease_state = .Evicted → evaluate_renew x = ok (Err .LeaseEvicted)) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;>
    simp [evaluate_renew, check_renew_duration_positive, check_renew_clocks_non_negative,
      check_lease_active_for_renew, not_le.mpr hd, not_lt.mpr hn, not_lt.mpr hg, h,
      try_branch_ok, try_branch_err, from_residual_err]

private theorem renew_expired (x : RenewInput) (ha : x.lease_state = .Active)
    (hd : 0 < x.duration_ns.val) (hn : 0 ≤ x.monotonic_now.val)
    (hg : 0 ≤ x.granted_monotonic_ns.val)
    (he : x.boot_epoch = .BootChanged ∨ x.current_hard_end_monotonic_ns.val ≤ x.monotonic_now.val) :
    evaluate_renew x = ok (Err .LeaseExpired) := by
  have dueNow : is_deadline_or_boot_reached x.boot_epoch x.monotonic_now
      x.current_hard_end_monotonic_ns = ok true := by
    rcases he with h | h
    · rw [h]; rfl
    · cases x.boot_epoch <;> simp [is_deadline_or_boot_reached, is_deadline_reached, h]
  simp [evaluate_renew, check_renew_duration_positive, check_renew_clocks_non_negative,
    check_lease_active_for_renew, check_lease_not_overdue, dueNow, ha,
    not_le.mpr hd, not_lt.mpr hn, not_lt.mpr hg,
    try_branch_ok, try_branch_err, from_residual_err]

theorem monotonic_deadline_inclusive_expiry (e : BootEpochMatch) (n d : Std.I64)
    (q : RequestState) (x : RenewInput) (stored : CoreError) :
    (lease_fsm.is_deadline_reached n d = ok true ↔ d.val ≤ n.val) ∧
    (lease_fsm.is_deadline_or_boot_reached e n d = ok true ↔ e = .BootChanged ∨ d.val ≤ n.val) ∧
    (lease_fsm.can_promote_waiter q e n d = ok true ↔ q = .Queued ∧ e = .SameBoot ∧ n.val < d.val) ∧
    (e = .BootChanged ∨ d.val ≤ n.val →
      can_promote_waiter q e n d = ok false ∧
      evaluate_release .Active e n d = ok .Expired ∧ evaluate_evict .Active e n d = ok .Expired ∧
      evaluate_cancel_with_outcome .Queued e n d stored = ok (Err .RequestTimedOut) ∧
      step_request .Queued .Promote e n d = ok .TimedOut ∧
      step_request .Queued .Cancel e n d = ok .TimedOut) ∧
    (x.duration_ns.val ≤ 0 → evaluate_renew x = ok (Err .InvalidRequest)) ∧
    (0 < x.duration_ns.val ∧ (x.monotonic_now.val < 0 ∨ x.granted_monotonic_ns.val < 0) →
      evaluate_renew x = ok (Err .ClockUnavailable)) ∧
    (0 < x.duration_ns.val → 0 ≤ x.monotonic_now.val → 0 ≤ x.granted_monotonic_ns.val →
      (x.lease_state = .Released → evaluate_renew x = ok (Err .LeaseReleased)) ∧
      (x.lease_state = .Expired → evaluate_renew x = ok (Err .LeaseExpired)) ∧
      (x.lease_state = .Evicted → evaluate_renew x = ok (Err .LeaseEvicted))) ∧
    (0 < x.duration_ns.val ∧ 0 ≤ x.monotonic_now.val ∧ 0 ≤ x.granted_monotonic_ns.val ∧
      x.lease_state = .Active ∧
      (x.boot_epoch = .BootChanged ∨ x.current_hard_end_monotonic_ns.val ≤ x.monotonic_now.val) →
      evaluate_renew x = ok (Err .LeaseExpired)) ∧
    evaluate_renew ⟨.Active, .SameBoot, 10#i64, 0#i64, 10#i64, 0#i64, 10#i64, 20#i64⟩ =
      ok (Err .InvalidRequest) ∧
    (∀ dur limit now : Std.I64, lease_fsm.check_renew_single_cap dur limit now = ok (
      if dur.val > limit.val then Err .DurationExceedsMax
      else if now.val < 0 then Err .ClockUnavailable
      else if dur.val > MAX_INT64.val - now.val then Err .DurationExceedsMax else Ok ())) := by
  have epoch : is_deadline_or_boot_reached e n d = ok true ↔ e = .BootChanged ∨ d.val ≤ n.val := by
    cases e <;> simp [is_deadline_or_boot_reached, is_deadline_reached]
  refine ⟨by simp [is_deadline_reached], epoch, ?_, ?_, renew_duration x,
    fun h => renew_clock x h.1 h.2, renew_terminal x,
    fun ⟨hd, hn, hg, ha, he⟩ => renew_expired x ha hd hn hg he,
    renew_duration _ (by simp), single_cap⟩
  · cases q <;> cases e <;> simp [can_promote_waiter, is_deadline_or_boot_reached, is_deadline_reached]
  · intro h
    cases q <;> simp [can_promote_waiter, evaluate_release, evaluate_evict,
      evaluate_cancel_with_outcome, step_request, epoch.mpr h]

def cancellation (q : RequestState) (expired : Bool) (stored : CoreError) : Verdict RequestState :=
  match q with
  | .Queued => if expired then Err .RequestTimedOut else Ok .Cancelled
  | .Cancelled => Err .RequestCancelled
  | .TimedOut => Err .RequestTimedOut
  | .Refused => Err stored
  | .Leased | .Released | .Expired | .Evicted => Err .RequestNotCancellable

theorem cancel_vs_grant_mutual_exclusion (q : RequestState) (e : BootEpochMatch)
    (n d : Std.I64) (stored : CoreError) (out : Verdict RequestState) :
    (lease_fsm.evaluate_cancel_with_outcome q e n d stored = ok out ↔
      cancellation q (due e n d) stored = out) ∧
    (lease_fsm.evaluate_cancel_with_outcome q e n d stored = ok (Ok .Cancelled) ↔
      q = .Queued ∧ e = .SameBoot ∧ n.val < d.val) ∧
    (∀ b i j, can_promote_waiter .Cancelled b i j = ok false ∧
      step_request .Cancelled .Promote b i j = ok .Cancelled ∧
      evaluate_cancel_with_outcome .Leased b i j stored = ok (Err .RequestNotCancellable)) := by
  refine ⟨?_, ?_, fun _ _ _ => ⟨rfl, rfl, rfl⟩⟩ <;> cases q <;> cases e <;>
    simp [evaluate_cancel_with_outcome, cancellation, due, is_deadline_or_boot_reached,
      is_deadline_reached]
  split <;> simp_all

theorem release_evict_and_renew_input_sound (s out : LeaseState) (e : BootEpochMatch)
    (n d t : Std.I64) :
    (lease_fsm.evaluate_release s e n d = ok out ↔ leaseNext s .Release (due e n d) = out) ∧
    (lease_fsm.evaluate_evict s e n d = ok out ↔ leaseNext s .Evict (due e n d) = out) ∧
    (lease_fsm.check_renew_duration_positive t = ok (Ok ()) ↔ 0 < t.val) ∧
    (lease_fsm.check_renew_duration_positive t = ok (Err .InvalidRequest) ↔ t.val ≤ 0) ∧
    (lease_fsm.evaluate_evict s e n d = ok out →
      out ≠ .Active ∧ ∀ xs, run step_lease out xs = ok out) := by
  have er : evaluate_release s e n d = ok (leaseNext s .Release (due e n d)) :=
    lease_refines s .Release e n d
  have ee : evaluate_evict s e n d = ok (leaseNext s .Evict (due e n d)) :=
    lease_refines s .Evict e n d
  rw [er, ee]
  refine ⟨Result.ok.injEq .. |>.to_iff, Result.ok.injEq .. |>.to_iff, ?_, ?_, ?_⟩
  · simp [check_renew_duration_positive]
  · simp [check_renew_duration_positive]
  · intro h
    have ht : is_lease_terminal out = ok true := by
      rw [Result.ok.injEq] at h
      rw [← h]
      cases s <;> cases due e n d <;> rfl
    exact ⟨by intro ha; simp [ha, is_lease_terminal] at ht,
      (terminal_states_irreversible out .Queued).2.2.1 ht⟩

private theorem one_renewal (inp : lease_fsm.RenewInput) (v : lease_fsm.RenewVerdict)
    (h : lease_fsm.evaluate_renew inp = ok (core.result.Result.Ok v)) :
    0 < inp.duration_ns.val ∧
    inp.duration_ns.val ≤ inp.max_lease_ns.val ∧
    inp.lease_state = types.LeaseState.Active ∧
    inp.boot_epoch = .SameBoot ∧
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
          have lineage : inp.boot_epoch = .SameBoot ∧
              inp.monotonic_now.val < inp.current_hard_end_monotonic_ns.val := by
            cases he : inp.boot_epoch <;> simp [check_lease_not_overdue, he,
              is_deadline_or_boot_reached, is_deadline_reached] at hr3 ⊢
            exact hr3
          obtain ⟨r4, hr4, h⟩ := result_bind_eq_ok h
          cases r4 with
          | Err e => simp [try_branch_err, from_residual_err] at h
          | Ok _ =>
            simp only [try_branch_ok, bind_ok] at h
            have h_single : inp.duration_ns.val ≤ inp.max_lease_ns.val := by
              rw [single_cap] at hr4
              by_contra hgt
              simp [lt_of_not_ge hgt] at hr4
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
                exact ⟨h_pos, h_single, h_act, lineage.1, lineage.2, h_nh_max.1, h_nh_max.2, hnd_val, h_le_total⟩

/-- Refusals leave the previous deadline unchanged. -/
def nextEnd (x : RenewInput) : Verdict RenewVerdict → Std.I64
  | .Ok v => v.new_hard_end_monotonic_ns
  | .Err _ => x.current_hard_end_monotonic_ns

private theorem deadline_mono (x : RenewInput) (y : Verdict RenewVerdict)
    (h : evaluate_renew x = ok y) :
    x.current_hard_end_monotonic_ns.val ≤ (nextEnd x y).val := by
  cases y with
  | Ok v => exact (one_renewal x v h).2.2.2.2.2.2.1
  | Err _ => exact le_refl _

structure Generation where
  lease_state : LeaseState
  boot_epoch : BootEpochMatch
  grant : Std.I64
  deadline : Std.I64

/-- External events may end a lease or change the observed boot between
attempts. Neither event can be undone in the same generation. -/
structure Observes (g : Generation) (x : RenewInput) : Prop where
  anchor : x.granted_monotonic_ns = g.grant
  link : x.current_hard_end_monotonic_ns = g.deadline
  state : g.lease_state ≠ .Active → x.lease_state = g.lease_state
  boot : g.boot_epoch = .BootChanged → x.boot_epoch = .BootChanged

def advanceLease (x : RenewInput) (y : Verdict RenewVerdict) : Generation :=
  ⟨x.lease_state, x.boot_epoch, x.granted_monotonic_ns, nextEnd x y⟩

inductive Renewals : Generation → List RenewInput → Generation → Prop
  | nil (g) : Renewals g [] g
  | cons (x : RenewInput) (y : Verdict RenewVerdict) {g xs last}
      (seen : Observes g x) (checked : evaluate_renew x = ok y)
      (tail : Renewals (advanceLease x y) xs last) : Renewals g (x :: xs) last

private theorem prefix_stable {start last : Generation} {xs : List RenewInput}
    (tr : Renewals start xs last) :
    start.deadline.val ≤ last.deadline.val ∧
    ∀ pre post, xs = pre ++ post → ∃ mid,
      Renewals start pre mid ∧ Renewals mid post last ∧
      start.deadline.val ≤ mid.deadline.val ∧ mid.deadline.val ≤ last.deadline.val := by
  induction tr with
  | nil t =>
    refine ⟨le_refl _, ?_⟩
    rintro pre post h
    obtain ⟨rfl, rfl⟩ := List.append_eq_nil_iff.mp h.symm
    exact ⟨t, .nil _, .nil _, le_refl _, le_refl _⟩
  | @cons x y g xs last seen checked tail ih =>
    have inc : g.deadline.val ≤ (advanceLease x y).deadline.val := by
      rw [← seen.link]
      exact deadline_mono x y checked
    have bound := le_trans inc ih.1
    refine ⟨bound, ?_⟩
    rintro (_ | ⟨a, pre⟩) post eqn
    · simp at eqn
      subst post
      exact ⟨_, .nil _, .cons x y seen checked tail, le_refl _, bound⟩
    · obtain ⟨rfl, h⟩ := List.cons.inj eqn
      obtain ⟨mid, left, right, lo, hi⟩ := ih.2 pre post h
      exact ⟨mid, .cons x y seen checked left, right, le_trans inc lo, hi⟩

private theorem same_grant {start last : Generation} {xs : List RenewInput}
    (tr : Renewals start xs last) : last.grant = start.grant := by
  induction tr with
  | nil => rfl
  | cons _ _ seen _ _ ih => exact ih.trans seen.anchor

private theorem refuses (x : RenewInput)
    (blocked : x.lease_state ≠ .Active ∨ x.boot_epoch = .BootChanged) :
    ∃ err, evaluate_renew x = ok (Err err) := by
  by_cases hd : x.duration_ns.val ≤ 0
  · exact ⟨_, renew_duration x hd⟩
  by_cases hc : x.monotonic_now.val < 0 ∨ x.granted_monotonic_ns.val < 0
  · exact ⟨_, renew_clock x (not_le.mp hd) hc⟩
  have hn : 0 ≤ x.monotonic_now.val := by omega
  have hg : 0 ≤ x.granted_monotonic_ns.val := by omega
  obtain ⟨rel, exp, ev⟩ := renew_terminal x (not_le.mp hd) hn hg
  cases hs : x.lease_state with
  | Released => exact ⟨_, rel hs⟩
  | Expired => exact ⟨_, exp hs⟩
  | Evicted => exact ⟨_, ev hs⟩
  | Active => exact ⟨_, renew_expired x hs (not_le.mp hd) hn hg (.inl (blocked.resolve_left (not_not.mpr hs)))⟩

private theorem closed_suffix {start last : Generation} {xs : List RenewInput}
    (tr : Renewals start xs last)
    (closed : start.lease_state ≠ .Active ∨ start.boot_epoch = .BootChanged) :
    ∀ x ∈ xs, ∃ err, evaluate_renew x = ok (Err err) := by
  induction tr with
  | nil => simp
  | cons x y seen _ _ ih =>
    have blocked : x.lease_state ≠ .Active ∨ x.boot_epoch = .BootChanged := by
      rcases closed with h | h
      · exact .inl (by rw [seen.state h]; exact h)
      · exact .inr (seen.boot h)
    exact List.forall_mem_cons.mpr ⟨refuses x blocked, ih blocked⟩

theorem eviction_prevents_renewal (s : LeaseState) (e : BootEpochMatch)
    (n d : Std.I64) (x : RenewInput) (v : RenewVerdict)
    (h : lease_fsm.evaluate_evict s e n d = ok x.lease_state) :
    lease_fsm.evaluate_renew x ≠ ok (Ok v) := by
  intro hr
  have terminal := (release_evict_and_renew_input_sound s x.lease_state e n d x.duration_ns).2.2.2.2 h
  exact terminal.1 (one_renewal x v hr).2.2.1

theorem renewal_bounded_by_caps (x : RenewInput) (y : RenewVerdict) :
    (lease_fsm.evaluate_renew x = ok (Ok y) →
      0 < x.duration_ns.val ∧ x.duration_ns.val ≤ x.max_lease_ns.val ∧
      x.lease_state = .Active ∧ x.boot_epoch = .SameBoot ∧
      x.monotonic_now.val < x.current_hard_end_monotonic_ns.val ∧
      y.new_hard_end_monotonic_ns.val =
        max x.current_hard_end_monotonic_ns.val (x.monotonic_now.val + x.duration_ns.val) ∧
      x.current_hard_end_monotonic_ns.val ≤ y.new_hard_end_monotonic_ns.val ∧
      y.new_duration_ns.val = y.new_hard_end_monotonic_ns.val - x.granted_monotonic_ns.val ∧
      y.new_duration_ns.val ≤ x.max_total_lease_ns.val) ∧
    (∀ start last xs, Renewals start xs last →
      last.grant = start.grant ∧
      (∀ pre post, xs = pre ++ post → ∃ mid,
        Renewals start pre mid ∧ Renewals mid post last ∧
        start.deadline.val ≤ mid.deadline.val ∧ mid.deadline.val ≤ last.deadline.val) ∧
      (∀ pre a post v, xs = pre ++ a :: post → evaluate_renew a = ok (Ok v) →
        ∃ mid next, Renewals start pre mid ∧ Observes mid a ∧
          next = advanceLease a (Ok v) ∧ Renewals next post last ∧
          mid.lease_state = .Active ∧ next.lease_state = .Active ∧
          mid.boot_epoch = .SameBoot ∧ next.boot_epoch = .SameBoot ∧
          next.grant = start.grant ∧ mid.deadline.val ≤ next.deadline.val ∧
          next.deadline.val - start.grant.val ≤ a.max_total_lease_ns.val) ∧
      (∀ pre a post, xs = pre ++ a :: post →
        a.lease_state ≠ .Active ∨ a.boot_epoch = .BootChanged →
        ∀ b ∈ a :: post, ∃ err, evaluate_renew b = ok (Err err))) := by
  refine ⟨one_renewal x y, fun start last xs tr =>
    ⟨same_grant tr, (prefix_stable tr).2, ?_, ?_⟩⟩
  · intro pre a post v splitAt success
    obtain ⟨mid, left, right, _⟩ := (prefix_stable tr).2 pre (a :: post) splitAt
    cases right with
    | cons _ answer seen checked tail =>
      rw [success, Result.ok.injEq] at checked
      subst answer
      obtain ⟨_, _, active, same, _, _, mono, delta, cap⟩ := one_renewal a v success
      have grant := seen.anchor.trans (same_grant left)
      refine ⟨mid, _, left, seen, rfl, tail, ?_, active, ?_, same, grant, ?_, ?_⟩
      · by_contra dead
        exact dead ((seen.state dead).symm.trans active)
      · cases h : mid.boot_epoch <;> first | rfl | exact absurd (seen.boot h) (by simp [same])
      · rw [← seen.link]; exact mono
      · rw [← grant]
        exact le_trans (le_of_eq delta.symm) cap
  · intro pre a post splitAt closed
    obtain ⟨mid, _, right, _⟩ := (prefix_stable tr).2 pre (a :: post) splitAt
    cases right with
    | cons _ _ _ _ tail =>
      exact List.forall_mem_cons.mpr ⟨refuses a closed, closed_suffix tail closed⟩

end HaligwardLeaseCore.Proofs.LeaseFsm
