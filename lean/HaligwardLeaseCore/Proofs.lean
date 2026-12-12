import HaligwardLeaseCore.Proofs.Common
import HaligwardLeaseCore.Proofs.SpecModel
import HaligwardLeaseCore.Proofs.Resource
import HaligwardLeaseCore.Proofs.Policy
import HaligwardLeaseCore.Proofs.LeaseFsm
import HaligwardLeaseCore.Proofs.Rbac
import HaligwardLeaseCore.Proofs.Scope

/-! Public proof surface. Keep extracted calls visible in the elaborated
statements so each rule can be checked independently against its binding. -/

open Aeneas Aeneas.Std Result haligward_lease_core types core.result.Result
open policy rbac lease_fsm resource

namespace HaligwardLeaseCore.Proofs

open Common SpecModel

section

theorem NonNegativeI64_parse_iff (x y : Std.I64) :
    (NonNegativeI64.parse x = ok (Ok y) ↔ 0 ≤ x.val ∧ x = y) ∧
    (NonNegativeI64.parse x = ok (Err .InvalidRequest) ↔ x.val < 0) ∧
    (NonNegativeI64.value x = ok y ↔ x = y) :=
  Common.NonNegativeI64_parse_iff x y

theorem PositiveI64_parse_iff (x y : Std.I64) :
    (PositiveI64.parse x = ok (Ok y) ↔ 1 ≤ x.val ∧ x = y) ∧
    (PositiveI64.parse x = ok (Err .InvalidRequest) ↔ x.val < 1) ∧
    (PositiveI64.value x = ok y ↔ x = y) :=
  Common.PositiveI64_parse_iff x y

theorem FencingToken_parse_iff (x y : Std.I64) :
    (FencingToken.parse x = ok (Ok y) ↔ 0 ≤ x.val ∧ x = y) ∧
    (FencingToken.parse x = ok (Err .InvalidTransition) ↔ x.val < 0) ∧
    (FencingToken.value x = ok y ↔ x = y) :=
  Common.FencingToken_parse_iff x y

theorem LeaseFencingToken_parse_iff (x y : Std.I64) :
    (LeaseFencingToken.parse x = ok (Ok y) ↔ 1 ≤ x.val ∧ x = y) ∧
    (LeaseFencingToken.parse x = ok (Err .InvalidTransition) ↔ x.val < 1) ∧
    (LeaseFencingToken.value x = ok y ↔ x = y) :=
  Common.LeaseFencingToken_parse_iff x y

theorem parse_wait_spec_iff (m : WaitMode) (has : Bool) (t : Std.I64) (w : WaitSpec) :
    (parse_wait_spec m has t = ok (Ok w) ↔
      (m = .NoWait ∧ has = false ∧ t = 0#i64 ∧ w = .NoWait) ∨
      (m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ w = .Wait t)) ∧
    (parse_wait_spec m has t = ok (Err .InvalidWaitTimeout) ↔
      (m = .NoWait ∧ (has = true ∨ t ≠ 0#i64)) ∨
      (m = .Wait ∧ (has = false ∨ t.val < 1))) ∧
    parse_wait_spec .NoWait true 0#i64 = ok (Err .InvalidWaitTimeout) :=
  Common.parse_wait_spec_iff m has t w

theorem parse_max_active_cap_iff (has : Bool) (v : Std.I64) (cap : MaxActiveCap) :
    (parse_max_active_cap has v = ok (Ok cap) ↔
      (has = false ∧ cap = .Unlimited) ∨ (has = true ∧ 1 ≤ v.val ∧ cap = .Bounded v)) ∧
    (parse_max_active_cap has v = ok (Err .InvalidRequest) ↔ has = true ∧ v.val < 1) :=
  Common.parse_max_active_cap_iff has v cap

theorem parse_max_active_patch_iff (clear has : Bool) (v : Std.I64) (p : MaxActivePatch) :
    (parse_max_active_patch clear has v = ok (Ok p) ↔
      (has = false ∧ p = if clear then .Clear else .Unchanged) ∨
      (clear = false ∧ has = true ∧ 1 ≤ v.val ∧ p = .Set v)) ∧
    (parse_max_active_patch clear has v = ok (Err .InvalidRequest) ↔
      has = true ∧ (clear = true ∨ v.val < 1)) :=
  Common.parse_max_active_patch_iff clear has v p

end

section

theorem evaluate_rbac_refines_spec (x : RbacEvalInput) :
    rbac.evaluate_rbac x = ok (permission (evalRbac x)) :=
  SpecModel.evaluate_rbac_refines_spec x

theorem evaluate_acquire_policy_refines_spec (x : AcquirePolicyInput) :
    policy.evaluate_acquire_policy x = ok (evalAcquire x) :=
  SpecModel.evaluate_acquire_policy_refines_spec x

theorem coupled_fsm_refines_spec (x : Coupled) (op : LeaseStepOp) (n d : Std.I64) :
    (do
      let l ← lease_fsm.step_lease x.lease_state op x.lease_boot n d
      let t ← lease_fsm.step_request x.request_state (companion op) x.lease_boot n d
      let next := {x with lease_state := l, request_state := t}
      match x.lease_state, l with
      | .Active, .Active => ok (Ok next)
      | .Active, _ =>
        let rr ← resource.end_resource_lease x.resource
        match rr with
        | .Ok y => ok (Ok {next with resource := y})
        | .Err err => ok (Err err)
      | _, _ => ok (Ok next)) = ok (coupledStep x op n d) ∧
    (CoupledValid x → x.lease_state ≠ .Active → ∀ req e,
      lease_fsm.step_lease x.lease_state op e n d = ok x.lease_state ∧
      lease_fsm.step_request x.request_state req e n d = ok x.request_state) ∧
    (∀ z, CoupledValid x → LinkedHistory x z →
      CoupledValid z ∧ x.resource.fencing_token.val ≤ z.resource.fencing_token.val ∧
      (x.lease_state ≠ .Active → x.resource.fencing_token = z.resource.fencing_token →
        z.lease_state = x.lease_state ∧ z.request_state = x.request_state ∧ z.lease_token = x.lease_token)) ∧
    ∃ x y z : Coupled, CoupledValid x ∧ LinkedStep x y ∧ y.lease_state = .Active ∧
      grant_resource y.resource = ok (Err .InvalidTransition) ∧ LinkedStep y y ∧
      LinkedStep y z ∧ z.lease_state = .Released ∧ z.request_state = .Released ∧
      y.lease_token = z.lease_token ∧ LinkedHistory x z :=
  ⟨SpecModel.coupled_fsm_refines_spec x op n d,
    fun v h req e => terminal_pair x v h op req e n d,
    fun _ v tr => Resource.history_preserves v tr, Resource.linked_witness⟩

end

section
open Resource

theorem fencing_strictly_monotonic (r out : ResourceSnapshot)
    (h : resource.grant_resource r = ok (Ok out)) :
    r.mode = .Manual ∧ r.state = .Available ∧ out.mode = .Manual ∧ out.state = .Leased ∧
    0 ≤ r.fencing_token.val ∧ r.fencing_token.val < MAX_INT64.val ∧
    out.fencing_token.val = r.fencing_token.val + 1 ∧
    r.fencing_token.val < out.fencing_token.val :=
  Resource.fencing_strictly_monotonic r out h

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
        resource.end_resource_lease r = ok (Ok {r with state := .Disabled}))) :=
  Resource.fencing_saturation_disables r out

theorem disable_if_saturated_sound (r : ResourceSnapshot) :
    (r.state = .Available → r.fencing_token = MAX_INT64 →
      resource.disable_if_saturated r = ok {r with state := .Disabled}) ∧
    (r.state ≠ .Available ∨ r.fencing_token ≠ MAX_INT64 →
      resource.disable_if_saturated r = ok r) :=
  Resource.disable_if_saturated_sound r

theorem manual_single_active_lease_exclusion (r out : ResourceSnapshot) :
    (r.mode = .Manual → r.state = .Leased →
      resource.grant_resource r = ok (Err .InvalidTransition) ∧
      resource.disable_resource r = ok (Err .InvalidTransition)) ∧
    (resource.grant_resource r = ok (Ok out) →
      resource.grant_resource out = ok (Err .InvalidTransition) ∧
      resource.disable_resource out = ok (Err .InvalidTransition)) :=
  Resource.manual_single_active_lease_exclusion r out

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
        resource.recover_resource r .Confirmed = ok (Ok {r with state := .Disabled}))) :=
  Resource.command_pool_fail_closed x r out confirmation

end

section
open Policy

theorem pool_policy_bounds_sound (p : PoolPolicyBounds) :
    policy.validate_pool_policy p = ok (Ok ()) ↔
      1 ≤ p.max_lease_ns.val ∧ p.max_lease_ns.val ≤ p.max_total_lease_ns.val ∧
      1 ≤ p.max_wait_ns.val ∧ 0 ≤ p.priority.val ∧
      (p.has_max_active = true → 1 ≤ p.max_active.val) :=
  Policy.pool_policy_bounds_sound p

theorem acquire_wait_strict_bounds_sound (d l : Std.I64) (m : WaitMode)
    (has : Bool) (t w : Std.I64) :
    (policy.check_acquire_duration d l = ok (Ok ()) ↔ 0 < d.val ∧ d.val ≤ l.val) ∧
    (policy.check_acquire_duration d l = ok (Err .InvalidDuration) ↔ d.val ≤ 0) ∧
    (policy.check_acquire_duration d l = ok (Err .DurationExceedsMax) ↔
      0 < d.val ∧ l.val < d.val) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Ok ()) ↔
      (m = .NoWait ∧ has = false ∧ t.val = 0) ∨
      (m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ t.val ≤ w.val)) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Err .InvalidWaitTimeout) ↔
      (m = .NoWait ∧ (has = true ∨ t.val ≠ 0)) ∨
      (m = .Wait ∧ (has = false ∨ t.val < 1))) ∧
    (policy.check_acquire_wait_strict m has t w = ok (Err .WaitExceedsMax) ↔
      m = .Wait ∧ has = true ∧ 1 ≤ t.val ∧ w.val < t.val) :=
  Policy.acquire_wait_strict_bounds_sound d l m has t w

theorem waiter_outranks_strict_order (pa sa pb sb pc sc : Std.I64) :
    policy.waiter_outranks pa sa pa sa = ok false ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pa sa = ok false) ∧
    (policy.waiter_outranks pa sa pb sb = ok true →
      policy.waiter_outranks pb sb pc sc = ok true →
      policy.waiter_outranks pa sa pc sc = ok true) ∧
    (pa.val > pb.val → policy.waiter_outranks pa sa pb sb = ok true) ∧
    (pa = pb → sa.val < sb.val → policy.waiter_outranks pa sa pb sb = ok true) ∧
    (policy.waiter_outranks pa sa pb sb = ok true ↔
      pa.val > pb.val ∨ (pa.val = pb.val ∧ sa.val < sb.val)) ∧
    (pa ≠ pb ∨ sa ≠ sb → policy.waiter_outranks pa sa pb sb = ok true ∨
      policy.waiter_outranks pb sb pa sa = ok true) :=
  Policy.waiter_outranks_strict_order pa sa pb sb pc sc

theorem queue_sequence_exhaustion_fail_closed (x : AcquirePolicyInput)
    (h : x.tag_next_queue_seq = MAX_INT64 ∨
      (x.has_class = true ∧ x.class_next_queue_seq = MAX_INT64)) :
    policy.check_queue_capacity x.tag_next_queue_seq x.has_class x.class_next_queue_seq =
      ok (Err .QueueSequenceExhausted) ∧
    policy.evaluate_acquire_policy x ≠ ok (Ok .Enqueue) ∧
    (ready x → grantable x = false → x.wait_mode = .Wait →
      policy.evaluate_acquire_policy x = ok (Err .QueueSequenceExhausted)) :=
  Policy.queue_sequence_exhaustion_fail_closed x h

theorem direct_acquire_and_class_promotion_sound (head a has same higher : Bool)
    (n c : Std.I64) (x : AcquirePolicyInput) :
    (∀ p l : MaxActiveCap,
      (policy.can_grant_direct_acquire a n p has c l same higher = ok true ↔
        a = true ∧ fits n p ∧ (has = true → fits c l) ∧ same = false ∧ higher = false) ∧
      (policy.can_promote_class_head head a n p c l higher = ok true ↔
        head = true ∧ a = true ∧ fits n p ∧ fits c l ∧ higher = false) ∧
      (same = true ∨ higher = true →
        policy.can_grant_direct_acquire a n p has c l same higher = ok false) ∧
      (higher = true → policy.can_promote_class_head head a n p c l higher = ok false)) ∧
    (∀ bound, boundary n bound) ∧
    policy.can_grant_direct_acquire true MAX_INT64 .Unlimited false c .Unlimited false false = ok true ∧
    policy.can_promote_class_head true true MAX_INT64 .Unlimited MAX_INT64
      (.Bounded MAX_INT64) false = ok false ∧
    (policy.evaluate_acquire_policy x = ok (Ok .GrantNow) ↔ ready x ∧
      policy.can_grant_direct_acquire x.has_available_resource x.pool_active_count
        x.pool_max_active x.has_class x.class_active_count x.class_max_active
        x.same_class_waiting x.higher_class_waiting = ok true) :=
  Policy.direct_acquire_and_class_promotion_sound head a has same higher n c x

theorem acquire_policy_precedence_and_overlap_witnesses (x : AcquirePolicyInput) :
    policy.evaluate_acquire_policy x =
      ok (after (durationCheck x.duration_ns x.effective_max_lease_ns) <|
        after (waitCheck x.wait_mode (supplied x.wait_mode) x.wait_timeout_ns x.effective_max_wait_ns) <|
        if !x.tag_exists then Err .UnknownTag else
        match x.pool_mode with
        | .Command => Err .AdapterRequired
        | .Manual => if x.all_resources_disabled then Err .PoolDisabled
          else if grantable x then Ok .GrantNow else
            match x.wait_mode with
            | .NoWait => Err .NoWaitBusy
            | .Wait => if queueOpen x.tag_next_queue_seq x.has_class x.class_next_queue_seq
                       then Ok .Enqueue else Err .QueueSequenceExhausted) ∧
    overlap .DurationExceedsMax .WaitExceedsMax ∧
    overlap .WaitExceedsMax .UnknownTag ∧
    overlap .UnknownTag .AdapterRequired ∧
    overlap .AdapterRequired .PoolDisabled ∧
    overlap .PoolDisabled .NoWaitBusy ∧
    overlap .PoolDisabled .QueueSequenceExhausted ∧
    overlap .InvalidDuration .InvalidWaitTimeout ∧
    overlap .DurationExceedsMax .InvalidWaitTimeout ∧
    overlap .InvalidWaitTimeout .UnknownTag ∧
    (0 < x.effective_max_lease_ns.val → ¬ (fault x .InvalidDuration ∧ fault x .DurationExceedsMax)) ∧
    (0 < x.effective_max_wait_ns.val → ¬ (fault x .InvalidWaitTimeout ∧ fault x .WaitExceedsMax)) :=
  Policy.acquire_policy_precedence_and_overlap_witnesses x

end

section
open LeaseFsm

theorem terminal_states_irreversible (s : LeaseState) (q : RequestState) :
    (is_lease_terminal s = ok true ↔ s = .Expired ∨ s = .Released ∨ s = .Evicted) ∧
    (is_request_terminal q = ok true ↔ q = .Released ∨ q = .Expired ∨ q = .Evicted ∨
      q = .Cancelled ∨ q = .TimedOut ∨ q = .Refused) ∧
    (is_lease_terminal s = ok true → ∀ xs, run lease_fsm.step_lease s xs = ok s) ∧
    (is_request_terminal q = ok true → ∀ xs, run lease_fsm.step_request q xs = ok q) :=
  LeaseFsm.terminal_states_irreversible s q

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
      else if dur.val > MAX_INT64.val - now.val then Err .DurationExceedsMax else Ok ())) :=
  LeaseFsm.monotonic_deadline_inclusive_expiry e n d q x stored

theorem cancel_vs_grant_mutual_exclusion (q : RequestState) (e : BootEpochMatch)
    (n d : Std.I64) (stored : CoreError) (out : Verdict RequestState) :
    (lease_fsm.evaluate_cancel_with_outcome q e n d stored = ok out ↔
      cancellation q (due e n d) stored = out) ∧
    (lease_fsm.evaluate_cancel_with_outcome q e n d stored = ok (Ok .Cancelled) ↔
      q = .Queued ∧ e = .SameBoot ∧ n.val < d.val) ∧
    (∀ b i j, can_promote_waiter .Cancelled b i j = ok false ∧
      step_request .Cancelled .Promote b i j = ok .Cancelled ∧
      evaluate_cancel_with_outcome .Leased b i j stored = ok (Err .RequestNotCancellable)) :=
  LeaseFsm.cancel_vs_grant_mutual_exclusion q e n d stored out

theorem release_evict_and_renew_input_sound (s out : LeaseState) (e : BootEpochMatch)
    (n d t : Std.I64) :
    (lease_fsm.evaluate_release s e n d = ok out ↔ leaseNext s .Release (due e n d) = out) ∧
    (lease_fsm.evaluate_evict s e n d = ok out ↔ leaseNext s .Evict (due e n d) = out) ∧
    (lease_fsm.check_renew_duration_positive t = ok (Ok ()) ↔ 0 < t.val) ∧
    (lease_fsm.check_renew_duration_positive t = ok (Err .InvalidRequest) ↔ t.val ≤ 0) ∧
    (lease_fsm.evaluate_evict s e n d = ok out →
      out ≠ .Active ∧ ∀ xs, run step_lease out xs = ok out) :=
  LeaseFsm.release_evict_and_renew_input_sound s out e n d t

theorem eviction_prevents_renewal (s : LeaseState) (e : BootEpochMatch)
    (n d : Std.I64) (x : RenewInput) (v : RenewVerdict)
    (h : lease_fsm.evaluate_evict s e n d = ok x.lease_state) :
    lease_fsm.evaluate_renew x ≠ ok (Ok v) :=
  LeaseFsm.eviction_prevents_renewal s e n d x v h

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
        ∀ b ∈ a :: post, ∃ err, evaluate_renew b = ok (Err err))) :=
  LeaseFsm.renewal_bounded_by_caps x y

end

section
open Rbac

theorem watcher_mutation_isolation (x : RbacEvalInput) :
    (rbac.is_mutating_action x.action = ok true ↔
      poolAction x.action ∨ ownerAction x.action ∨ x.action = .LeaseAcquire ∨
      x.action = .LeaseWait ∨ x.action = .RbacGrant ∨ x.action = .RbacRevoke) ∧
    ((x.global_role = .None ∨ x.global_role = .Watcher) →
      (x.scoped_role = .None ∨ x.scoped_role = .Watcher) →
      (x.target_found = false → x.action = .LeaseAcquire → x.has_any_grant_for_action = false) →
      rbac.is_mutating_action x.action = ok true →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) :=
  Rbac.watcher_mutation_isolation x

theorem rbac_default_deny_and_ownership_isolation (x : RbacEvalInput) :
    (rbac.evaluate_rbac x = ok (Ok ()) ↔ evalRbac x = true) ∧
    (rbac.evaluate_rbac x = ok (Err .Forbidden) ↔ evalRbac x = false) ∧
    (∀ (α : Type) (update : α → α) (state : α), evalRbac x = false →
      guarded x update state = ok state) ∧
    (x.is_guest_or_disabled = true ∨ x.requester_matches_sub = false →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .None → x.scoped_role = .None →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.global_role = .None → x.scoped_role = .Watcher → is_mutating_action x.action = ok true →
      rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.target_found = true → x.scoped_role = .Consumer → x.is_owner = false →
      ownerAction x.action → rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
    (x.target_found = false →
      (x.global_role = .None → rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
      (x.global_role = .Watcher → (x.action = .LeaseWait ∨ ownerAction x.action ∨
        poolAction x.action ∨ globalAction x.action ∨
        (x.action = .LeaseAcquire ∧ x.has_any_grant_for_action = false)) →
        rbac.evaluate_rbac x = ok (Err .Forbidden)) ∧
      (x.global_role = .Consumer → (poolAction x.action ∨ globalAction x.action) →
        rbac.evaluate_rbac x = ok (Err .Forbidden))) :=
  Rbac.rbac_default_deny_and_ownership_isolation x

theorem rbac_admin_tier_isolation (x : RbacEvalInput) :
    (globalAction x.action → (rbac.evaluate_rbac x = ok (Ok ()) ↔
      x.is_guest_or_disabled = false ∧ x.requester_matches_sub = true ∧ x.global_role = .Admin)) ∧
    (poolAction x.action → (rbac.evaluate_rbac x = ok (Ok ()) ↔
      x.is_guest_or_disabled = false ∧ x.requester_matches_sub = true ∧
      if x.target_found then x.has_target_tag = true ∧ x.scoped_role = .Admin
      else x.global_role = .Admin)) :=
  Rbac.rbac_admin_tier_isolation x

theorem last_global_admin_self_lockout_guard (ex g : Bool) (n : Std.I64) :
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Err .InvalidTransition) ↔
      ex = true ∧ g = true ∧ n.val ≤ 1) ∧
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Ok false) ↔ ex = false) ∧
    (rbac.evaluate_rbac_revoke_checked ex g n = ok (Ok true) ↔
      ex = true ∧ (g = false ∨ 1 < n.val)) ∧
    (∀ a b, AdminTrace a b → 1 ≤ a → 1 ≤ b) ∧
    (∀ (st : DurableAdminStore) g v,
      rbac.evaluate_rbac_revoke_checked (decide (g ∈ st.globalAdmins)) true (adminCount st) = ok v →
      (∃ err, v = Err err) ∨ v = Ok false → applyRevoke st g = ok (v, st)) ∧
    (∀ st last, AdminHistory st last → 1 ≤ st.globalAdmins.length → 1 ≤ last.globalAdmins.length) ∧
    (∀ (st : DurableAdminStore) s, 1 ≤ st.globalAdmins.length → s ∉ st.globalAdmins →
      ∃ old mid last, old ∈ st.globalAdmins ∧ mid = applyGrant st s ∧ s ∈ mid.globalAdmins ∧
        2 ≤ mid.globalAdmins.length ∧
        applyRevoke mid old = ok (Ok true, last) ∧ old ∉ last.globalAdmins ∧
        s ∈ last.globalAdmins ∧ 1 ≤ last.globalAdmins.length ∧
        last.auditSeq = st.auditSeq + 2 ∧ AdminHistory st last) :=
  Rbac.last_global_admin_self_lockout_guard ex g n

end

section
open Scope

theorem scope_validators_sound (s : Bytes) :
    scope.valid_tag_bytes s = ok (tag s) ∧ scope.valid_scope_prefix_bytes s = ok (pref s) ∧
    scope.valid_short_id_bytes s = ok (short s) ∧ scope.valid_subject_bytes s = ok (subject s) ∧
    scope.validate_scope_bytes s = ok (scopeOK s) ∧
    scope.validate_subject_pattern_bytes s = ok (patternOK s) ∧
    (s.val = [] ∨ 128 < s.val.length → scope.valid_tag_bytes s = ok false ∧
      scope.valid_scope_prefix_bytes s = ok false ∧ scope.valid_subject_bytes s = ok false) ∧
    (s.val = [] ∨ 64 < s.val.length → scope.valid_short_id_bytes s = ok false) ∧
    (s.val = [42#u8] → scope.validate_scope_bytes s = ok true) :=
  Scope.scope_validators_sound s

theorem pattern_bounds (s : Bytes) :
    (s.val = [] → scope.validate_scope_bytes s = ok false ∧
      scope.validate_subject_pattern_bytes s = ok false) ∧
    (roleKey.val <+: s.val → s.val.length ≤ 5 ∨ 69 < s.val.length →
      scope.validate_subject_pattern_bytes s = ok false) ∧
    (128 < s.val.length → scope.validate_subject_pattern_bytes s = ok false) ∧
    (tagKey.val <+: s.val → 132 < s.val.length → scope.validate_scope_bytes s = ok false) ∧
    (135 < s.val.length → scope.validate_scope_bytes s = ok false) :=
  Scope.pattern_bounds s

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
      scope.scope_matches_bytes s t = ok true) :=
  Scope.scope_matches_sound s t

theorem subject_matches_sound (s caller profile : Bytes) :
    (scope.valid_subject_bytes caller = ok false ∨ scope.validate_subject_pattern_bytes s = ok false →
      scope.subject_matches_bytes s caller profile = ok false) ∧
    (scope.subject_matches_bytes s caller profile = ok true ↔
      subject caller = true ∧ patternOK s = true ∧
      if roleKey.val <+: s.val then (s.drop 5#usize).val = profile.val else s.val = caller.val) :=
  Scope.subject_matches_sound s caller profile

theorem prefix_boundary (s t : Bytes) (hs : scopeOK s = true) (g : star s = false)
    (v : tag t = true) (nt : ¬ tagKey.val <+: s.val)
    (hp : (s.drop 7#usize).val <+: t.val)
    (lt : (s.drop 7#usize).val.length < t.val.length)
    (last : sep (byte (s.drop 7#usize) ((s.drop 7#usize).val.length - 1)) = false) :
    scope.scope_matches_bytes s t = ok (sep (byte t (s.drop 7#usize).val.length)) :=
  Scope.prefix_boundary s t hs g v nt hp lt last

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
      (∀ perm, grants.Perm perm → evalGrants sub profile target perm = ok r)) :=
  Scope.role_aggregation_and_seallink_level_sound a b c hit code gs

theorem claim_times_skew_sound (iat exp now skew : Std.I64) :
    (scope.check_claim_times iat exp now skew = ok (Ok ()) ↔ withinSkew iat exp now skew) ∧
    (scope.check_claim_times iat exp now skew = ok (Err .Unauthenticated) ↔
      ¬withinSkew iat exp now skew) ∧
    (scope.check_claim_times iat exp now skew = ok (Ok ()) ∨
      scope.check_claim_times iat exp now skew = ok (Err .Unauthenticated)) :=
  Scope.claim_times_skew_sound iat exp now skew

end

end HaligwardLeaseCore.Proofs
